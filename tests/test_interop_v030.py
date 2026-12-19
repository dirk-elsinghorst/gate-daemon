"""v0.3.0 Part 3 contracts: ecosystem interoperability and enterprise deployment (``SPEC.md`` §18).

All offline (FastAPI ``TestClient``, mocked critic). One focused test per contract:

- AuthZEN: v0.2 requests map unchanged; COAZ-MCP ``tools/call`` requests map the tool from
  ``resource.id`` and arguments from ``context`` / ``resource.properties``; ``ASK`` / ``ESCALATE``
  carry structured obligations while every v0.2 response field is kept (§18.1);
- ``POST /ext-authz``: ``200`` only on ``ALLOW``, opaque ``403`` otherwise, fail closed on
  malformed requests (§18.2), plus the ``recipes/agentgateway/`` recipe;
- ``gate init --managed``: a managed-settings template that pins the daemon URL (§18.3);
- Gemini CLI ``BeforeTool`` / ``AfterTool`` hooks (§18.4).

Adapter modules are imported lazily so that, before they exist, each test fails on its own.
"""

from __future__ import annotations

import importlib
import json
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gate.main import create_app, parse_config
from gate.models import GateVerdict
from gate.scheduler import Scheduler
from tests.helpers import REPO_ROOT, base_policy, write_gate_yaml

CANARY = "PAYLOAD-CANARY-1984"
REASON_CANARY = "REASON-CANARY-never-shown"
OPAQUE_403 = {"error": "Action blocked by GATE security policy."}
EXT_AUTHZ = "/ext-authz"
AUTHZEN = "/access/v1/evaluation"
BEFORE = "/hook/gemini/before-tool"
AFTER = "/hook/gemini/after-tool"

POLICY = base_policy(
    labels={"SECRET": {"description": "The session read a secret."}},
    taggers=[
        {
            "id": "secret-read",
            "labels": ["SECRET"],
            "scope": ["session"],
            "match": [{"tool": "read_secret"}],
        }
    ],
    rules=[
        {
            "id": "no-delete",
            "decision": "DENY",
            "reason": REASON_CANARY,
            "match": [{"tool": "delete_file"}],
        },
        {"id": "ask-pay", "decision": "ASK", "reason": REASON_CANARY, "match": [{"tool": "pay"}]},
    ],
)


def _authzen() -> Any:
    return importlib.import_module("gate.adapters.authzen")


def _gemini() -> Any:
    return importlib.import_module("gate.adapters.gemini")


@pytest.fixture(autouse=True)
def _critic_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test offline: the Blind Security Critic is mocked to ``ALLOW``."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")


@pytest.fixture
def client(tmp_path: Path) -> Iterator[TestClient]:
    """Serve a daemon whose Loop Breaker escalates on the second consecutive denial."""
    config = write_gate_yaml(tmp_path, POLICY, policy_version="0.3.0", max_denials=2)
    with TestClient(create_app(config_path=config, audit_path=tmp_path / "audit.jsonl")) as app:
        yield app


def _scheduler(client: TestClient) -> Scheduler:
    scheduler: Scheduler = getattr(client.app, "state").scheduler
    return scheduler


def _verdict(decision: str, rule_id: str | None = "r-1") -> GateVerdict:
    return GateVerdict.model_validate(
        {
            "gate_name": "security-gate",
            "decision": decision,
            "stage": "deterministic",
            "reason": f"why {decision}",
            "policy_version": "0.3.0",
            "rule_id": rule_id,
        }
    )


# --------------------------------------------------------------------------- §18.1 AuthZEN


def test_authzen_v02_requests_map_unchanged() -> None:
    """Keep the v0.2 mapping for direct tool names without ``arguments``."""
    authzen = _authzen()
    request = authzen.AuthZenEvaluationRequest.model_validate(
        {
            "subject": {"type": "agent", "id": "bot-7"},
            "action": {"name": "send_email"},
            "resource": {"type": "tool", "id": "mail", "properties": {"to": "a@b.example"}},
            "context": {"session_id": "s-1", "ticket": "T-9"},
        }
    )

    event = authzen.to_gate_event(request)

    assert (event.session_id, event.actor, event.action) == ("s-1", "bot-7", "send_email")
    assert event.payload == {"to": "a@b.example"}
    assert event.scoped_context == {"ticket": "T-9"}
    fallback = request.model_copy(update={"context": {}})
    assert authzen.to_gate_event(fallback).session_id == "authzen:agent:bot-7"


def test_authzen_coaz_mcp_tools_call_mapping() -> None:
    """Map ``tools/call`` to ``resource.id`` and take arguments from context or resource."""
    authzen = _authzen()
    base = {
        "subject": {"type": "user", "id": "alice", "properties": {"session_id": "mcp-42"}},
        "action": {"name": "tools/call"},
        "resource": {
            "type": "tool",
            "id": "send_email",
            "properties": {
                "arguments": {"to": "x@y.example", "body": CANARY},
                "server": "mail-mcp",
                "to": "ignored@override.example",
                "nested": {"not": "a scalar"},
            },
        },
        "context": {"agent": "mcp-client"},
    }

    event = authzen.to_gate_event(authzen.AuthZenEvaluationRequest.model_validate(base))

    assert (event.action, event.session_id, event.actor) == ("send_email", "mcp-42", "mcp-client")
    assert event.payload == {"to": "x@y.example", "body": CANARY, "server": "mail-mcp"}
    assert event.scoped_context == {"agent": "mcp-client"}

    in_context = json.loads(json.dumps(base))
    in_context["resource"]["properties"] = {"server": "mail-mcp"}
    in_context["context"] = {"session_id": "ctx-1", "arguments": {"to": "z@y.example"}}
    event = authzen.to_gate_event(authzen.AuthZenEvaluationRequest.model_validate(in_context))
    assert (event.session_id, event.actor) == ("ctx-1", "alice")
    assert event.payload == {"to": "z@y.example", "server": "mail-mcp"}
    assert event.scoped_context is None


def test_authzen_obligations_keep_v02_fields() -> None:
    """``ASK`` -> ``step_up``, ``ESCALATE`` -> ``terminate_session``; v0.2 fields unchanged."""
    to_response = _authzen().to_evaluation_response
    expected = {
        "ASK": [{"type": "step_up", "fulfillment": "required", "reason": "why ASK"}],
        "ESCALATE": [
            {"type": "terminate_session", "fulfillment": "required", "reason": "why ESCALATE"}
        ],
    }
    for decision in ("ALLOW", "DENY", "ASK", "ESCALATE"):
        response = to_response(_verdict(decision))
        context = response["context"]
        assert response["decision"] is (decision == "ALLOW")
        assert (context["verdict"], context["ask"]) == (decision, decision == "ASK")
        assert (context["rule_id"], context["reason"]) == ("r-1", f"why {decision}")
        if decision in expected:
            assert context["obligations"] == expected[decision]
        else:
            assert "obligations" not in context


def test_authzen_tools_call_end_to_end_and_fails_closed(client: TestClient) -> None:
    """Evaluate a COAZ-MCP request; a ``tools/call`` without a tool name is denied unevaluated."""

    def evaluate(tool: str) -> dict[str, Any]:
        body = {
            "subject": {"type": "user", "id": "alice"},
            "action": {"name": "tools/call"},
            "resource": {"type": "tool", "id": tool},
            "context": {"session_id": "authzen-e2e"},
        }
        response = client.post(AUTHZEN, json=body)
        assert response.status_code == 200
        result: dict[str, Any] = response.json()
        return result

    assert evaluate("list_files")["decision"] is True
    asked = evaluate("pay")
    assert asked["decision"] is False and asked["context"]["obligations"][0]["type"] == "step_up"
    malformed = evaluate("")
    assert malformed["decision"] is False
    assert malformed["context"]["verdict"] == "DENY"
    assert malformed["context"]["rule_id"] == "authzen:invalid-request"
    state = _scheduler(client).session_state("authzen-e2e")
    assert state is not None and state.consecutive_denials == 0


# --------------------------------------------------------------------------- §18.2 ext-authz


def test_ext_authz_allows_with_200(client: TestClient) -> None:
    """Answer ``200`` and ``X-Gate-Decision: ALLOW`` for an allowed tool call."""
    response = client.post(
        EXT_AUTHZ,
        json={"tool_name": "list_files", "arguments": {"dir": "."}, "session_id": "gw-1"},
    )

    assert response.status_code == 200
    assert response.headers["X-Gate-Decision"] == "ALLOW"
    assert response.json() == {"decision": "ALLOW"}
    assert _scheduler(client).session_state("gw-1") is not None


def test_ext_authz_non_allow_is_an_opaque_403(client: TestClient) -> None:
    """``DENY`` / ``ASK`` / ``ESCALATE`` -> ``403`` with decision headers and an opaque body."""
    session = {"X-Gate-Session-Id": "gw-deny"}
    cases = [
        ({"tool_name": "pay", "arguments": {"memo": CANARY}}, "ASK", "ask-pay"),
        ({"tool_name": "delete_file", "arguments": {"path": CANARY}}, "DENY", "no-delete"),
        ({"tool_name": "delete_file", "arguments": {"path": CANARY}}, "ESCALATE", None),
    ]
    for body, decision, rule_id in cases:
        response = client.post(EXT_AUTHZ, json=body, headers=session)

        assert response.status_code == 403, decision
        assert response.headers["X-Gate-Decision"] == decision
        assert response.headers.get("X-Gate-Rule-Id") == rule_id
        assert response.json() == OPAQUE_403
        assert CANARY not in response.text and REASON_CANARY not in response.text


def test_ext_authz_accepts_mcp_json_rpc_and_gateway_headers(client: TestClient) -> None:
    """Read ``tools/call`` JSON-RPC bodies; session from body, then gateway headers."""
    rpc = {
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "delete_file", "arguments": {"path": "a.txt"}},
    }
    denied = client.post(EXT_AUTHZ, json=rpc, headers={"Mcp-Session-Id": "mcp-sess"})
    assert (denied.status_code, denied.headers["X-Gate-Rule-Id"]) == (403, "no-delete")
    assert _scheduler(client).session_state("mcp-sess") is not None

    listed = client.post(
        EXT_AUTHZ, json={"jsonrpc": "2.0", "id": 8, "method": "tools/list"}, headers={}
    )
    assert listed.status_code == 200
    # MCP lifecycle / discovery methods are allowed without evaluation (SPEC §18.2), so they
    # never open a session, never count toward the Loop Breaker, and pass a frozen session.
    assert _scheduler(client).session_state("ext-authz:default") is None
    escalated = client.post(EXT_AUTHZ, json=rpc, headers={"Mcp-Session-Id": "mcp-sess"})
    assert escalated.headers["X-Gate-Decision"] == "ESCALATE"
    for method in ("initialize", "notifications/initialized", "ping", "tools/list"):
        lifecycle = {"jsonrpc": "2.0", "id": 9, "method": method}
        response = client.post(EXT_AUTHZ, json=lifecycle, headers={"Mcp-Session-Id": "mcp-sess"})
        assert response.status_code == 200, method

    both = {"X-Gate-Session-Id": "gate-header", "Mcp-Session-Id": "mcp-header"}
    client.post(EXT_AUTHZ, json={"tool_name": "list_files"}, headers=both)
    assert _scheduler(client).session_state("gate-header") is not None
    client.post(EXT_AUTHZ, json={"tool_name": "list_files", "session_id": "body"}, headers=both)
    assert _scheduler(client).session_state("body") is not None


@pytest.mark.parametrize(
    "content",
    [
        b"not json",
        b"[]",
        b'{"arguments": {}}',
        b'{"tool_name": ""}',
        b'{"tool_name": "list_files", "arguments": ["x"]}',
        b'{"jsonrpc": "2.0", "method": "tools/call", "params": {"arguments": {}}}',
    ],
    ids=["not-json", "not-object", "no-tool", "empty-tool", "bad-arguments", "rpc-no-name"],
)
def test_ext_authz_malformed_requests_fail_closed(client: TestClient, content: bytes) -> None:
    """Deny (``403``) any request that does not name a tool with object arguments."""
    response = client.post(EXT_AUTHZ, content=content, headers={"Content-Type": "application/json"})

    assert response.status_code == 403
    assert response.headers["X-Gate-Decision"] == "DENY"
    assert response.headers["X-Gate-Rule-Id"] == "ext-authz:invalid-request"
    assert response.json() == OPAQUE_403


def test_agentgateway_recipe_calls_ext_authz() -> None:
    """Ship a parseable ``agentgateway`` config wired to ``/ext-authz`` and a README."""
    recipe = REPO_ROOT / "recipes" / "agentgateway"
    config = yaml.safe_load((recipe / "agentgateway.yaml").read_text(encoding="utf-8"))
    text = json.dumps(config)

    assert "extAuthz" in text and "/ext-authz" in text and "mcp.tool" in text
    assert "127.0.0.1:8000" in text or "localhost:8000" in text
    assert (recipe / "README.md").read_text(encoding="utf-8").strip()
    for path in recipe.rglob("*"):
        if path.is_file():
            content = path.read_text(encoding="utf-8")
            for private in ("ROADMAP.md", "CLAUDE.md", ".github/"):
                assert private not in content, (path.name, private)


# --------------------------------------------------------------------------- §18.3 managed init


def _init(capsys: pytest.CaptureFixture[str], *argv: str) -> int:
    cli = importlib.import_module("gate.cli")
    try:
        code: int = cli.main(["init", *argv])
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    capsys.readouterr()
    return code


def test_init_managed_writes_a_pinned_managed_settings_template(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Write ``gate.yaml`` and ``managed-settings.json``; no project-level hooks."""
    assert _init(capsys, "--dir", str(tmp_path), "--managed") == 0

    parse_config((tmp_path / "gate.yaml").read_bytes())
    assert not (tmp_path / ".claude" / "settings.json").exists()
    managed = json.loads((tmp_path / "managed-settings.json").read_text(encoding="utf-8"))
    assert managed["allowManagedHooksOnly"] is True
    assert managed["allowedHttpHookUrls"] == ["http://127.0.0.1:8000/hook/claude/*"]
    assert managed["env"] == {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"}
    expected = {
        "PreToolUse": ("http://127.0.0.1:8000/hook/claude/pre-tool", 10),
        "PostToolUse": ("http://127.0.0.1:8000/hook/claude/post-tool", 5),
    }
    for event, (url, timeout) in expected.items():
        (entry,) = managed["hooks"][event]
        (hook,) = entry["hooks"]
        assert entry["matcher"] == "*"
        assert hook == {"type": "http", "url": url, "timeout": timeout, "onFailure": "block"}


def test_init_managed_daemon_url_and_overwrite_guard(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Pin ``--daemon-url``; refuse to overwrite without ``--force``; reject bad URLs."""
    url = "https://gate.corp.example:9443"
    assert _init(capsys, "--dir", str(tmp_path), "--managed", "--daemon-url", url) == 0
    managed = json.loads((tmp_path / "managed-settings.json").read_text(encoding="utf-8"))
    assert managed["allowedHttpHookUrls"] == [f"{url}/hook/claude/*"]
    assert managed["hooks"]["PreToolUse"][0]["hooks"][0]["url"] == f"{url}/hook/claude/pre-tool"

    before = (tmp_path / "managed-settings.json").read_bytes()
    assert _init(capsys, "--dir", str(tmp_path), "--managed") == 1
    assert (tmp_path / "managed-settings.json").read_bytes() == before
    assert _init(capsys, "--dir", str(tmp_path), "--managed", "--force") == 0

    for bad in ("ftp://gate.example", "http://gate.example/path", "http://?q=1", "gate:8000"):
        assert _init(capsys, "--dir", str(tmp_path / "x"), "--managed", "--daemon-url", bad) == 2


# --------------------------------------------------------------------------- §18.4 Gemini CLI


def test_gemini_before_tool_response_mapping() -> None:
    """``allow``; opaque ``deny`` for ``DENY`` and ``ASK``; ``continue: false`` on ``ESCALATE``."""
    gemini = _gemini()
    respond = gemini.to_before_tool_response
    assert respond(_verdict("ALLOW")) == {"decision": "allow"}
    assert respond(_verdict("DENY")) == {"decision": "deny", "reason": gemini.OPAQUE_DENY_REASON}
    assert respond(_verdict("ASK")) == {"decision": "deny", "reason": gemini.ASK_DENY_REASON}
    assert respond(_verdict("ESCALATE")) == {
        "decision": "deny",
        "continue": False,
        "reason": "why ESCALATE",
    }
    assert "why" not in gemini.OPAQUE_DENY_REASON + gemini.ASK_DENY_REASON


def test_gemini_hooks_end_to_end(client: TestClient) -> None:
    """Translate ``BeforeTool`` / ``AfterTool``; after-tool records taint and always allows."""
    gemini = _gemini()
    hook = {
        "session_id": "gem-1",
        "hook_event_name": "BeforeTool",
        "tool_name": "delete_file",
        "tool_input": {"path": CANARY},
        "mcp_context": {"server_name": "fs"},
        "cwd": "/work",
    }
    event = gemini.to_gate_event(gemini.GeminiHookInput.model_validate(hook), "pre_action")
    assert (event.actor, event.action, event.payload) == (
        "gemini-cli",
        "delete_file",
        hook["tool_input"],
    )
    assert event.scoped_context == {"cwd": "/work", "mcp_context": {"server_name": "fs"}}
    no_session = {k: v for k, v in hook.items() if k != "session_id"}
    anonymous = gemini.to_gate_event(
        gemini.GeminiHookInput.model_validate(no_session), "pre_action"
    )
    assert anonymous.session_id == "gemini-cli:default"

    denied = client.post(BEFORE, json=hook).json()
    assert denied == {"decision": "deny", "reason": gemini.OPAQUE_DENY_REASON}
    allowed = client.post(BEFORE, json={**hook, "tool_name": "list_files"}).json()
    assert allowed == {"decision": "allow"}

    after = {
        **hook,
        "hook_event_name": "AfterTool",
        "tool_name": "read_secret",
        "tool_input": {"path": "notes.txt"},
    }
    response = client.post(AFTER, json={**after, "tool_response": {"llmContent": CANARY}})
    assert response.json() == {"decision": "allow"}
    state = _scheduler(client).session_state("gem-1")
    assert state is not None
    assert state.provenance[-1].taint_flags == ("SECRET",)
    assert CANARY not in state.provenance[-1].model_dump_json()
