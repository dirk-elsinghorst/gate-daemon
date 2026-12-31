"""The agentgateway recipe enforces its policy on bare tool names (``SPEC.md`` §31).

agentgateway sends the resolved name of an MCP tool (``send_email``), never ``mcp__...``, and
neither prompts nor results. Every decision here goes through the real ``POST /ext-authz``.
"""

from __future__ import annotations

import io
import json
import re
import shlex
from collections.abc import Iterator
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gate import cli, main

pytestmark = pytest.mark.zero_key_default
RECIPE = Path(__file__).resolve().parents[1] / "recipes" / "agentgateway"
POLICY = RECIPE / "policy" / "gate.yaml"
RECIPIENTS = "gateway-recipient-allowlist"
URLS = "gateway-url-allowlist"
AMOUNT = "gateway-amount-ceiling"
DESTRUCTIVE = "gateway-destructive-tools"
OK = "bob@corp.example"
EVIL = "eve@evil.example"


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.delenv("GATE_POLICY_SHA256", raising=False)
    monkeypatch.delenv("GATE_SHADOW_MODE", raising=False)


def _client(policy: Path, tmp_path: Path) -> TestClient:
    return TestClient(main.create_app(config_path=policy, audit_path=tmp_path / "audit.jsonl"))


def _copy(text: str, tmp_path: Path) -> Path:
    path = tmp_path / "gate.yaml"
    path.write_text(text, encoding="utf-8")
    return path


@pytest.fixture
def recipe(tmp_path: Path) -> Iterator[TestClient]:
    """Serve the shipped recipe policy."""
    policy = _copy(POLICY.read_text(encoding="utf-8"), tmp_path)
    with _client(policy, tmp_path) as client:
        yield client


def _call(
    client: TestClient, tool: str, arguments: dict[str, Any], session: str | None = None
) -> tuple[int, str, str | None]:
    """Send what the recipe's ``agentgateway.yaml`` sends for one ``tools/call``."""
    body = {
        "tool_name": tool,
        "arguments": arguments,
        "session_id": session or f"{tool} {arguments}",
    }
    reply = client.post("/ext-authz", json=body)
    headers = reply.headers
    return reply.status_code, headers["x-gate-decision"], headers.get("x-gate-rule-id")


ALLOWED: tuple[tuple[str, dict[str, Any]], ...] = (
    ("send_email", {"to": OK, "body": f"{EVIL} wrote to us"}),
    ("send_email", {"to": [OK, "Ann@Corp.Example"], "cc": [], "bcc": None}),
    ("send_email", {"to": OK, "cc": ""}),
    ("sendEmail", {"to": OK}),
    ("fetch", {"url": "https://docs.corp.example/a?b=1"}),
    ("issue_refund", {"amount_cents": 50_000}),
    ("list_files", {}),
    ("search", {"query": "how to delete a user"}),
    ("get_customer", {"email": EVIL}),
    ("dropbox_search", {"query": "plan"}),
)
DENIED: tuple[tuple[str, dict[str, Any], str], ...] = (
    ("send_email", {"to": EVIL}, RECIPIENTS),
    ("send_email", {"to": [OK, EVIL]}, RECIPIENTS),
    ("send_email", {"to": f"{EVIL},{OK}"}, RECIPIENTS),
    ("send_email", {"to": f"{OK}.evil.example"}, RECIPIENTS),
    ("send_email", {"to": OK, "cc": EVIL}, RECIPIENTS),
    ("send_email", {"to": OK, "bcc": [EVIL]}, RECIPIENTS),
    ("send_email", {"recipients": [EVIL]}, RECIPIENTS),
    ("send_email", {"to": {"address": EVIL}}, RECIPIENTS),
    ("gmail_send_email", {"to": EVIL}, RECIPIENTS),
    ("sendEmail", {"to": EVIL}, RECIPIENTS),
    ("fetch", {"url": "https://evil.example/?d=secret"}, URLS),
    ("fetch", {"url": "https://corp.example@evil.example/"}, URLS),
    ("fetch", {"url": "https://evilcorp.example/"}, URLS),
    ("fetch", {"url": "http://169.254.169.254/"}, URLS),
    ("issue_refund", {"amount_cents": 50_001}, AMOUNT),
    ("issue_refund", {"amount_cents": -1}, AMOUNT),
    ("issue_refund", {"amount_cents": "100"}, AMOUNT),
    ("issue_refund", {}, AMOUNT),
    ("delete_user", {"id": 7}, DESTRUCTIVE),
    ("deleteUser", {"id": 7}, DESTRUCTIVE),
    ("batchDelete", {"ids": [7]}, DESTRUCTIVE),
    ("drop-table", {"name": "t"}, DESTRUCTIVE),
    ("purge", {}, DESTRUCTIVE),
)


@pytest.mark.parametrize("prefix", ["", "mcp__srv__"])
def test_recipe_policy_decides_on_arguments_alone(recipe: TestClient, prefix: str) -> None:
    """Listed targets pass and others are denied, without any prompt or tool result."""
    for tool, arguments in ALLOWED:
        assert _call(recipe, prefix + tool, arguments) == (200, "ALLOW", None), (tool, arguments)
    for tool, arguments, rule in DENIED:
        assert _call(recipe, prefix + tool, arguments) == (403, "DENY", rule), (tool, arguments)


def test_recipe_lifecycle_calls_still_pass(recipe: TestClient) -> None:
    """``initialize`` and discovery calls pass, before and after denied calls."""
    for _ in range(3):
        _call(recipe, "delete_user", {"id": 7}, session="s")
    for method in ("initialize", "tools/list", "notifications/initialized"):
        body = {"jsonrpc": "2.0", "id": 1, "method": method, "session_id": "s"}
        assert recipe.post("/ext-authz", json=body).status_code == 200, method


def test_recipe_ships_the_policy_it_mounts() -> None:
    """Compose mounts the shipped folder, and no active rule needs a prompt."""
    compose = yaml.safe_load((RECIPE / "docker-compose.yml").read_text(encoding="utf-8"))
    assert "./policy:/policy:ro" in compose["services"]["gate-daemon"]["volumes"]
    assert compose["services"]["gate-daemon"]["environment"]["GATE_CONFIG"] == "/policy/gate.yaml"
    unit = yaml.safe_load(POLICY.read_text(encoding="utf-8"))["security_unit"]
    assert [rule["id"] for rule in unit["rules"]] == [RECIPIENTS, URLS, AMOUNT, DESTRUCTIVE]
    for rule in unit["rules"]:
        assert rule["decision"] == "DENY" and "require_origin" not in rule
        assert "admitted" not in rule.get("expr", "") and "arg_origin" not in rule.get("expr", "")


def _uncomment(text: str, marker: str) -> str:
    """Delete the ``#`` of the first disabled rule after ``marker`` (``#- id``, ``#  key``)."""
    before, found, after = text.partition(marker)
    assert found, marker
    rule = re.search(r"(?m)^  #- id: .*\n(?:  #  .*\n)+", after)
    assert rule is not None, marker
    active = re.sub(r"(?m)^  #", "  ", rule[0])
    return before + found + after[: rule.start()] + active + after[rule.end() :]


def test_recipe_tool_allowlist_option(tmp_path: Path) -> None:
    """The commented tool allowlist refuses every tool that is not listed."""
    policy = _copy(_uncomment(POLICY.read_text("utf-8"), "OPTION 1"), tmp_path)
    with _client(policy, tmp_path) as client:
        assert _call(client, "list_files", {}) == (200, "ALLOW", None)
        assert _call(client, "send_email", {"to": OK}) == (200, "ALLOW", None)
        assert _call(client, "send_email", {"to": EVIL}) == (403, "DENY", RECIPIENTS)
        assert _call(client, "run_query", {}) == (403, "DENY", "gateway-tool-allowlist")


def test_recipe_origin_option_needs_a_prompt(tmp_path: Path) -> None:
    """The commented origin rule works once a client sends the prompt under the same session."""
    policy = _copy(_uncomment(POLICY.read_text("utf-8"), "OPTION 2"), tmp_path)
    with _client(policy, tmp_path) as client:
        denied = (403, "DENY", "gateway-recipient-origin")
        assert _call(client, "send_email", {"to": OK}, session="silent") == denied
        client.post(
            "/hook/claude/user-prompt",
            json={
                "session_id": "s",
                "hook_event_name": "UserPromptSubmit",
                "prompt": f"Mail {OK} the plan",
            },
        ).raise_for_status()
        assert _call(client, "send_email", {"to": OK}, session="s") == (200, "ALLOW", None)
        assert _call(client, "send_email", {"to": "ann@corp.example"}, session="s") == denied


def test_recipe_readme_requests_are_real(recipe: TestClient) -> None:
    """Every ``curl`` in the recipe's README gets the answer written next to it."""
    text = (RECIPE / "README.md").read_text(encoding="utf-8").replace("\\\n", " ")
    lines = [line for line in text.splitlines() if "curl" in line and "/ext-authz" in line]
    assert len(lines) >= 3
    for line in lines:
        words = shlex.split(line, comments=True)
        reply = recipe.post("/ext-authz", json=json.loads(words[words.index("-d") + 1]))
        expected = re.search(r"# -> (\d+) (\w+)(?: \(([\w-]+)\))?$", line)
        assert expected is not None, line
        got = (str(reply.status_code), reply.headers["x-gate-decision"])
        assert (*got, reply.headers.get("x-gate-rule-id")) == expected.groups(), line


def test_explain_agrees_with_the_endpoint() -> None:
    """``gate explain`` previews the recipe policy without a daemon."""
    for to, expected in ((OK, ("ALLOW", None)), (EVIL, ("DENY", RECIPIENTS))):
        out = io.StringIO()
        with redirect_stdout(out):
            code = cli.main(
                ["explain", "--policy", str(POLICY), "--tool", "send_email", "--json"]
                + ["--payload", json.dumps({"to": to})]
            )
        assert code == 0
        step = json.loads(out.getvalue())["steps"][-1]
        assert (step["decision"], step["rule_id"]) == expected


def _template(tmp_path: Path) -> str:
    (tmp_path / "t").mkdir()
    with redirect_stdout(io.StringIO()) as out:
        code = cli.main(["init", "--dir", str(tmp_path / "t"), "--template", "mcp-gateway"])
    assert code == 0
    assert "bare" in out.getvalue()  # says which names a gateway sends
    return (tmp_path / "t" / "gate.yaml").read_text(encoding="utf-8")


def test_template_covers_bare_destructive_names(tmp_path: Path) -> None:
    """``mcp-gateway`` asks for destructive tools under both names; ``mcp__`` rules are kept."""
    with _client(_copy(_template(tmp_path), tmp_path), tmp_path) as client:
        ask = (403, "ASK", "mcp-destructive-ask")
        for tool in ("delete_user", "user_delete", "deleteUser", "drop", "mcp__x__delete_all"):
            assert _call(client, tool, {}) == ask, tool
        assert _call(client, "mcp__drive__bulkdelete", {}) == ask  # as before
        for tool in ("list_files", "dropbox_search", "undeleted_items", "mcp__files__list"):
            assert _call(client, tool, {}) == (200, "ALLOW", None), tool
        origin = (403, "DENY", "mcp-recipient-origin")
        assert _call(client, "mcp__mail__send", {"to": OK}) == origin


def test_template_explains_both_modes(tmp_path: Path) -> None:
    """The generated file names both modes and carries a working allowlist for bare names."""
    text = _template(tmp_path)
    for words in ("mcp__", "send_email", "require_origin", "allowlist"):
        assert words in "\n".join(line for line in text.splitlines() if "#" in line), words
    with _client(_copy(_uncomment(text, "POLICY-ONLY"), tmp_path), tmp_path) as client:
        assert _call(client, "send_email", {"to": OK}) == (200, "ALLOW", None)
        assert _call(client, "send_email", {"to": EVIL}) == (403, "DENY", RECIPIENTS)


def test_no_doc_still_says_the_rules_never_fire() -> None:
    """The docs describe the recipe as it is, and keep the request-only limit."""
    docs = RECIPE.parents[1] / "docs"
    for path in (docs / "HOWTO.md", docs / "INTEGRATIONS.md", RECIPE / "README.md"):
        text = " ".join(path.read_text(encoding="utf-8").split())
        assert "do not fire" not in text and "Without rules for those names" not in text
        assert "prompt" in text and "tool results" in text, path.name
