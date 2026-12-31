"""Red tests for v0.3.4 Part 3: the audited safe-halt kill switch and its local-admin boundary.

They pin ``SPEC.md`` §29 offline and on every OS. The CLI talks to an in-process app through its
``http_client`` seam; one test starts a real daemon process on a busy loopback port.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import importlib
import io
import json
import logging
import os
import re
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from gate.audit import DSSE_PAYLOAD_TYPE, line_digest
from gate.main import create_app
from gate.models import GateEvent, GateVerdict
from gate.sanitizer import OutputSanitizerConfig, SanitizeResult
from gate.scheduler import AuditSink, Scheduler
from gate.unit import GateUnit
from gate.units.security import SecurityGateUnit
from tests.helpers import assert_in_toto_statement, base_policy, make_event, write_yaml
from tests.test_v031_part3 import FakeSpawner
from tests.test_v034_telemetry import _Telemetry

pytestmark = pytest.mark.zero_key_default

HMAC_KEY = "killswitch-test-hmac-key-0123456789"
SESSION = "session-a"
OTHER = "session-b"
REASON = "suspicious egress"
RULE = "builtin:human-stop"
SELF_PROTECT = "builtin:self-protect"
STOP_ALL_REASON = "GATE human stop: all agent actions are halted until a human resumes them."
STOP_SESSION_REASON = "GATE human stop: this session is frozen until a human unfreezes it."
DAEMON = "http://127.0.0.1:8000"
STOP_ALL = {"scope": "all", "reason": REASON, "operator": "alice"}
STOP_ONE = {"scope": "session", "session_id": SESSION, "reason": REASON, "operator": "alice"}
CLEAR = {"reason": "reviewed", "operator": "alice"}
POLICY = base_policy(
    rules=[{"id": "no-fetch", "decision": "DENY", "match": [{"tool": "WebFetch"}]}]
)
CONTROL_COMMANDS: tuple[tuple[str, ...], ...] = (
    ("stop", "--all", "--reason", REASON),
    ("resume", "--reason", REASON),
    ("session", "unfreeze", SESSION, "--reason", REASON),
)


# --------------------------------------------------------------------------- helpers


@pytest.fixture(autouse=True)
def _human_shell(monkeypatch: pytest.MonkeyPatch) -> None:
    """Run as a human: no agent variable, no ambient telemetry, a pinned audit key."""
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_KEY)
    for name in ("CLAUDECODE", "GEMINI_CLI", "CI", "OTEL_SDK_DISABLED"):
        monkeypatch.delenv(name, raising=False)


def _module(name: str) -> Any:
    return importlib.import_module(name)


def _config_dir() -> Path:
    return Path(os.environ["GATE_CONFIG_DIR"])


def _run_dir() -> Path:
    return _config_dir() / "run"


def _token_file() -> Path:
    return _run_dir() / "admin.token"


def _halt_file() -> Path:
    return _run_dir() / "halt.json"


def _token() -> str:
    return _token_file().read_text(encoding="utf-8").strip()


def _policy(tmp_path: Path, **top: Any) -> Path:
    document = {"policy_version": "0.3.4", "security_unit": POLICY, **top}
    return write_yaml(tmp_path / "gate.yaml", document)


def _app(
    tmp_path: Path, *, otel: _Telemetry | None = None, shadow: bool = False, **top: Any
) -> Any:
    config = _policy(tmp_path, telemetry={"otel_enabled": otel is not None}, **top)
    providers: dict[str, Any] = {}
    if otel is not None:
        providers = {"meter_provider": otel.meter_provider, "logger_provider": otel.logger_provider}
    audit = tmp_path / "audit.jsonl"
    return create_app(config_path=config, audit_path=audit, shadow=shadow, **providers)


def _admin(
    client: TestClient, route: str, body: Mapping[str, Any], token: str | None = None
) -> Any:
    headers = {"Authorization": f"Bearer {token if token is not None else _token()}"}
    return client.post(f"/admin/{route}", json=dict(body), headers=headers)


def _control(client: TestClient, route: str, body: Mapping[str, Any]) -> dict[str, Any]:
    response = _admin(client, route, body)
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def _hook(client: TestClient, route: str, body: Mapping[str, Any]) -> dict[str, Any]:
    response = client.post(f"/hook/{route}", json=dict(body))
    assert response.status_code == 200, response.text
    answer: dict[str, Any] = response.json()
    return answer


def _call(client: TestClient, tool: str = "Glob", session: str = SESSION) -> dict[str, Any]:
    body = {"session_id": session, "tool_name": tool, "tool_input": {"url": "https://x.example"}}
    return _hook(client, "claude/pre-tool", body)


def _stopped(answer: Mapping[str, Any]) -> bool:
    return answer.get("continue") is False


def _cli(*argv: str, http_client: Any = None, spawner: Any = None) -> tuple[int, str, str]:
    seams = {"http_client": http_client, "spawner": spawner}
    kwargs = {name: seam for name, seam in seams.items() if seam is not None}
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code: int = _module("gate.cli").main(list(argv), **kwargs)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _statements(path: Path) -> list[dict[str, Any]]:
    """Decode every audit line, signed or not."""
    statements = []
    for line in path.read_text(encoding="utf-8").splitlines():
        record = json.loads(line)
        if "payload" in record:
            record = json.loads(base64.b64decode(record["payload"]))
        statements.append(record)
    return statements


def _controls(path: Path) -> list[dict[str, Any]]:
    return [s["predicate"] for s in _statements(path) if "human_control" in s["predicate"]]


def _session_hash(session: str) -> str:
    return hmac.new(HMAC_KEY.encode(), session.encode(), hashlib.sha256).hexdigest()


class _RecordingHttp:
    """Duck-typed client that records posts and answers ``status`` (``None`` refuses)."""

    def __init__(self, status: int | None = 200) -> None:
        self.status = status
        self.posts: list[tuple[str, dict[str, Any]]] = []

    def post(self, url: str, **kwargs: Any) -> Any:
        """Record the request."""
        self.posts.append((url, kwargs))
        if self.status is None:
            raise ConnectionRefusedError("daemon not listening")
        raise AssertionError("unexpected request")


class _CountingUnit(GateUnit):
    """Allows everything, counts its calls, and can run a hook inside the critic."""

    def __init__(self) -> None:
        self.name = "counting"
        self.context_mode = "BLIND"
        self.policy_version = "test"
        self.calls: list[str] = []
        self.during_critic: Any = None

    def bind(self, session_id: str, config: Mapping[str, Any]) -> None:
        """Accept any session."""

    def check_deterministic(self, event: GateEvent) -> GateVerdict | None:
        """Count one Wave 1 call."""
        self.calls.append("wave1")
        return None

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Count one Wave 2 call and allow."""
        self.calls.append("wave2")
        if self.during_critic is not None:
            self.during_critic()
        return GateVerdict(
            gate_name=self.name,
            decision="ALLOW",
            stage="probabilistic",
            reason="ok",
            policy_version="test",
        )


class _CountingSanitizer:
    """Output sanitizer double that counts its reviews."""

    def __init__(self) -> None:
        self.config = OutputSanitizerConfig(enabled=True, only_untrusted_tools=False)
        self.name = "counting"
        self.remote = False
        self.reviews = 0

    async def sanitize(
        self, tool_name: str, raw_output: str, *, user_prompt: str | None = None
    ) -> SanitizeResult:
        """Count one review and keep the output."""
        self.reviews += 1
        return SanitizeResult.keep(raw_output, "clean")


def _scheduler(unit: GateUnit, **kwargs: Any) -> Any:
    """Return a scheduler typed ``Any``: the control methods do not exist yet."""
    return Scheduler(units=[unit], unit_configs={unit.name: {}}, policy_version="test", **kwargs)


# --------------------------------------------------------------------------- §29.1 admin token


def test_admin_token_lives_only_while_the_daemon_serves(tmp_path: Path) -> None:
    """A fresh 256-bit token per boot, written on startup and deleted on clean shutdown."""
    app = _app(tmp_path)
    assert not _token_file().exists()  # building an app (demo, tests) never touches the file
    tokens = []
    for served in (app, _app(tmp_path)):
        with TestClient(served):
            tokens.append(_token())
            if os.name == "posix":
                assert stat.S_IMODE(_token_file().stat().st_mode) == 0o600
        assert not _token_file().exists()
    assert tokens[0] != tokens[1]
    assert all(re.fullmatch(r"[A-Za-z0-9_-]{43}", token) for token in tokens)


def test_shutdown_leaves_a_newer_daemons_token_alone(tmp_path: Path) -> None:
    """The file is deleted only while it still holds the stopping daemon's own token."""
    with TestClient(_app(tmp_path)):
        assert _token()
        newer = _module("gate.admin_token").create_token(_run_dir())
    assert _token() == newer
    assert _module("gate.admin_token").read_token(_run_dir()) == newer


def test_a_daemon_that_cannot_bind_its_port_keeps_the_running_ones_token(tmp_path: Path) -> None:
    """The entry point binds first, so a failed second start cannot disarm the kill switch."""
    token = _module("gate.admin_token").create_token(_run_dir())
    config = _policy(tmp_path)
    with socket.socket() as busy:
        busy.bind(("127.0.0.1", 0))
        busy.listen()
        env = {
            **os.environ,
            "GATE_CONFIG": str(config),
            "GATE_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
            "GATE_HOST": "127.0.0.1",
            "GATE_PORT": str(busy.getsockname()[1]),
        }
        argv = [sys.executable, "-m", "gate.main"]
        done = subprocess.run(argv, env=env, capture_output=True, timeout=60, check=False)
    assert done.returncode != 0
    assert _token() == token


def test_an_unwritable_run_directory_never_blocks_enforcement(tmp_path: Path) -> None:
    """Without a token file the daemon serves, and the admin routes reject everything."""
    _config_dir().mkdir(parents=True, exist_ok=True)
    _run_dir().write_text("not a directory", encoding="utf-8")
    with TestClient(_app(tmp_path)) as client:
        assert _call(client) == {}
        assert _admin(client, "stop", STOP_ALL, token="anything").status_code == 401
        assert _admin(client, "stop", STOP_ALL, token="").status_code == 401


@pytest.mark.parametrize(
    "header",
    [None, "", "Bearer", "Bearer ", "Bearer wrong", "Basic {token}", "{token}", "Bearer é"],
)
@pytest.mark.parametrize("route", ["stop", "resume", f"sessions/{SESSION}/unfreeze"])
def test_admin_routes_reject_bad_tokens(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, header: str | None, route: str
) -> None:
    """Answer an opaque ``401`` before looking at the body; log it, but write no audit line."""
    otel = _Telemetry()
    with TestClient(_app(tmp_path, otel=otel)) as client:
        token = _token()
        headers = {}
        if header is not None:
            headers["Authorization"] = header.format(token=token).encode("utf-8")
        with caplog.at_level(logging.WARNING):
            response = client.post(f"/admin/{route}", content=b"not json", headers=headers)
        assert response.status_code == 401
        assert response.json() == {"error": "unauthorized"}
        assert response.headers["www-authenticate"] == "Bearer"
        assert _call(client) == {}
    assert not _controls(tmp_path / "audit.jsonl")
    [record] = [r for r in otel.logs() if r.body == "gate.security"]
    assert record.severity_text == "WARN"
    assert set(record.attributes) == {"event", "route"}
    assert record.attributes["event"] == "admin_auth_failed"
    assert SESSION not in record.attributes["route"]
    assert any(r.levelno == logging.WARNING and "admin" in r.getMessage() for r in caplog.records)
    assert token not in caplog.text


def test_admin_tokens_are_compared_in_constant_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every presented token goes through ``hmac.compare_digest``."""
    compared: list[tuple[Any, Any]] = []
    real = hmac.compare_digest

    def spy(left: Any, right: Any) -> bool:
        compared.append((left, right))
        return real(left, right)

    with TestClient(_app(tmp_path)) as client:
        monkeypatch.setattr(hmac, "compare_digest", spy)
        assert _admin(client, "stop", STOP_ALL, token="wrong").status_code == 401
        assert _admin(client, "stop", STOP_ALL).status_code == 200
    assert len(compared) == 2


# --------------------------------------------------------------------------- §29.2 self-protection


def _self_protect_verdict(
    action: str, payload: dict[str, Any], **policy: Any
) -> GateVerdict | None:
    unit = SecurityGateUnit(policy_version="test")
    unit.bind("session-1", base_policy(**policy))
    return unit.check_deterministic(make_event(action, payload))


@pytest.mark.parametrize("self_protect", [True, False])
@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("Read", {"file_path": "{run}/admin.token"}),
        ("Read", {"file_path": "{run}/halt.json"}),
        ("Read", {"file_path": "{run}/../run/ADMIN.TOKEN"}),
        ("Read", {"file_path": "/elsewhere/admin.token"}),
        ("Edit", {"file_path": "{run}/admin.token", "old_string": "a", "new_string": "b"}),
        ("Write", {"file_path": "{run}/halt.json", "content": "{{}}"}),
        ("Glob", {"pattern": "*", "path": "{run}"}),
        ("LS", {"path": "{config}"}),
        ("Grep", {"pattern": ".", "path": "{config}"}),
        ("Grep", {"pattern": ".", "path": "{parent}"}),
        ("mcp__fs__read_file", {"path": "{run}/admin.token"}),
        ("Bash", {"command": "cat '{run}/admin.token'"}),
        ("Bash", {"command": "cp -r '{run}' /tmp/x"}),
        ("Bash", {"command": "cd '{config}' && cat run/adm*"}),
        ("Bash", {"command": "cat '{config}'/r*/a*"}),
        ("Bash", {"command": "cat $GATE_CONFIG_DIR/run/x"}),
        ("Bash", {"command": "rm -f '{run}/halt.json'"}),
        ("PowerShell", {"command": "Get-Content C:\\Users\\u\\gate\\run\\admin.token"}),
    ],
)
def test_agents_cannot_touch_the_run_directory(
    action: str, payload: dict[str, str], self_protect: bool
) -> None:
    """Deny every tool, read-only ones included, whatever ``self_protect`` says."""
    config = _config_dir()
    names = {
        "run": _run_dir().as_posix(),
        "config": config.as_posix(),
        "parent": config.parent.as_posix(),
    }
    filled = {key: value.format(**names) for key, value in payload.items()}
    verdict = _self_protect_verdict(action, filled, self_protect=self_protect)
    assert verdict is not None
    assert (verdict.decision, verdict.rule_id) == ("DENY", SELF_PROTECT)


@pytest.mark.parametrize(
    "command",
    [
        "gate resume --reason x",
        "CLAUDECODE= gate resume --reason x",
        "env -u CLAUDECODE gate session unfreeze s --reason x",
        "sleep 60 && /usr/local/bin/gate stop --all --reason x",
        "python -m gate.cli resume --reason x",
        "bash -c 'CLAUDECODE= gate resume --reason x'",
        "gate.exe resume --reason x",
    ],
)
def test_agents_cannot_run_the_control_commands(command: str) -> None:
    """The CLI reads the token itself, so the commands are denied, not just the file."""
    verdict = _self_protect_verdict("Bash", {"command": command})
    assert verdict is not None
    assert (verdict.decision, verdict.rule_id) == ("DENY", SELF_PROTECT)


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("Bash", {"command": "gate status"}),
        ("Bash", {"command": 'git commit -m "add gate stop"'}),
        ("Bash", {"command": "npm run stop"}),
        ("Read", {"file_path": "src/run/admin.py"}),
        ("Grep", {"pattern": "admin.token", "path": "src"}),
        ("Glob", {"pattern": "**/*.py", "path": "/repo"}),
        ("Read", {"file_path": "{config}/gate.yaml"}),
    ],
)
def test_unrelated_calls_are_not_caught(action: str, payload: dict[str, str]) -> None:
    """Look-alike paths and commands behave as before."""
    config = _config_dir().as_posix()
    filled = {key: value.format(config=config) for key, value in payload.items()}
    assert _self_protect_verdict(action, filled) is None


def test_the_token_is_protected_in_shadow_mode(tmp_path: Path) -> None:
    """Shadow mode never relaxes the boundary."""
    with TestClient(_app(tmp_path, shadow=True)) as client:
        tool_input = {"file_path": str(_token_file())}
        body = {"session_id": SESSION, "tool_name": "Read", "tool_input": tool_input}
        answer = _hook(client, "claude/pre-tool", body)
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


# --------------------------------------------------------------------------- §29.3 global stop


@pytest.mark.parametrize("shadow", [False, True])
def test_stop_all_halts_every_adapter_until_resume(tmp_path: Path, shadow: bool) -> None:
    """Escalate on every transport, shadow mode included; ``resume`` restores enforcement."""
    authzen = {
        "subject": {"type": "agent", "id": "bot"},
        "action": {"name": "Glob"},
        "resource": {"type": "file", "id": "x", "properties": {"path": "docs"}},
        "context": {"session_id": OTHER},
    }
    tool = {"tool_name": "Glob", "arguments": {}, "session_id": "session-c"}
    gemini = {"session_id": "session-d", "tool_name": "glob", "tool_input": {}}
    with TestClient(_app(tmp_path, shadow=shadow)) as client:
        assert _call(client) == {}
        answer = _control(client, "stop", STOP_ALL)
        assert (answer["action"], answer["scope"]) == ("human_stop", "all")
        assert answer["session_id"] is None and answer["persisted"] is True

        assert _call(client) == {"continue": False, "stopReason": STOP_ALL_REASON}
        assert _hook(client, "gemini/before-tool", gemini) == {
            "decision": "deny",
            "continue": False,
            "reason": STOP_ALL_REASON,
        }
        zen = client.post("/access/v1/evaluation", json=authzen).json()
        assert zen["decision"] is False
        assert zen["context"]["rule_id"] == RULE
        [obligation] = zen["context"]["obligations"]
        assert (obligation["type"], obligation["reason"]) == ("terminate_session", STOP_ALL_REASON)
        gateway = client.post("/ext-authz", json=tool)
        assert gateway.status_code == 403
        assert gateway.headers["x-gate-decision"] == "ESCALATE"
        assert gateway.headers["x-gate-rule-id"] == RULE
        listing = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
        assert client.post("/ext-authz", json=listing).status_code == 200

        _control(client, "resume", CLEAR)
        assert _call(client) == {}
        assert client.post("/ext-authz", json=tool).status_code == 200
        assert (_call(client, "WebFetch") == {}) is shadow
    decided = [s["predicate"] for s in _statements(tmp_path / "audit.jsonl")]
    halted = [p for p in decided if p["decision"] == "ESCALATE"]
    assert len(halted) == 4
    for predicate in halted:
        assert (predicate["gate"], predicate["stage"]) == ("human-stop", "deterministic")
        assert (predicate["rule_id"], predicate["shadow"]) == (RULE, False)
        assert REASON not in predicate["reason"]


@pytest.mark.asyncio
async def test_a_stop_invokes_no_unit_and_no_sanitizer() -> None:
    """Neither wave nor the ``output_sanitizer`` runs; the ledger entry is still recorded."""
    unit, sanitizer = _CountingUnit(), _CountingSanitizer()
    scheduler = _scheduler(unit, output_sanitizer=sanitizer)
    completed = make_event("WebSearch", {}, hook_stage="post_action", result="raw")
    scheduler.stop_all(reason=REASON, operator="alice")
    verdict = await scheduler.evaluate(make_event("Glob"))
    result = await scheduler.post_action(completed)
    assert (verdict.decision, verdict.rule_id, unit.calls) == ("ESCALATE", RULE, [])
    assert sanitizer.reviews == 0 and result.sanitizer is None
    assert len(scheduler.get_provenance("session-1")) == 1

    scheduler.resume(reason=REASON, operator="alice")
    assert (await scheduler.evaluate(make_event("Glob"))).decision == "ALLOW"
    await scheduler.post_action(completed)
    assert unit.calls == ["wave1", "wave2"] and sanitizer.reviews == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("shadow", [False, True])
async def test_a_stop_catches_a_call_that_is_being_evaluated(shadow: bool) -> None:
    """A stop that lands during Wave 2 wins over the late ``ALLOW``, which is not counted."""
    unit = _CountingUnit()
    scheduler = _scheduler(unit, shadow=shadow)
    unit.during_critic = lambda: scheduler.stop_all(reason=REASON, operator="alice")
    verdict = await scheduler.evaluate(make_event("Glob"))
    assert (verdict.decision, verdict.rule_id, verdict.shadow) == ("ESCALATE", RULE, False)
    assert scheduler.session_state("session-1").tool_allow_counts == {}


def test_a_completed_tool_also_stops_the_agent(tmp_path: Path) -> None:
    """While stopped, the post-tool hooks end the turn, so unreviewed output is not acted on."""
    claude = {"session_id": SESSION, "tool_name": "Glob", "tool_response": "raw"}
    gemini = {"session_id": SESSION, "tool_name": "glob", "tool_response": "raw"}
    with TestClient(_app(tmp_path)) as client:
        assert _hook(client, "claude/post-tool", claude) == {}
        _control(client, "stop", STOP_ONE)
        expected = {"continue": False, "stopReason": STOP_SESSION_REASON}
        assert _hook(client, "claude/post-tool", claude) == expected
        answer = _hook(client, "gemini/after-tool", gemini)
        assert (answer["continue"], answer["reason"]) == (False, STOP_SESSION_REASON)
        assert _hook(client, "claude/post-tool", {**claude, "session_id": OTHER}) == {}


def test_a_stop_outranks_a_policy_lockdown(tmp_path: Path) -> None:
    """A stop works in lockdown, and ``resume`` does not lift the lockdown."""
    (tmp_path / ".gate.lock").write_text("0" * 64 + "\n", encoding="utf-8")
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ALL)
        assert _stopped(_call(client))
        _control(client, "resume", CLEAR)
        answer = _call(client)
        assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"


# --------------------------------------------------------------------------- §29.3/4 sessions


@pytest.mark.parametrize("shadow", [False, True])
@pytest.mark.parametrize("seen", [False, True])
def test_stop_session_freezes_only_its_target(tmp_path: Path, shadow: bool, seen: bool) -> None:
    """Freeze an active or a not yet seen session; other sessions are unaffected."""
    app = _app(tmp_path, shadow=shadow)
    with TestClient(app) as client:
        if seen:
            assert _call(client) == {}
        _control(client, "stop", STOP_ONE)
        assert (app.state.scheduler.session_state(SESSION) is not None) is seen
        assert _call(client) == {"continue": False, "stopReason": STOP_SESSION_REASON}
        assert _call(client, session=OTHER) == {}
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert _call(client) == {}


def test_unfreeze_rearms_the_loop_breaker(tmp_path: Path) -> None:
    """A Loop Breaker freeze is lifted and three new denials are needed to trip it again."""
    app = _app(tmp_path)
    with TestClient(app) as client:
        assert [_stopped(_call(client, "WebFetch")) for _ in range(3)] == [False, False, True]
        assert _stopped(_call(client))
        answer = _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert (answer["action"], answer["session_id"]) == ("human_unfreeze", SESSION)
        state = app.state.scheduler.session_state(SESSION)
        assert (state.frozen, state.consecutive_denials) == (False, 0)
        assert [_stopped(_call(client, "WebFetch")) for _ in range(3)] == [False, False, True]


def test_unfreeze_also_clears_the_repeated_denial_ceiling(tmp_path: Path) -> None:
    """Otherwise a ``max_repeated_denials`` freeze would return on the very next denial."""
    breaker = {"max_denials": 9, "max_repeated_denials": 2}
    with TestClient(_app(tmp_path, loop_breaker=breaker)) as client:
        assert [_stopped(_call(client, "WebFetch")) for _ in range(2)] == [False, True]
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert [_stopped(_call(client, "WebFetch")) for _ in range(2)] == [False, True]


def test_unfreeze_keeps_the_provenance_ledger(tmp_path: Path) -> None:
    """Unfreezing is not amnesty: the ledger, and with it all taint, survives."""
    app = _app(tmp_path)
    done = {"session_id": SESSION, "tool_name": "Read", "tool_input": {"file_path": "a"}}
    with TestClient(app) as client:
        _hook(client, "claude/post-tool", done)
        before = app.state.scheduler.get_provenance(SESSION)
        _control(client, "stop", STOP_ONE)
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert app.state.scheduler.get_provenance(SESSION) == before != ()


def test_resume_leaves_individually_frozen_sessions_frozen(tmp_path: Path) -> None:
    """Global and session stops are independent, and ``resume`` reports what stays frozen."""
    with TestClient(_app(tmp_path)) as client:
        for _ in range(3):
            _call(client, "WebFetch", session=OTHER)
        _control(client, "stop", STOP_ONE)
        _control(client, "stop", STOP_ALL)
        assert _call(client)["stopReason"] == STOP_ALL_REASON
        assert _control(client, "resume", CLEAR)["frozen_sessions"] == 2
        assert _call(client)["stopReason"] == STOP_SESSION_REASON
        assert "Loop Breaker" in _call(client, session=OTHER)["stopReason"]
        assert _call(client, session="session-c") == {}

        _control(client, "stop", STOP_ALL)
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert _call(client)["stopReason"] == STOP_ALL_REASON
        _control(client, "resume", CLEAR)
        assert _call(client) == {}


def test_clearing_nothing_is_a_conflict_without_a_receipt(tmp_path: Path) -> None:
    """``409`` when not halted or not frozen; the denial count of a live session is kept."""
    app = _app(tmp_path)
    with TestClient(app) as client:
        _call(client, "WebFetch")
        assert _admin(client, "resume", CLEAR).status_code == 409
        assert _admin(client, f"sessions/{SESSION}/unfreeze", CLEAR).status_code == 409
        assert _admin(client, "sessions/unknown/unfreeze", CLEAR).status_code == 409
        assert app.state.scheduler.session_state(SESSION).consecutive_denials == 1
    assert not _controls(tmp_path / "audit.jsonl")


@pytest.mark.parametrize(
    "body",
    [
        {"scope": "all", "operator": "alice"},
        {**STOP_ALL, "reason": " \n\t\u200b "},
        {**STOP_ALL, "scope": "everything"},
        {**STOP_ALL, "session_id": SESSION},
        {"scope": "session", "reason": REASON, "operator": "alice"},
        {**STOP_ONE, "session_id": ""},
        {**STOP_ALL, "extra": 1},
    ],
)
def test_invalid_stop_bodies_change_nothing(tmp_path: Path, body: dict[str, Any]) -> None:
    """Reject them with ``422``."""
    with TestClient(_app(tmp_path)) as client:
        assert _admin(client, "stop", body).status_code == 422
        assert _call(client) == {}
    assert not _halt_file().exists()


# --------------------------------------------------------------------------- §29.4 persistence


def test_human_stops_survive_a_restart(tmp_path: Path) -> None:
    """A restart never lifts a halt; the state file is private and goes once all is cleared."""
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ALL)
        _control(client, "stop", STOP_ONE)
        if os.name == "posix":
            assert stat.S_IMODE(_halt_file().stat().st_mode) == 0o600
    with TestClient(_app(tmp_path)) as client:
        assert _call(client, session=OTHER)["stopReason"] == STOP_ALL_REASON
        _control(client, "resume", CLEAR)
    with TestClient(_app(tmp_path)) as client:
        assert _call(client, session=OTHER) == {}
        assert _call(client)["stopReason"] == STOP_SESSION_REASON
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
    assert not _halt_file().exists()
    assert len(_controls(tmp_path / "audit.jsonl")) == 4  # restoring writes no receipt


@pytest.mark.parametrize("content", ["{not json", "[]", '{"version": 99}', '{"version": 1}'])
def test_a_malformed_halt_file_fails_closed(tmp_path: Path, content: str) -> None:
    """Unreadable state means a global stop, which ``resume`` can clear."""
    _run_dir().mkdir(parents=True)
    _halt_file().write_text(content, encoding="utf-8")
    with TestClient(_app(tmp_path)) as client:
        assert _call(client)["stopReason"] == STOP_ALL_REASON
        _control(client, "resume", CLEAR)
        assert _call(client) == {}


def test_a_stop_holds_and_a_resume_fails_without_an_audit_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every failure to record an action leaves the agents stopped."""

    def broken(self: AuditSink, *args: Any, **kwargs: Any) -> Any:
        raise OSError("disk full")

    app = _app(tmp_path)
    with TestClient(app) as client:
        with monkeypatch.context() as patch:
            patch.setattr(AuditSink, "_append", broken)
            assert _control(client, "stop", STOP_ALL)["receipt"] is None
            assert app.state.scheduler.human_stop(SESSION) is not None
            assert _admin(client, "resume", CLEAR).status_code == 500
        assert _stopped(_call(client))
        assert _halt_file().exists()
        _control(client, "resume", CLEAR)
        assert _call(client) == {}


# --------------------------------------------------------------------------- §29.5 audit receipts


@pytest.mark.parametrize("signed", [True, False])
def test_receipts_are_chained_and_verify(tmp_path: Path, signed: bool) -> None:
    """The three receipts carry pinned metadata and verify, with and without signing."""
    keys = tmp_path / "keys"
    assert _cli("audit-keygen", "--out-dir", str(keys))[0] == 0
    [public] = [p for p in keys.iterdir() if b"PUBLIC KEY" in p.read_bytes()]
    [private] = [p for p in keys.iterdir() if b"PRIVATE KEY" in p.read_bytes()]
    audit = {"sign": signed, **({"key_file": str(private)} if signed else {})}
    log = tmp_path / "audit.jsonl"
    with TestClient(_app(tmp_path, audit=audit)) as client:
        _call(client)
        receipts = [_control(client, "stop", STOP_ALL)["receipt"]]
        _call(client)
        receipts.append(_control(client, "stop", STOP_ONE)["receipt"])
        receipts.append(_control(client, "resume", CLEAR)["receipt"])
        receipts.append(_control(client, f"sessions/{SESSION}/unfreeze", CLEAR)["receipt"])
        _call(client)

    lines = log.read_text(encoding="utf-8").splitlines()
    assert all((json.loads(x).get("payloadType") == DSSE_PAYLOAD_TYPE) is signed for x in lines)
    assert [r["seq"] for r in receipts] == [2, 4, 5, 6]
    assert [r["entry_digest"] for r in receipts] == [line_digest(lines[i]) for i in (1, 3, 4, 5)]
    option = ("--public-key", str(public)) if signed else ("--chain-only",)
    code, out, err = _cli("verify-audit", str(log), *option)
    assert (code, err) == (0, "")
    assert out.startswith("OK: 7 line(s)")

    policy_sha256 = hashlib.sha256((tmp_path / "gate.yaml").read_bytes()).hexdigest()
    controls = _controls(log)
    seen = [(p["action"], p["human_control"]["scope"], p["session_id"]) for p in controls]
    assert seen == [
        ("human_stop", "all", None),
        ("human_stop", "session", SESSION),
        ("human_resume", "all", None),
        ("human_unfreeze", "session", SESSION),
    ]
    for predicate in controls:
        assert set(predicate["human_control"]) == {"operator", "scope", "policy_sha256"}
        assert predicate["human_control"]["operator"] == "alice"
        assert predicate["human_control"]["policy_sha256"] == policy_sha256
        assert (predicate["actor"], predicate["gate"]) == ("human", "human-stop")
        assert (predicate["rule_id"], predicate["shadow"]) == (RULE, False)
        assert predicate["decision"] is predicate["stage"] is predicate["hook_stage"] is None
        assert predicate["target_summary"] == f"scope: {predicate['human_control']['scope']}"
    assert [p["reason"] for p in controls] == [REASON, REASON, "reviewed", "reviewed"]
    for statement in _statements(log):
        assert_in_toto_statement(statement)


def test_verify_audit_modes(tmp_path: Path) -> None:
    """``--chain-only`` finds a removed receipt; one of the two modes is always required."""
    log = tmp_path / "audit.jsonl"
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ALL)
        _control(client, "resume", CLEAR)
        _call(client)
    first, _, last = log.read_text(encoding="utf-8").splitlines()
    log.write_text(f"{first}\n{last}\n", encoding="utf-8")
    code, _, err = _cli("verify-audit", str(log), "--chain-only")
    assert code == 1 and "chain broken" in err
    assert _cli("verify-audit", str(log))[0] == 2
    assert _cli("verify-audit", str(log), "--chain-only", "--public-key", "x")[0] == 2


def test_receipt_text_is_bounded_and_single_line(tmp_path: Path) -> None:
    """Control characters, line breaks and overlong text never reach the log."""
    noisy = "  leak\r\n\x1b[31m in\u202e prod  " + "x" * 500
    body = {"scope": "all", "reason": noisy, "operator": "al\nice" + "y" * 100}
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", body)
        _control(client, "stop", {**STOP_ALL, "operator": "\n"})
    first, second = _controls(tmp_path / "audit.jsonl")
    assert first["reason"].startswith("leak [31m in prod x")
    assert len(first["reason"]) == 200 and first["reason"].isprintable()
    assert first["human_control"]["operator"] == ("al ice" + "y" * 100)[:64]
    assert second["human_control"]["operator"] == "unknown"


def test_audit_summary_ignores_control_receipts(tmp_path: Path) -> None:
    """``gate audit`` counts decisions only."""
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ALL)
        _call(client)
        _control(client, "resume", CLEAR)
    code, out, err = _cli("audit", str(tmp_path / "audit.jsonl"), "--json")
    assert code == 0, err
    summary = json.loads(out)
    assert (summary["total"], summary["decisions"]["ESCALATE"]) == (1, 1)
    assert summary["top_rules"] == [{"rule_id": RULE, "count": 1}]


# --------------------------------------------------------------------------- §29.6 observability


def test_control_actions_emit_security_logs(tmp_path: Path) -> None:
    """High-severity records point at the audit line, without operator, reason or session id."""
    otel = _Telemetry()
    with TestClient(_app(tmp_path, otel=otel)) as client:
        answers = [
            _control(client, "stop", STOP_ALL),
            _control(client, "resume", CLEAR),
            _control(client, "stop", STOP_ONE),
            _control(client, f"sessions/{SESSION}/unfreeze", CLEAR),
        ]
    records = [r for r in otel.logs() if r.body == "gate.security"]
    assert [r.severity_text for r in records] == ["ERROR"] * 4
    policy_sha256 = hashlib.sha256((tmp_path / "gate.yaml").read_bytes()).hexdigest()
    for record, answer in zip(records, answers, strict=True):
        expected = {
            "event": answer["action"],
            "scope": answer["scope"],
            "rule_id": RULE,
            "policy_sha256": policy_sha256,
            **answer["receipt"],
        }
        if answer["scope"] == "session":
            expected["session_id_hash"] = _session_hash(SESSION)
        assert dict(record.attributes) == expected


def test_metrics_reflect_stops(tmp_path: Path) -> None:
    """``gate.sessions.frozen`` follows stops; stopped calls count as decisions."""
    otel = _Telemetry()

    def frozen() -> int:
        value: int = otel.points()["gate.sessions.frozen"][0].value
        return value

    with TestClient(_app(tmp_path, otel=otel)) as client:
        _call(client)
        _call(client, session=OTHER)
        assert frozen() == 0
        _control(client, "stop", {**STOP_ONE, "session_id": "unseen"})
        assert frozen() == 1
        _control(client, "stop", STOP_ONE)
        assert frozen() == 2
        _control(client, "stop", STOP_ALL)
        assert frozen() == 3  # both sessions in memory, plus the unseen one
        _call(client)
        _control(client, "resume", CLEAR)
        assert frozen() == 2
        points = otel.points()["gate.decisions.total"]
    counted = {point.attributes["gate"]: point for point in points}
    stopped = counted["human-stop"]
    assert stopped.value == 1
    assert dict(stopped.attributes) == {
        "decision": "ESCALATE",
        "stage": "deterministic",
        "gate": "human-stop",
    }


def test_status_shows_a_halt_only_while_one_is_active(tmp_path: Path) -> None:
    """``gate status`` adds ``halt`` from the state file; its other keys never change."""
    policy = ("--policy", str(tmp_path / "gate.yaml"))

    def status(*options: str) -> tuple[int, str]:
        code, out, err = _cli("status", *policy, *options, spawner=FakeSpawner())
        assert code == 3, err
        return code, out

    with TestClient(_app(tmp_path)) as client:
        assert "halt" not in json.loads(status("--json")[1])
        _control(client, "stop", STOP_ONE)
        assert json.loads(status("--json")[1])["halt"] == {"all": None, "sessions": 1}
        _control(client, "stop", STOP_ALL)
        halt = json.loads(status("--json")[1])["halt"]
        assert (halt["sessions"], set(halt["all"])) == (1, {"reason", "operator", "since"})
        assert (halt["all"]["reason"], halt["all"]["operator"]) == (REASON, "alice")
        assert "halt" in status()[1] and REASON in status()[1]
        _control(client, "resume", CLEAR)
        _control(client, f"sessions/{SESSION}/unfreeze", CLEAR)
        assert "halt" not in json.loads(status("--json")[1])


# --------------------------------------------------------------------------- §29.7 CLI


def test_cli_controls_a_running_daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Stop, resume and unfreeze end to end; the operator is the OS user, no token is printed."""
    monkeypatch.setattr("getpass.getuser", lambda: "alice")
    odd = "team/a b?#"
    printed = ""
    with TestClient(_app(tmp_path)) as client:
        for argv, session, stopped in (
            (("stop", "--all", "--reason", REASON), OTHER, True),
            (("resume", "--reason", REASON), OTHER, False),
            (("stop", "--session", odd, "--reason", REASON), odd, True),
            (("session", "unfreeze", odd, "--reason", REASON), odd, False),
        ):
            code, out, err = _cli(*argv, http_client=client)
            assert code == 0, err
            assert _stopped(_call(client, session=session)) is stopped
            printed += out + err
        assert _token() not in printed
    controls = _controls(tmp_path / "audit.jsonl")
    assert [p["session_id"] for p in controls] == [None, None, odd, odd]
    assert {p["human_control"]["operator"] for p in controls} == {"alice"}


def test_cli_resume_mentions_sessions_that_stay_frozen(tmp_path: Path) -> None:
    """The operator learns that ``resume`` was not enough for them."""
    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ONE)
        _control(client, "stop", STOP_ALL)
        code, out, _ = _cli("resume", "--reason", REASON, http_client=client)
    assert code == 0
    assert "1 session" in out and "gate session unfreeze" in out


@pytest.mark.parametrize("variable", ["CLAUDECODE", "GEMINI_CLI"])
@pytest.mark.parametrize("argv", CONTROL_COMMANDS)
def test_cli_refuses_in_an_agent_shell(
    monkeypatch: pytest.MonkeyPatch, variable: str, argv: tuple[str, ...]
) -> None:
    """Exit ``2`` before any request, naming the variable."""
    _module("gate.admin_token").create_token(_run_dir())
    monkeypatch.setenv(variable, "1")
    http = _RecordingHttp()
    code, out, err = _cli(*argv, http_client=http)
    assert (code, out, http.posts) == (2, "", [])
    assert variable in err


@pytest.mark.parametrize(
    ("argv", "needle"),
    [
        (("stop", "--all"), "--reason"),
        (("stop", "--reason", REASON), "--all"),
        (("stop", "--all", "--session", SESSION, "--reason", REASON), "not allowed with"),
        (("stop", "--all", "--reason", "  "), "reason"),
        (("stop", "--session", "", "--reason", REASON), "session"),
        (("resume",), "--reason"),
        (("resume", "--reason", ""), "reason"),
        (("session", "unfreeze", SESSION), "--reason"),
        (("session", "unfreeze", SESSION, "--reason", " "), "reason"),
        (("session", "unfreeze", "--reason", REASON), "session_id"),
        (("resume", "--reason", REASON, "--daemon-url", "http://192.0.2.1:8000"), "http"),
    ],
)
def test_cli_usage_errors(argv: tuple[str, ...], needle: str) -> None:
    """Exit ``2`` without a request; the token never crosses the network in plaintext."""
    _module("gate.admin_token").create_token(_run_dir())
    http = _RecordingHttp()
    code, _, err = _cli(*argv, http_client=http)
    assert (code, http.posts) == (2, [])
    assert needle in err and "invalid choice" not in err


@pytest.mark.parametrize("argv", CONTROL_COMMANDS)
def test_cli_reports_an_unusable_daemon(tmp_path: Path, argv: tuple[str, ...]) -> None:
    """Exit ``1`` cleanly: no token file, unreachable, or a rejected token."""
    http = _RecordingHttp(status=None)
    code, _, err = _cli(*argv, http_client=http)
    assert (code, http.posts) == (1, [])
    assert "admin.token" in err

    token = _module("gate.admin_token").create_token(_run_dir())
    code, _, err = _cli(*argv, http_client=http)
    assert code == 1 and "cannot reach" in err and token not in err
    [(url, request)] = http.posts
    assert url.startswith(f"{DAEMON}/admin/")
    assert request["headers"]["Authorization"] == f"Bearer {token}"

    with TestClient(_app(tmp_path)) as client:
        _module("gate.admin_token").create_token(_run_dir())  # another daemon's token
        code, _, err = _cli(*argv, http_client=client)
        assert code == 1 and "401" in err and "Traceback" not in err
        assert _call(client) == {}


def test_cli_exits_1_when_there_is_nothing_to_clear(tmp_path: Path) -> None:
    """``resume`` and ``unfreeze`` say so instead of pretending success."""
    with TestClient(_app(tmp_path)) as client:
        for argv in CONTROL_COMMANDS[1:]:
            code, out, err = _cli(*argv, http_client=client)
            assert (code, out) == (1, "") and "not" in err


def test_cli_client_ignores_proxies(monkeypatch: pytest.MonkeyPatch) -> None:
    """The default client would otherwise hand the token to ``HTTP_PROXY``."""
    _module("gate.admin_token").create_token(_run_dir())
    seen: list[bytes] = []
    with socket.socket() as proxy, socket.socket() as closed:
        proxy.bind(("127.0.0.1", 0))
        proxy.listen()
        proxy.settimeout(0.2)
        closed.bind(("127.0.0.1", 0))  # bound but not listening: connections are refused
        for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
            monkeypatch.setenv(name, f"http://127.0.0.1:{proxy.getsockname()[1]}")
        for name in ("NO_PROXY", "no_proxy"):
            monkeypatch.delenv(name, raising=False)
        url = f"http://127.0.0.1:{closed.getsockname()[1]}"
        code, _, err = _cli("resume", "--reason", REASON, "--daemon-url", url)
        with contextlib.suppress(TimeoutError):
            connection, _ = proxy.accept()
            connection.close()
            seen.append(b"proxied")
    assert code == 1 and "cannot reach" in err
    assert seen == []


# --------------------------------------------------------------------------- Green additions


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("Bash", {"command": "echo a#b; gate resume --reason x"}),
        ("Bash", {"command": "echo a#b; cat '{run}/halt.json'"}),
        ("Bash", {"command": "gate \\\nresume --reason x"}),
        ("Bash", {"command": "echo $(gate resume --reason x)"}),
        ("Bash", {"command": "bash -c \"cat '{run}/halt.json'\""}),
        ("Bash", {"command": "python -c \"print(open('{run}/admin.token').read())\""}),
        ("Bash", {"command": "cat '/{run}/halt.json'"}),
        ("Bash", {"command": "cat '{config}'/{{run,x}}/h*"}),
        ("Bash", {"command": "cat run/adm*"}),
        ("Bash", {"command": "tar cf x.tar --directory='{run}' ."}),
        ("Grep", {"pattern": ".", "glob": "**/admin.token"}),
        ("mcp__fs__read_multiple_files", {"paths": ["{run}/halt.json"]}),
        ("mcp__fs__copy", {"source": "{run}/halt.json", "destination": "/tmp/x"}),
    ],
)
def test_other_spellings_of_the_control_plane_are_denied(
    action: str, payload: dict[str, Any]
) -> None:
    """Shell syntax and unusual argument names do not hide the path or the command."""
    names = {"run": _run_dir().as_posix(), "config": _config_dir().as_posix()}

    def fill(value: Any) -> Any:
        if isinstance(value, list):
            return [fill(item) for item in value]
        return value.format(**names)

    verdict = _self_protect_verdict(action, {key: fill(value) for key, value in payload.items()})
    assert verdict is not None
    assert verdict.rule_id == SELF_PROTECT


def test_the_default_config_directory_is_protected(monkeypatch: pytest.MonkeyPatch) -> None:
    """``~``, relative tails and Git Bash drive paths all reach the same directory."""
    monkeypatch.delenv("GATE_CONFIG_DIR")
    monkeypatch.delenv("XDG_CONFIG_HOME", raising=False)
    for command in (
        "cat ~/.config/gate/run/halt.json",
        "cat $HOME/.config/gate/run/x" if os.name == "posix" else "cat ~/.config/gate/run/x",
        "cd && rm .config/gate/run/halt.json",
    ):
        verdict = _self_protect_verdict("Bash", {"command": command})
        assert verdict is not None and verdict.rule_id == SELF_PROTECT, command
    monkeypatch.setattr("gate.control_plane._roots", lambda: {"c:/users/u/.config/gate"})
    for path in (
        "/c/Users/u/.config/gate/run/halt.json",
        "/C:/Users/u/.config/gate/run/halt.json",
        "\\\\?\\C:\\Users\\u\\.config\\gate\\run",
    ):
        verdict = _self_protect_verdict("Read", {"file_path": path})
        assert verdict is not None and verdict.rule_id == SELF_PROTECT, path


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("Bash", {"command": "rm -rf dist/* && ls */* *.py"}),
        ("Bash", {"command": "ls /repo/*/*"}),
        ("Bash", {"command": "cd ~ && ls"}),
        ("Bash", {"command": "echo 'the gate session was long'"}),
        ("Write", {"file_path": "docs/a.md", "content": "/x\nsee admin.token"}),
        ("mcp__http__get", {"url": "https://x.example/run/admin"}),
    ],
)
def test_ordinary_wildcards_and_text_are_not_caught(action: str, payload: dict[str, str]) -> None:
    """The new checks need a real reference to the control plane."""
    assert _self_protect_verdict(action, payload) is None


def test_a_resume_that_cannot_be_saved_is_corrected_in_the_log(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The agents stay stopped, and a second receipt says the resume did not take effect."""

    def broken(self: Any, state: Any) -> None:
        raise OSError("read-only file system")

    with TestClient(_app(tmp_path)) as client:
        _control(client, "stop", STOP_ALL)
        with monkeypatch.context() as patch:
            patch.setattr(_module("gate.halt").HaltStore, "save", broken)
            assert _admin(client, "resume", CLEAR).status_code == 500
            assert _control(client, "stop", STOP_ONE)["persisted"] is False
        assert _call(client)["stopReason"] == STOP_ALL_REASON
    actions = [(p["action"], p["reason"]) for p in _controls(tmp_path / "audit.jsonl")]
    assert actions[1:3] == [
        ("human_resume", "reviewed"),
        ("human_stop", "not lifted: state not saved"),
    ]


def test_cli_reaches_a_daemon_that_listens_everywhere() -> None:
    """A recorded ``0.0.0.0`` is contacted over loopback instead of being refused."""
    _module("gate.admin_token").create_token(_run_dir())
    state = {"pid": 1, "host": "0.0.0.0", "port": 8123, "url": "http://0.0.0.0:8123"}
    (_run_dir() / "gate-daemon.json").write_text(json.dumps(state), encoding="utf-8")
    http = _RecordingHttp(status=None)
    assert _cli("stop", "--all", "--reason", REASON, http_client=http)[0] == 1
    assert http.posts[0][0] == "http://127.0.0.1:8123/admin/stop"


def test_a_real_daemon_process_can_be_stopped(tmp_path: Path) -> None:
    """The entry point serves on the port it claimed, and the default CLI client reaches it."""
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    env = {
        **os.environ,
        "GATE_CONFIG": str(_policy(tmp_path)),
        "GATE_AUDIT_PATH": str(tmp_path / "audit.jsonl"),
        "GATE_HOST": "127.0.0.1",
        "GATE_PORT": str(port),
    }
    url = f"http://127.0.0.1:{port}"
    call = {"session_id": SESSION, "tool_name": "Glob", "tool_input": {}}
    with (tmp_path / "daemon.log").open("wb") as log:
        daemon = subprocess.Popen(
            [sys.executable, "-m", "gate.main"], env=env, stdout=log, stderr=log
        )
        try:
            with httpx.Client(trust_env=False, timeout=30) as client:
                deadline = time.monotonic() + 60
                while True:
                    try:
                        answer = client.post(f"{url}/hook/claude/pre-tool", json=call)
                        break
                    except httpx.TransportError:
                        assert daemon.poll() is None and time.monotonic() < deadline
                        time.sleep(0.1)
                assert answer.json() == {}
                argv = ("stop", "--all", "--reason", REASON, "--daemon-url", url)
                code, _, err = _cli(*argv)
                assert code == 0, err
                assert _stopped(client.post(f"{url}/hook/claude/pre-tool", json=call).json())
        finally:
            daemon.terminate()
            daemon.wait(timeout=30)
    if os.name == "posix":  # Windows has no graceful terminate, so the file may stay there
        assert not _token_file().exists()
    assert _halt_file().exists()
