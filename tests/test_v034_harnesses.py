"""Cursor, Codex CLI and Antigravity through one policy (``SPEC.md`` §32).

Payloads and replies follow the vendors' published hook contracts. The requests go through the
real app; ``gate hook`` talks to it over a loopback socket.
"""

from __future__ import annotations

import io
import json
import os
import subprocess
import sys
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gate import cli, main
from gate.scheduler import Scheduler
from gate.templates import starter_policy

pytestmark = pytest.mark.zero_key_default
CANARY = "sk-canary-0451"
CLIENTS = ("cursor", "codex", "antigravity")
Json = dict[str, Any]


@pytest.fixture
def app(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    """Serve the ``coding`` starter policy plus one tagger and one rule per tool family."""
    monkeypatch.setenv("GATE_CONFIG_DIR", str(tmp_path / "config"))
    policy = starter_policy("coding", None)
    unit = policy["security_unit"]
    unit["labels"] = {"TICKET": {"description": "Text from the ticket system."}}
    tickets = [{"tool": "mcp__tickets__read"}]
    unit["taggers"] = [
        {"id": "tickets", "labels": ["TICKET"], "scope": ["session"], "match": tickets}
    ]
    prod = [{"tool": "Write|Edit", "target_glob": ["prod/**"]}]
    unit["rules"].append({"id": "no-prod", "decision": "DENY", "match": prod})
    path = tmp_path / "gate.yaml"
    path.write_text(yaml.safe_dump(policy), encoding="utf-8")
    created = main.create_app(config_path=path, audit_path=tmp_path / "audit.jsonl")
    with TestClient(created) as client:
        yield client


def _post(app: TestClient, client: str, route: str, body: Json) -> Json:
    response = app.post(f"/hook/{client}/{route}", json=body)
    assert response.status_code == 200, response.text
    reply = response.json()
    assert isinstance(reply, dict)
    return reply


def _scheduler(app: TestClient) -> Scheduler:
    scheduler = app.app.state.scheduler  # type: ignore[attr-defined]
    assert isinstance(scheduler, Scheduler)
    return scheduler


def _cursor(tool: str, args: Json, **extra: Any) -> Json:
    event = {"hook_event_name": "preToolUse", "conversation_id": "s1", "cwd": "/w"}
    return {**event, "user_email": CANARY, "tool_name": tool, "tool_input": args, **extra}


def _codex(tool: str, args: Json, **extra: Any) -> Json:
    event = {"hook_event_name": "PreToolUse", "session_id": "s1", "turn_id": "t", "cwd": "/w"}
    return {**event, "tool_name": tool, "tool_input": args, "tool_use_id": "u", **extra}


def _antigravity(tool: str, args: Json, **extra: Any) -> Json:
    event = {"hookEventName": "PreToolUse", "conversationId": "s1", "rootConversationId": "s1"}
    return {**event, "stepIdx": 1, "toolCall": {"id": "c", "name": tool, "args": args}, **extra}


def _shell(client: str, command: str) -> Json:
    if client == "cursor":
        return _cursor("Shell", {"command": command, "working_directory": "/w"})
    if client == "codex":
        return _codex("Bash", {"command": command})
    return _antigravity("run_command", {"CommandLine": command, "WaitMsBeforeAsync": 5})


def _denied(client: str, reply: Json) -> str:
    """Return the reason of a reply that is exactly the client's deny contract."""
    if client == "cursor":
        assert set(reply) == {"permission", "user_message", "agent_message"}
        assert (reply["permission"], reply["user_message"]) == ("deny", reply["agent_message"])
        return str(reply["agent_message"])
    if client == "codex":
        assert set(reply) == {"hookSpecificOutput"}
        output = reply["hookSpecificOutput"]
        assert set(output) == {"hookEventName", "permissionDecision", "permissionDecisionReason"}
        assert (output["hookEventName"], output["permissionDecision"]) == ("PreToolUse", "deny")
        return str(output["permissionDecisionReason"])
    assert set(reply) == {"decision", "reason"} and reply["decision"] == "deny"
    return str(reply["reason"])


ALLOWED: dict[str, Json] = {
    "cursor": {"permission": "allow"},
    "codex": {},  # Codex rejects an explicit "allow", and a rejected reply fails open
    "antigravity": {"decision": "allow"},
}


def _decisions(client: str, app: TestClient, tmp_path: Path, edits: list[Json]) -> None:
    assert _post(app, client, "pre-tool", _shell(client, "git status")) == ALLOWED[client]
    ask = _denied(client, _post(app, client, "pre-tool", _shell(client, "rm src/app.py")))
    deny = _denied(client, _post(app, client, "pre-tool", _shell(client, f"rm gate.yaml {CANARY}")))
    assert "human approval" in ask and deny != ask
    assert _post(app, client, "pre-tool", _shell(client, "git status")) == ALLOWED[client]
    for edit in edits:
        assert _denied(client, _post(app, client, "pre-tool", edit)) == deny
        assert _post(app, client, "pre-tool", _shell(client, "git status")) == ALLOWED[client]
    log = (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    assert CANARY not in log
    assert '"no-prod"' in log and '"rm-needs-approval"' in log


def test_cursor_decisions(app: TestClient, tmp_path: Path) -> None:
    """Shell, file and MCP calls get Cursor's allow/deny reply; ``ASK`` denies."""
    _decisions("cursor", app, tmp_path, [_cursor("Delete", {"file_path": "/w/prod/db.sql"})])
    mcp = {"hook_event_name": "beforeMCPExecution", "conversation_id": "s1", "command": "npx x"}
    call = {**mcp, "tool_name": "post_message", "mcp_server_name": "slack"}
    assert (
        _post(app, "cursor", "pre-tool", {**call, "tool_input": '{"to": "a"}'})
        == (ALLOWED["cursor"])
    )
    assert '"mcp__slack__post_message"' in (tmp_path / "audit.jsonl").read_text(encoding="utf-8")
    response = app.post("/hook/cursor/pre-tool", json={**call, "tool_input": "not json"})
    assert response.status_code == 422


def test_codex_decisions(app: TestClient, tmp_path: Path) -> None:
    """Every file of an ``apply_patch`` call is checked; an unreadable patch is refused."""
    patch = (
        "*** Begin Patch\n*** Add File: src/ok.py\n+x = 1\n*** Update File: src/a.py\n"
        f"*** Move to: prod/a.py\n@@\n-old\n+{CANARY}\n*** End Patch"
    )
    delete = "*** Begin Patch\n*** Delete File: prod/b.py\n*** End Patch"
    edits = [_codex("apply_patch", {"command": text}) for text in (patch, delete)]
    _decisions("codex", app, tmp_path, edits)
    bad = app.post("/hook/codex/pre-tool", json=_codex("apply_patch", {"command": "?"}))
    assert bad.status_code == 422


def test_antigravity_decisions(app: TestClient, tmp_path: Path) -> None:
    """``run_command``, ``write_file`` and ``edit_file`` meet the policy's names."""
    edits = [
        _antigravity("write_file", {"Path": "/w/prod/a.py", "Content": CANARY}),
        _antigravity("edit_file", {"Path": "prod/a.py", "Target": "a", "Replacement": "b"}),
    ]
    _decisions("antigravity", app, tmp_path, edits)


def _tainted_then_frozen(client: str, app: TestClient, after: Json) -> str:
    """Check that a ticket read taints the session and three denials freeze it."""
    _post(app, client, "post-tool", after)
    state = _scheduler(app).session_state(f"{client}:s1")
    assert state is not None and state.provenance[-1].taint_flags == ("TICKET",)
    assert CANARY not in state.provenance[-1].model_dump_json()
    replies = [
        _denied(client, _post(app, client, "pre-tool", _shell(client, "rm gate.yaml")))
        for _ in range(4)
    ]
    assert "frozen for human review" in replies[-1] and replies[-1] != replies[0]
    return replies[-1]


def test_cursor_taint_and_escalation(app: TestClient) -> None:
    """An MCP result taints; a frozen session also refuses the next prompt."""
    prompt = {"hook_event_name": "beforeSubmitPrompt", "conversation_id": "s1", "prompt": "hi"}
    assert _post(app, "cursor", "prompt", prompt) == {"continue": True}
    after = {"hook_event_name": "afterMCPExecution", "conversation_id": "s1", "tool_name": "read"}
    result = {"mcp_server_name": "tickets", "tool_input": "{}", "result_json": f'["{CANARY}"]'}
    reason = _tainted_then_frozen("cursor", app, {**after, **result})
    assert _post(app, "cursor", "prompt", prompt) == {"continue": False, "user_message": reason}


def test_codex_taint_and_escalation(app: TestClient) -> None:
    """An MCP result taints; ``continue: false`` is sent only where Codex supports it."""
    after = _codex("mcp__tickets__read", {}, hook_event_name="PostToolUse", tool_response=CANARY)
    assert _post(app, "codex", "post-tool", after) == {}
    reason = _tainted_then_frozen("codex", app, after)
    stop = {"continue": False, "stopReason": reason}
    assert _post(app, "codex", "post-tool", after) == stop
    prompt = {"hook_event_name": "UserPromptSubmit", "session_id": "s1", "prompt": "hi"}
    assert _post(app, "codex", "prompt", prompt) == stop


def test_antigravity_taint_and_escalation(app: TestClient) -> None:
    """Subagents share the root session, but only a top-level prompt is the user's."""
    url = "https://docs.example/a"
    prompt = {"hookEventName": "PreInvocation", "conversationId": "sub", "rootConversationId": "s1"}
    fetch = _shell("antigravity", f"curl {url}")
    assert _post(app, "antigravity", "prompt", {**prompt, "lastUserInput": url}) == {}
    _denied("antigravity", _post(app, "antigravity", "pre-tool", fetch))
    typed = {**prompt, "conversationId": "s1", "lastUserInput": url}
    assert _post(app, "antigravity", "prompt", typed) == {}
    assert _post(app, "antigravity", "pre-tool", fetch) == {"decision": "allow"}

    args = {"ServerName": "tickets", "ToolName": "read", "Arguments": {}}
    after = _antigravity("call_mcp_tool", args, hookEventName="PostToolUse", result=CANARY)
    reason = _tainted_then_frozen("antigravity", app, {**after, "conversationId": "sub"})
    stopped = _post(app, "antigravity", "prompt", typed)
    assert stopped["terminationBehavior"] == "terminate" and reason in json.dumps(stopped)


def test_sessions_of_different_harnesses_never_mix(app: TestClient) -> None:
    """The same raw id is one session per harness; Claude and Gemini ids stay unprefixed."""
    for _ in range(3):
        _post(app, "cursor", "pre-tool", _shell("cursor", "rm gate.yaml"))
    states = {name: _scheduler(app).session_state(name) for name in ("cursor:s1", "s1")}
    assert states["cursor:s1"] is not None and states["cursor:s1"].frozen
    assert states["s1"] is None
    for client in ("codex", "antigravity"):
        assert _post(app, client, "pre-tool", _shell(client, "git status")) == ALLOWED[client]
    gemini = {"session_id": "s1", "tool_name": "Bash", "tool_input": {"command": "git status"}}
    assert app.post("/hook/gemini/before-tool", json=gemini).json() == {"decision": "allow"}
    claude = {**gemini, "hook_event_name": "PreToolUse"}
    assert app.post("/hook/claude/pre-tool", json=claude).status_code == 200
    assert _scheduler(app).session_state("s1") is not None


def test_agents_cannot_edit_the_new_hook_files(app: TestClient) -> None:
    """The files ``gate init --client`` writes are self-protected, whichever agent asks."""
    for path in (".cursor/hooks.json", "/h/.codex/config.toml", ".agents/hooks.json"):
        event = {"session_id": path, "tool_name": "Write", "tool_input": {"file_path": path}}
        assert app.post("/hook/gemini/before-tool", json=event).json()["decision"] == "deny"
    skill = {"session_id": "k", "tool_name": "Write", "tool_input": {"file_path": ".agents/a.md"}}
    assert app.post("/hook/gemini/before-tool", json=skill).json() == {"decision": "allow"}


# --------------------------------------------------------------------------- gate hook


@pytest.fixture
def daemon(app: TestClient) -> Iterator[str]:
    """Expose the app on a loopback socket."""

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            body = self.rfile.read(int(self.headers["Content-Length"]))
            reply = app.post(self.path, content=body, headers={"Content-Type": "application/json"})
            self.send_response(reply.status_code)
            self.end_headers()
            self.wfile.write(reply.content)

        def log_message(self, format: str, *args: Any) -> None:
            """Stay quiet."""

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()
    server.server_close()
    thread.join()


class _Hook:
    """Run ``gate hook`` with an event on stdin."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
        self.monkeypatch = monkeypatch
        self.capsys = capsys

    def __call__(self, client: str, stdin: Json | bytes, url: str) -> tuple[Json, str]:
        """Return the only JSON object on stdout, and stderr; the exit code must be 0."""
        raw = stdin if isinstance(stdin, bytes) else json.dumps(stdin).encode()
        self.monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(io.BytesIO(raw)))
        argv = ["hook", "--client", client, "--daemon-url", url, "--timeout", "5"]
        assert cli.main(argv) == 0
        out, err = self.capsys.readouterr()
        reply = json.loads(out)
        assert isinstance(reply, dict)
        return reply, err


@pytest.fixture
def hook(monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> _Hook:
    """Return the runner."""
    return _Hook(monkeypatch, capsys)


def test_hook_prints_the_clients_reply_only(
    hook: _Hook, daemon: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Allow, deny and prompt replies are passed on, also behind a proxy and with a BOM."""
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:9")
    prompts = {"cursor": {"continue": True}, "codex": {}, "antigravity": {}}
    names = {"cursor": "beforeSubmitPrompt", "codex": "UserPromptSubmit"}
    for client in CLIENTS:
        allowed = b"\xef\xbb\xbf" + json.dumps(_shell(client, "git status")).encode()
        assert hook(client, allowed, daemon) == (ALLOWED[client], "")
        reply, err = hook(client, _shell(client, "rm gate.yaml"), daemon)
        assert "GATE security policy" in _denied(client, reply) and err == ""
        event = {"hook_event_name": names.get(client), "hookEventName": "PreInvocation"}
        assert hook(client, {**event, "prompt": "hi"}, daemon) == (prompts[client], "")


def test_hook_denies_when_the_daemon_is_unreachable(hook: _Hook) -> None:
    """A tool call is denied and says why on stderr; a lost result is withheld or stops."""
    for client in CLIENTS:
        reply, err = hook(client, _shell(client, f"echo {CANARY}"), "http://127.0.0.1:1")
        assert _denied(client, reply) and "gate up" in err
        assert CANARY not in json.dumps(reply) + err
    after = _codex("Bash", {}, hook_event_name="PostToolUse")
    assert hook("codex", after, "http://127.0.0.1:1")[0]["continue"] is False


def test_hook_denies_malformed_input(hook: _Hook, daemon: str) -> None:
    """Input that is no event, and an event the daemon rejects, are denied."""
    for client in CLIENTS:
        for raw in (b"", b"\xff{", b"[1]", b"{}", b'{"hook_event_name": "new"}'):
            reply, err = hook(client, raw, daemon)
            assert _denied(client, reply) and err
    broken = {"hook_event_name": "preToolUse", "tool_input": 7}
    assert _denied("cursor", hook("cursor", broken, daemon)[0])


def test_installed_hook_command_starts_without_the_rest_of_the_cli() -> None:
    """The console script answers in a fresh process, with exit code 0 and pure JSON."""
    code = (
        "import sys; sys.argv = ['/x/gate', 'hook', '--client', 'codex', '--daemon-url',"
        " 'http://127.0.0.1:1']\nsys.modules['fastapi'] = None\nfrom gate.cli import main\nmain()"
    )
    event = json.dumps(_codex("Bash", {"command": "ls"})).encode()
    done = subprocess.run(
        [sys.executable, "-c", code], input=event, capture_output=True, env=dict(os.environ)
    )
    assert done.returncode == 0, done.stderr
    assert _denied("codex", json.loads(done.stdout))


# --------------------------------------------------------------------------- gate init --client


def _init(project: Path, client: str, relative: str, existing: Json) -> Json:
    """Run ``gate init`` twice over an existing hook file and return the result."""
    path = project / relative
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing), encoding="utf-8")
    argv = ["init", "--client", client, "--dir", str(project)]
    assert cli.main(argv) == 0
    first = path.read_text(encoding="utf-8")
    policy = (project / "gate.yaml").read_text(encoding="utf-8")
    assert cli.main(argv) == 0  # the policy of the first run is kept
    assert path.read_text(encoding="utf-8") == first
    assert (project / "gate.yaml").read_text(encoding="utf-8") == policy
    assert not (project / ".claude").exists()
    data = json.loads(first)
    assert isinstance(data, dict)
    return data


def test_init_cursor_merges_fail_closed_hooks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Foreign hooks stay first; every blocking hook has ``failClosed: true``."""
    mine = {"command": "./audit.sh", "matcher": "Shell"}
    before = {"version": 1, "extra": 1, "hooks": {"preToolUse": [mine], "stop": [mine]}}
    data = _init(tmp_path, "cursor", ".cursor/hooks.json", before)
    assert (data["version"], data["extra"], data["hooks"]["stop"]) == (1, 1, [mine])
    assert data["hooks"]["preToolUse"][0] == mine
    for event in ("preToolUse", "beforeMCPExecution"):
        ours = data["hooks"][event][-1]
        assert ours["failClosed"] is True and "gate hook --client cursor" in ours["command"]
    capsys.readouterr()
    cli.main(["check", "--config", str(tmp_path / "gate.yaml")])
    assert "OK hooks: " in capsys.readouterr().out


def test_init_codex_merges_blocking_hooks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Foreign groups stay; ``onFailure: block`` is set and the trust step is named."""
    mine = {"matcher": "Bash", "hooks": [{"type": "command", "command": "./audit.sh"}]}
    before = {"description": "team", "hooks": {"PreToolUse": [mine], "Stop": [mine]}}
    data = _init(tmp_path, "codex", ".codex/hooks.json", before)
    assert set(data) == {"description", "hooks"}  # Codex refuses unknown top-level keys
    assert data["hooks"]["Stop"] == [mine] and data["hooks"]["PreToolUse"][0] == mine
    ours = data["hooks"]["PreToolUse"][-1]["hooks"][0]
    assert ours["onFailure"] == "block" and "gate hook --client codex" in ours["command"]
    assert "/hooks" in capsys.readouterr().out


def test_init_antigravity_and_gemini_merge(tmp_path: Path) -> None:
    """Named hooks and Gemini settings stay; other shapes are refused unwritten."""
    mine = {"PostToolUse": [{"matcher": "run_command", "hooks": [{"command": "./lint.sh"}]}]}
    data = _init(tmp_path, "antigravity", ".agents/hooks.json", {"lint": mine})
    assert data["lint"] == mine and len(data) == 2
    ours = next(value for name, value in data.items() if name != "lint")
    assert set(ours) == {"PreToolUse", "PostToolUse", "PreInvocation"}
    # Antigravity runs the tool when a hook cannot start, so the command itself denies then.
    assert '"decision": "deny"' in ours["PreToolUse"][0]["hooks"][0]["command"]
    data = _init(tmp_path, "gemini", ".gemini/settings.json", {"theme": "x"})
    assert data["theme"] == "x" and set(data["hooks"]) == {"BeforeAgent", "BeforeTool", "AfterTool"}
    broken = tmp_path / ".cursor/hooks.json"
    broken.parent.mkdir()
    broken.write_text('{"hooks": []}', encoding="utf-8")
    assert cli.main(["init", "--client", "cursor", "--dir", str(tmp_path)]) == 1
    assert broken.read_text(encoding="utf-8") == '{"hooks": []}'
