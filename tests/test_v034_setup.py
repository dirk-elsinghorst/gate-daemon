"""Red tests for v0.3.4 Part 2: ``gate setup``, agent-safe JSON modes and skill distribution.

They pin ``SPEC.md`` §28 offline: a scripted terminal, an in-memory keyring, a fake process spawner
and temporary home and config directories. Nothing here opens a socket or starts a process.
"""

from __future__ import annotations

import contextlib
import getpass
import importlib
import io
import json
import os
import stat
import sys
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from tests.helpers import InMemoryKeyStore, UnavailableKeyStore
from tests.test_v031_part3 import FakeHttp, FakeSpawner

pytestmark = pytest.mark.zero_key_default

REPO_ROOT = Path(__file__).resolve().parents[1]
API_KEY = "sk-setup-very-secret-value"
OTHER_SECRET = "settings-env-secret-value"
AGENTS = ("claude", "agents", "gemini", "cursor")
SKILL_NAMES = {
    "SKILL.md",
    "references/CLI.md",
    "references/POLICY.md",
    "references/INTEGRATIONS.md",
}
AGENT_VARS = ("CLAUDECODE", "GEMINI_CLI")
CUSTOM_POLICY = """\
# My team policy (template: coding; reviewed by hand).
policy_version: "0.3.3"
allow_mode: passthrough

extends: ["gate:default"]   # built-in labels
security_unit:
  context_mode: BLIND
  critic_enabled: false  # keep Wave 1 only for now
  # Custom rules below.
  rules:
    - id: my-custom-rule   # do not remove
      decision: ASK
      match:
        - tool: Bash
          cmd_regex: '\\bterraform\\b'

# trailing note
"""


# --------------------------------------------------------------------------- helpers


class _Terminal(io.StringIO):
    """A scripted ``stdin``: answers by the key that starts the last prompt on ``stderr``."""

    def __init__(self, answers: Mapping[str, Sequence[str] | str], *, tty: bool = True) -> None:
        super().__init__()
        self.answers = {
            key: [value] if isinstance(value, str) else list(value)
            for key, value in answers.items()
        }
        self.tty = tty
        self.asked: list[str] = []
        self.on_prompt: Callable[[str], None] = lambda key: None

    def isatty(self) -> bool:
        """Return whether this pretends to be a terminal."""
        return self.tty

    def readline(self, size: int = -1, /) -> str:  # type: ignore[override]
        """Answer the pending prompt; Enter unless a scripted answer is left."""
        assert self.tty, "read from a stdin that is not a terminal"
        assert isinstance(sys.stderr, io.StringIO)
        line = sys.stderr.getvalue().rsplit("\n", 1)[-1]
        assert line.endswith(": "), f"no prompt on stderr before reading: {line!r}"
        key = line.split(" ", 1)[0].rstrip(":")
        self.asked.append(key)
        assert len(self.asked) < 60, f"prompt loop: {self.asked[-5:]}"
        self.on_prompt(key)
        queue = self.answers.get(key, [])
        return (queue.pop(0) if queue else "") + "\n"


@dataclass
class _Machine:
    """One fake computer: a project, a home directory, a keyring and a process table."""

    project: Path
    home: Path
    config: Path
    keystore: Any = field(default_factory=InMemoryKeyStore)
    spawner: FakeSpawner = field(default_factory=FakeSpawner)
    http: FakeHttp = field(default_factory=FakeHttp)

    @property
    def policy(self) -> Path:
        """The project policy."""
        return self.project / "gate.yaml"

    @property
    def lock(self) -> Path:
        """The project lockfile."""
        return self.project / ".gate.lock"

    @property
    def hooks(self) -> Path:
        """The project hooks file."""
        return self.project / ".claude" / "settings.json"

    def run(self, *argv: str, terminal: _Terminal | None = None) -> tuple[int, str, str]:
        """Run the CLI; without ``terminal``, ``stdin`` is not a TTY and must not be read."""
        out, err = io.StringIO(), io.StringIO()
        stdin = terminal if terminal is not None else _Terminal({}, tty=False)
        original = sys.stdin
        sys.stdin = stdin
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                try:
                    code: int = importlib.import_module("gate.cli").main(
                        list(argv),
                        keystore=self.keystore,
                        spawner=self.spawner,
                        http_client=self.http,
                    )
                except SystemExit as exc:
                    code = exc.code if isinstance(exc.code, int) else 1
        finally:
            sys.stdin = original
        return code, out.getvalue(), err.getvalue()

    def ok(self, *argv: str, terminal: _Terminal | None = None) -> tuple[str, str]:
        """Run the CLI, require exit ``0`` and return ``(stdout, stderr)``."""
        code, out, err = self.run(*argv, terminal=terminal)
        assert code == 0, (argv, code, out, err)
        return out, err

    def json(self, *argv: str, code: int = 0) -> dict[str, Any]:
        """Run the CLI and parse ``stdout`` as exactly one JSON object."""
        actual, out, err = self.run(*argv)
        assert actual == code, (argv, actual, err)
        document = json.loads(out)
        assert isinstance(document, dict)
        return document

    def files(self) -> dict[str, tuple[bytes, int]]:
        """Return every file on the machine with its contents and mode."""
        return {
            str(path): (path.read_bytes(), stat.S_IMODE(path.stat().st_mode))
            for root in (self.project, self.home, self.config)
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    def secrets(self) -> dict[tuple[str, str], str]:
        """Return a copy of the keyring."""
        return dict(getattr(self.keystore, "entries", {}))


@pytest.fixture
def machine(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> _Machine:
    """Build an unconfigured machine outside CI and any agent shell."""
    result = _Machine(tmp_path / "my project", tmp_path / "home", tmp_path / "config")
    for directory in (result.project, result.home, result.config):
        directory.mkdir()
    for name in ("CI", *AGENT_VARS, "GATE_AUDIT_HMAC_KEY", "GATE_SHADOW_MODE"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GATE_CONFIG_DIR", str(result.config))
    monkeypatch.setenv("HOME", str(result.home))
    monkeypatch.setenv("USERPROFILE", str(result.home))  # Path.home() on Windows
    monkeypatch.chdir(result.project)

    def no_getpass(prompt: str = "", stream: Any = None) -> str:
        raise AssertionError(f"unexpected secret prompt: {prompt}")

    monkeypatch.setattr(getpass, "getpass", no_getpass)
    return result


def _configure(machine: _Machine, *, lock: bool = True, read_only: bool = True) -> None:
    """Install the hand-written policy, its lock and the project hooks."""
    machine.policy.write_bytes(CUSTOM_POLICY.encode("utf-8"))
    machine.ok("init", "--hooks-only")
    if lock:
        machine.ok("lock")
    if read_only:
        machine.policy.chmod(0o444)


def _config(machine: _Machine) -> dict[str, Any]:
    document = yaml.safe_load(machine.policy.read_text(encoding="utf-8"))
    assert isinstance(document, dict)
    return document


def _lock_status(policy: Path) -> str:
    status: str = importlib.import_module("gate.policy_files").lock_status(policy)
    return status


def _codes(snapshot: Mapping[str, Any]) -> set[str]:
    return {issue["code"] for issue in snapshot["issues"]}


def _is_read_only(path: Path) -> bool:
    return not path.stat().st_mode & 0o222


def _pack() -> Any:
    return importlib.import_module("gate.skill_pack")


# --------------------------------------------------------------------------- §28.2 refusals


@pytest.mark.parametrize(
    ("variable", "value", "tty", "options"),
    [
        (None, "", False, ()),
        ("CI", "true", True, ()),
        ("CLAUDECODE", "1", True, ()),
        ("GEMINI_CLI", "1", True, ()),
        ("CLAUDECODE", "1", True, ("--yes", "--critic", "none")),
        ("GEMINI_CLI", "1", False, ("--yes",)),
    ],
)
@pytest.mark.parametrize("configured", [False, True])
def test_setup_refuses_without_a_human_and_writes_nothing(
    machine: _Machine,
    monkeypatch: pytest.MonkeyPatch,
    variable: str | None,
    value: str,
    tty: bool,
    options: tuple[str, ...],
    configured: bool,
) -> None:
    """Exit ``2``, no prompt, no write, and the commands a human can run instead (§28.2)."""
    if configured:
        _configure(machine)
    if variable is not None:
        monkeypatch.setenv(variable, value)
    before, terminal = machine.files(), _Terminal({}, tty=tty)
    code, out, err = machine.run("setup", *options, terminal=terminal)
    assert (code, out, terminal.asked) == (2, "", [])
    for command in (
        "gate setup --inspect --json",
        "gate setup --dry-run --json",
        "gate setup --yes",
    ):
        assert command in err, command
    assert variable is None or variable in err
    assert machine.files() == before
    assert machine.secrets() == {} and machine.spawner.spawned == []


def test_unset_like_values_do_not_count_as_an_agent_shell(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Empty, ``0`` and ``false`` mean "not set" (§28.2)."""
    for name, value in (("CI", "False"), ("CLAUDECODE", "0"), ("GEMINI_CLI", "")):
        monkeypatch.setenv(name, value)
    terminal = _Terminal({"apply": "n"})
    machine.ok("setup", terminal=terminal)
    assert terminal.asked[0] == "template"


def test_yes_works_in_ci_but_never_in_an_agent_shell(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Provisioning scripts may use ``--yes``; coding agents may not (§28.2)."""
    monkeypatch.setenv("CI", "true")
    machine.ok("setup", "--yes", "--mode", "none")
    assert _lock_status(machine.policy) == "ok"


@pytest.mark.parametrize(
    "options",
    [
        ("--json",),
        ("--inspect", "--dry-run"),
        ("--inspect", "--yes"),
        ("--yes", "--critic", "custom"),
        ("--yes", "--critic", "none", "--critic-model", "m"),
        ("--yes", "--critic", "openai", "--critic-api-url", "http://evil.example"),
        ("--yes", "--managed", "--scope", "global"),
        ("--yes", "--managed", "--template", "mcp-gateway"),
        ("--yes", "--no-self-protect"),
        ("--yes", "--api-key", API_KEY),
    ],
)
def test_usage_errors_write_nothing(machine: _Machine, options: tuple[str, ...]) -> None:
    """Contradictions, a ``self_protect`` switch and secrets on the command line (§28.1)."""
    assert machine.run("setup", "--help")[0] == 0
    before = machine.files()
    assert machine.run("setup", *options)[0] == 2
    assert machine.files() == before


# --------------------------------------------------------------------------- §28.3 inspect


def test_inspect_an_empty_machine(machine: _Machine) -> None:
    """The snapshot of an unconfigured machine is complete and read-only (§28.3)."""
    (machine.home / ".claude").mkdir()
    before = machine.files()
    state = machine.json("setup", "--inspect", "--json")
    assert machine.files() == before
    assert set(state) == {
        "version",
        "configured",
        "platform",
        "policy",
        "lock",
        "critic",
        "audit",
        "hooks",
        "telemetry",
        "daemon",
        "skills",
        "issues",
    }
    assert (state["version"], state["configured"]) == (1, False)
    assert state["platform"] in {"linux", "darwin", "windows"}
    assert state["policy"]["exists"] is False
    assert state["critic"]["key_source"] == "none"
    assert state["telemetry"]["state"] == "not_configured"
    assert state["daemon"]["running"] is False
    assert state["hooks"]["project"]["status"] == state["hooks"]["global"]["status"] == "missing"
    assert [(s["agent"], s["detected"], s["status"]) for s in state["skills"]] == [
        ("claude", True, "absent"),
        ("agents", False, "absent"),
        ("gemini", False, "absent"),
        ("cursor", False, "absent"),
    ]
    assert "policy_missing" in _codes(state)


def test_inspect_reports_a_configured_machine_without_secrets(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Env-over-keyring, lock, hooks, telemetry and daemon state; no secret value (§28.3)."""
    _configure(machine)
    machine.ok("up", "--shadow")
    machine.ok("telemetry", "enable", "--target", "aspire")
    machine.ok("config", "set", "--provider", "gemini", "--api-key", "keyring-" + API_KEY)
    settings = json.loads(machine.hooks.read_text(encoding="utf-8"))
    settings["env"] = {"MY_TOKEN": OTHER_SECRET}
    machine.hooks.write_text(json.dumps(settings), encoding="utf-8")
    monkeypatch.setenv("GATE_CRITIC_API_KEY", API_KEY)
    monkeypatch.setenv("CLAUDECODE", "1")  # allowed in an agent shell

    before, keyring = machine.files(), machine.secrets()
    code, out, err = machine.run("setup", "--inspect", "--json")
    assert code == 0, err
    assert (machine.files(), machine.secrets()) == (before, keyring)
    for secret in (API_KEY, OTHER_SECRET):
        assert secret not in out + err

    state = json.loads(out)
    assert state["configured"] is True
    policy = state["policy"]
    assert Path(policy["path"]) == machine.policy
    assert (policy["valid"], policy["read_only"], policy["self_protect"]) == (True, True, True)
    assert policy["template"] == "coding"
    assert (state["lock"]["status"], state["lock"]["env_digest"]) == ("ok", False)
    critic = state["critic"]
    assert (critic["enabled"], critic["provider"], critic["key_source"]) == (False, "gemini", "env")
    assert (critic["keyring_has_key"], critic["env_overrides_keyring"]) == (True, True)
    assert state["audit"]["signed"] is False
    assert state["hooks"]["project"]["status"] == "ok"
    assert state["hooks"]["project"]["daemon_url"] == "http://127.0.0.1:8000"
    assert (state["telemetry"]["state"], state["telemetry"]["target"]) == ("enabled", "aspire")
    assert (state["daemon"]["running"], state["daemon"]["shadow"]) == (True, True)
    assert "critic_env_override" in _codes(state)
    assert not _codes(state) & {"lock_missing", "lock_mismatch", "policy_writable", "hooks_missing"}


def test_inspect_flags_a_broken_setup_and_still_exits_zero(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Tampering, writable files, fail-open and duplicate hooks, a dead daemon (§28.3)."""
    _configure(machine, read_only=False)
    machine.policy.write_text(
        CUSTOM_POLICY.replace(
            "  context_mode: BLIND\n", "  context_mode: BLIND\n  self_protect: false\n"
        ),
        encoding="utf-8",
        newline="\n",
    )
    settings = json.loads(machine.hooks.read_text(encoding="utf-8"))
    target = machine.home / ".claude" / "settings.json"
    target.parent.mkdir()
    target.write_text(json.dumps(settings), encoding="utf-8")
    del settings["hooks"]["PreToolUse"][0]["hooks"][0]["onFailure"]
    machine.hooks.write_text(json.dumps(settings), encoding="utf-8")
    (machine.config / "telemetry.json").write_text(f'{{"x": "{OTHER_SECRET}"', encoding="utf-8")
    monkeypatch.setenv("GATE_CRITIC_ENABLED", "1")

    code, out, err = machine.run("setup", "--inspect", "--json")
    assert code == 0, err
    assert OTHER_SECRET not in out + err
    state = json.loads(out)
    assert state["lock"]["status"] == "mismatch"
    assert (state["critic"]["enabled"], state["critic"]["enabled_by"]) == (True, "env")
    assert state["hooks"]["project"]["status"] == "fail_open"
    assert _codes(state) >= {
        "lock_mismatch",
        "policy_writable",
        "self_protect_off",
        "hooks_fail_open",
        "hooks_duplicate",
        "daemon_stopped",
        "telemetry_invalid",
        "critic_no_key",
    }
    assert all(issue["message"] for issue in state["issues"])


def test_inspect_strips_credentials_from_urls_and_survives_no_keyring(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """URL userinfo and queries never reach the snapshot; no keyring is not an error (§28.3)."""
    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", f"https://me:{API_KEY}@otlp.example/x?k=1")
    machine.keystore = UnavailableKeyStore()
    code, out, err = machine.run("setup", "--inspect", "--json")
    assert code == 0, err
    assert API_KEY not in out + err
    assert json.loads(out)["critic"]["keyring_available"] is False


def test_plain_inspect_is_readable_text(machine: _Machine) -> None:
    """Without ``--json`` the same facts are plain text on ``stdout`` (§28.3)."""
    _configure(machine)
    out, _ = machine.ok("setup", "--inspect")
    assert str(machine.policy) in out
    with pytest.raises(json.JSONDecodeError):
        json.loads(out)


# --------------------------------------------------------------------------- §28.4 dry run


def test_dry_run_plans_the_first_setup_and_writes_nothing(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The plan of the default setup, also from an agent shell (§28.4)."""
    monkeypatch.setenv("CLAUDECODE", "1")
    before = machine.files()
    plan = machine.json("setup", "--dry-run", "--json")
    assert machine.files() == before
    assert machine.secrets() == {} and machine.spawner.spawned == []
    assert set(plan) == {"version", "blocked", "changes", "daemon", "command", "argv", "issues"}
    assert (plan["version"], plan["blocked"], plan["daemon"]) == (1, None, "start")
    changes = {Path(change["path"]): change for change in plan["changes"]}
    assert {machine.policy, machine.lock, machine.hooks} <= set(changes)
    assert all(c["action"] == "create" and c["summary"] for c in changes.values())
    assert plan["argv"][:3] == ["gate", "setup", "--yes"]
    options = plan["argv"][3:]
    for flag, value in (
        ("--template", "coding"),
        ("--scope", "project"),
        ("--critic", "none"),
        ("--telemetry", "none"),
        ("--mode", "shadow"),
    ):
        assert options[options.index(flag) + 1] == value, flag
    assert "--signed" in options
    assert plan["command"].startswith("gate setup --yes") and "&&" not in plan["command"]


def test_dry_run_diff_shows_only_changed_policy_lines(machine: _Machine) -> None:
    """No context lines from ``gate.yaml`` and no settings content at all (§28.4)."""
    _configure(machine)
    settings = json.loads(machine.hooks.read_text(encoding="utf-8"))
    settings["env"] = {"MY_TOKEN": OTHER_SECRET}
    machine.hooks.write_text(json.dumps(settings), encoding="utf-8")
    before = machine.files()
    code, out, err = machine.run(
        *("setup", "--dry-run", "--json", "--signed"),
        *("--scope", "project", "--daemon-url", "http://127.0.0.1:9100"),
    )
    assert code == 0, err
    assert OTHER_SECRET not in out + err
    assert machine.files() == before
    changes = {Path(change["path"]): change for change in json.loads(out)["changes"]}
    diff = changes[machine.policy]["diff"]
    assert changes[machine.policy]["action"] == "update"
    assert "+  sign: true" in diff
    assert "my-custom-rule" not in diff and "trailing note" not in diff
    assert changes[machine.hooks]["diff"] is None


def test_dry_run_reports_a_blocked_plan(machine: _Machine) -> None:
    """A tampered policy blocks an edit: exit ``1``, a reason, no changes (§28.4, §28.6)."""
    _configure(machine, read_only=False)
    machine.policy.write_bytes(machine.policy.read_bytes() + b"# tampered\n")
    plan = machine.json("setup", "--dry-run", "--json", "--signed", code=1)
    assert "gate restore" in plan["blocked"]
    assert plan["changes"] == []


# --------------------------------------------------------------------------- §28.5 first setup


def test_first_setup_with_enter_everywhere(machine: _Machine) -> None:
    """Defaults: coding, project hooks, no critic, signed, shadow; no skill question (§28.5)."""
    terminal = _Terminal({})
    out, err = machine.ok("setup", terminal=terminal)
    assert terminal.asked == [
        *("template", "scope", "daemon-url", "critic", "signed", "telemetry", "mode", "apply")
    ]
    assert out.startswith("gate setup --yes") and len(out.splitlines()) == 1
    assert "[Y/n]" in err and str(machine.policy) in err

    config = _config(machine)
    assert config["audit"]["sign"] is True
    assert Path(config["audit"]["key_file"]).is_file()
    assert config["security_unit"]["critic_enabled"] is False
    assert "self_protect" not in config["security_unit"]
    assert _lock_status(machine.policy) == "ok"
    assert _is_read_only(machine.policy) and _is_read_only(machine.lock)
    assert b"\r\n" not in machine.policy.read_bytes() + machine.hooks.read_bytes()
    (spawn,) = machine.spawner.spawned
    assert spawn["env"]["GATE_SHADOW_MODE"] == "1"
    assert spawn["env"]["GATE_CONFIG"] == str(machine.policy)
    machine.ok("check")
    assert not (machine.config / "telemetry.json").exists()
    assert list(machine.home.rglob("*")) == []


def test_first_setup_with_custom_answers(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Every question answered; the key goes to the keyring and nowhere else (§28.5)."""
    (machine.home / ".claude").mkdir()
    (machine.home / ".gemini").mkdir()
    monkeypatch.setattr(getpass, "getpass", lambda prompt="", stream=None: API_KEY)
    terminal = _Terminal(
        {
            "template": ["nonsense", "CODING-STRICT"],
            "scope": "global",
            "daemon-url": "http://127.0.0.1:9100",
            "critic": "gemini",
            "signed": "no",
            "telemetry": "otel-tui",
            "skill": "gemini",
            "mode": "enforce",
        }
    )
    out, err = machine.ok("setup", terminal=terminal)
    assert terminal.asked[:2] == ["template", "template"]
    assert API_KEY not in out + err

    policy = machine.config / "gate.yaml"
    config = yaml.safe_load(policy.read_text(encoding="utf-8"))
    assert config["extends"] == ["gate:strict"]
    assert config["security_unit"]["critic_enabled"] is True
    assert "audit" not in config or not config["audit"].get("sign")
    assert _lock_status(policy) == "ok"
    hooks = (machine.home / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert "http://127.0.0.1:9100/hook/claude/pre-tool" in hooks
    assert machine.secrets()[("gate-daemon", "gemini")] == API_KEY
    assert all(API_KEY.encode() not in data for data, _ in machine.files().values())
    target = json.loads((machine.config / "telemetry.json").read_text(encoding="utf-8"))
    assert target["target"] == "otel-tui"
    assert (machine.home / ".gemini/skills/gate-daemon/SKILL.md").is_file()
    assert not (machine.home / ".claude" / "skills").exists()
    assert list(machine.project.iterdir()) == []
    (spawn,) = machine.spawner.spawned
    assert spawn["env"]["GATE_PORT"] == "9100" and "GATE_SHADOW_MODE" not in spawn["env"]
    for token in ("coding-strict", "global", ":9100", "gemini", "--no-signed", "otel-tui"):
        assert token in out, token


@pytest.mark.parametrize("answer", ["n", "eof", "interrupt"])
def test_declining_the_preview_writes_nothing(machine: _Machine, answer: str) -> None:
    """``n`` exits ``0``; end of input and Ctrl-C exit ``1``; the disk is untouched (§28.5)."""
    before = machine.files()
    terminal = _Terminal({"apply": "n"})

    def stop(key: str) -> None:
        if key == "apply" and answer != "n":
            raise EOFError if answer == "eof" else KeyboardInterrupt

    terminal.on_prompt = stop
    code, out, err = machine.run("setup", terminal=terminal)
    assert terminal.asked[-1:] == ["apply"], err
    assert (code, out) == (0 if answer == "n" else 1, "")
    assert machine.files() == before
    assert machine.secrets() == {} and machine.spawner.spawned == []


def test_the_printed_command_reproduces_the_setup(
    machine: _Machine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Running the plan's ``argv`` on a fresh machine gives the same policy and hooks (§28.4)."""
    plan = machine.json("setup", "--dry-run", "--json", "--no-signed", "--mode", "none")
    out, _ = machine.ok("setup", terminal=_Terminal({"signed": "no", "mode": "none"}))
    assert out.strip() == plan["command"]
    first = (machine.policy.read_bytes(), machine.hooks.read_bytes())

    clone = _Machine(tmp_path / "clone", tmp_path / "home2", tmp_path / "config2")
    for directory in (clone.project, clone.home, clone.config):
        directory.mkdir()
    monkeypatch.setenv("GATE_CONFIG_DIR", str(clone.config))
    monkeypatch.setenv("HOME", str(clone.home))
    monkeypatch.setenv("USERPROFILE", str(clone.home))
    monkeypatch.chdir(clone.project)
    clone.ok(*plan["argv"][1:])
    assert (clone.policy.read_bytes(), clone.hooks.read_bytes()) == first
    assert _lock_status(clone.policy) == "ok"


def test_managed_and_gateway_templates(machine: _Machine) -> None:
    """``managed`` writes managed settings only; ``mcp-gateway`` writes no hooks (§28.5)."""
    managed = machine.json("setup", "--dry-run", "--json", "--managed")
    names = {Path(change["path"]).name for change in managed["changes"]}
    assert "managed-settings.json" in names and "settings.json" not in names
    assert "--managed" in managed["argv"]
    gateway = machine.json("setup", "--dry-run", "--json", "--template", "mcp-gateway")
    assert not {Path(c["path"]).name for c in gateway["changes"]} & {
        "managed-settings.json",
        "settings.json",
    }


def test_a_remote_daemon_url_is_never_started_here(machine: _Machine) -> None:
    """Only an ``http://`` loopback URL gets the ``mode`` question (§28.5)."""
    terminal = _Terminal({"daemon-url": "https://gate.example.com"})
    _, err = machine.ok("setup", terminal=terminal)
    assert "mode" not in terminal.asked
    assert machine.spawner.spawned == []
    assert "https://gate.example.com/hook/claude/pre-tool" in machine.hooks.read_text("utf-8")


# --------------------------------------------------------------------------- §28.6 apply


def test_hooks_are_not_installed_when_the_daemon_does_not_start(machine: _Machine) -> None:
    """Fail-closed hooks without a daemon would block every tool call (§28.6)."""
    machine.http = FakeHttp(status=None)
    machine.spawner.alive = lambda pid: False  # type: ignore[method-assign]
    code, _, err = machine.run("setup", "--yes")
    assert code == 1
    assert _lock_status(machine.policy) == "ok"
    assert not machine.hooks.exists()
    assert "hooks" in err


def test_a_foreign_compose_file_stops_the_plan_before_any_write(machine: _Machine) -> None:
    """Planning errors surface before the first write (§28.6)."""
    compose = machine.config / "telemetry" / "grafana-lgtm" / "docker-compose.yml"
    compose.parent.mkdir(parents=True)
    compose.write_text("services: {}\n", encoding="utf-8")
    before = machine.files()
    code, _, err = machine.run("setup", "--yes", "--telemetry", "grafana-lgtm")
    assert (code, str(compose) in err) == (1, True)
    assert machine.files() == before


def test_reentry_edits_a_locked_policy_in_place(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Only the changed lines differ; mode, lock and shadow flag survive; it reloads (§28.6)."""
    _configure(machine)
    machine.ok("up", "--shadow", "--port", "9100")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="", stream=None: API_KEY)
    terminal = _Terminal({"action": ["critic", "signed", "exit"], "critic": "gemini"})
    out, err = machine.ok("setup", terminal=terminal)
    assert "template" not in terminal.asked and terminal.asked.count("apply") == 2
    assert len(out.splitlines()) == 2 and API_KEY not in out + err

    text = machine.policy.read_text(encoding="utf-8")
    expected = CUSTOM_POLICY.replace(
        "critic_enabled: false  # keep", "critic_enabled: true  # keep"
    )
    position = 0
    for line in expected.splitlines():  # every original line, in order
        position = text.index(line, position) + len(line)
    config = _config(machine)
    assert config["audit"]["sign"] is True
    assert config["security_unit"]["rules"][0]["id"] == "my-custom-rule"
    assert _lock_status(machine.policy) == "ok" and _is_read_only(machine.policy)
    assert len(machine.spawner.spawned) == 3
    last = machine.spawner.spawned[-1]["env"]
    assert (last["GATE_SHADOW_MODE"], last["GATE_PORT"]) == ("1", "9100")


def test_switching_shadow_and_enforce_restarts_without_touching_files(machine: _Machine) -> None:
    """``mode`` is a daemon flag, not a policy edit (§28.5)."""
    _configure(machine)
    machine.ok("up", "--shadow")
    run_state = str(machine.config / "run")

    def files() -> dict[str, tuple[bytes, int]]:
        return {p: value for p, value in machine.files().items() if not p.startswith(run_state)}

    before = files()
    out, _ = machine.ok("setup", terminal=_Terminal({"action": "mode", "mode": "enforce"}))
    assert "GATE_SHADOW_MODE" not in machine.spawner.spawned[-1]["env"]
    assert "--mode enforce" in out
    assert files() == before


@pytest.mark.parametrize("cause", ["mismatch", "malformed", "env"])
def test_setup_never_relocks_a_change_it_did_not_make(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch, cause: str
) -> None:
    """Editing would bless tampering, so it needs ``gate restore`` or a review first (§28.6)."""
    _configure(machine, read_only=False)
    if cause == "mismatch":
        machine.policy.write_bytes(machine.policy.read_bytes() + b"# tampered\n")
    elif cause == "malformed":
        machine.lock.write_text("not a lock\n", encoding="utf-8")
    else:
        monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)
    before = machine.files()
    code, _, err = machine.run("setup", "--yes", "--signed")
    assert code == 1
    assert ("GATE_POLICY_SHA256" if cause == "env" else "gate restore") in err
    assert machine.files() == before


def test_a_policy_edited_during_the_preview_is_not_overwritten(machine: _Machine) -> None:
    """The write is bound to the bytes that were previewed (§28.6)."""
    _configure(machine, read_only=False)
    changed = CUSTOM_POLICY.encode("utf-8") + b"# edited meanwhile\n"
    terminal = _Terminal({"action": "signed"})

    def edit(key: str) -> None:
        if key == "apply":
            machine.policy.write_bytes(changed)

    terminal.on_prompt = edit
    code, out, _ = machine.run("setup", terminal=terminal)
    assert "apply" in terminal.asked
    assert (code, out) == (1, "")
    assert machine.policy.read_bytes() == changed


def test_yes_changes_only_what_was_asked(machine: _Machine) -> None:
    """On a configured machine omitted options stay as they are (§28.4)."""
    _configure(machine)
    before = machine.files()
    for refused in (("--template", "coding"), ("--managed",)):
        assert machine.run("setup", "--yes", *refused)[0] == 1
    machine.ok("setup", "--yes")
    assert machine.files() == before
    machine.ok("setup", "--yes", "--telemetry", "aspire")
    changed = {path for path, value in machine.files().items() if before.get(path) != value}
    assert changed == {str(machine.config / "telemetry.json")}


def test_yes_with_a_critic_needs_an_available_key(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No key: exit ``1``, nothing written, a pointer to ``gate config set`` (§28.5)."""
    _configure(machine)
    before = machine.files()
    code, _, err = machine.run("setup", "--yes", "--critic", "openai")
    assert (code, "gate config set" in err) == (1, True)
    assert machine.files() == before
    monkeypatch.setenv("GATE_CRITIC_API_KEY", API_KEY)
    out, err = machine.ok("setup", "--yes", "--critic", "openai")
    assert _config(machine)["security_unit"]["critic_enabled"] is True
    assert API_KEY not in out + err and machine.secrets() == {}


def test_signing_without_a_keyring_never_prints_the_hmac_key(machine: _Machine) -> None:
    """Setup warns and names the variable; it prints no secret (§28.6)."""
    machine.keystore = UnavailableKeyStore()
    out, err = machine.ok("setup", terminal=_Terminal({}))
    assert _config(machine)["audit"]["sign"] is True
    assert "GATE_AUDIT_HMAC_KEY" in err
    assert "GATE_AUDIT_HMAC_KEY=" not in out + err


def test_menu_telemetry_hooks_skill_and_check(machine: _Machine) -> None:
    """Each entry applies its own plan and prints its own command; ``check`` prints none (§28.5)."""
    _configure(machine)
    (machine.home / ".claude").mkdir()
    machine.ok("telemetry", "enable", "--target", "aspire")
    policy = machine.files()[str(machine.policy)]
    terminal = _Terminal(
        {
            "action": ["telemetry", "telemetry", "hooks", "skill", "check"],
            "telemetry": ["keep", "none"],
            "scope": "global",
            "daemon-url": "http://127.0.0.1:9100",
            "skill": "detected",
        }
    )
    out, err = machine.ok("setup", terminal=terminal)
    assert out.splitlines() == [
        "gate setup --yes --telemetry none",
        "gate setup --yes --scope global --daemon-url http://127.0.0.1:9100",
        "gate setup --yes --skill claude",
    ]
    assert terminal.asked.count("apply") == 3
    assert json.loads((machine.config / "telemetry.json").read_text("utf-8"))["enabled"] is False
    settings = (machine.home / ".claude" / "settings.json").read_text(encoding="utf-8")
    assert "http://127.0.0.1:9100/hook/claude/pre-tool" in settings
    assert "checked twice" in err and "OK lockfile" in err
    assert machine.files()[str(machine.policy)] == policy


def test_menu_restore_puts_the_locked_policy_back(machine: _Machine) -> None:
    """A refused edit keeps the menu open; ``restore`` recovers and reloads (§28.5, §28.6)."""
    _configure(machine, read_only=False)
    machine.ok("up")
    machine.policy.write_bytes(machine.policy.read_bytes() + b"# tampered\n")
    terminal = _Terminal({"action": ["signed", "restore"]})
    out, err = machine.ok("setup", terminal=terminal)
    assert terminal.asked.count("apply") == 1
    assert "gate restore" in err and out == "gate restore\n"
    assert machine.policy.read_bytes() == CUSTOM_POLICY.encode("utf-8")
    assert len(machine.spawner.spawned) == 2


def test_critic_prompt_without_a_key_or_keyring(
    machine: _Machine, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No key leaves the critic off; no keyring writes nothing and names the variable (§28.5)."""
    _configure(machine)
    before = machine.files()
    monkeypatch.setattr(getpass, "getpass", lambda prompt="", stream=None: "")
    answers = {"action": "critic", "critic": "openai"}
    _, err = machine.ok("setup", terminal=_Terminal(answers))
    assert "stays off" in err and machine.files() == before
    machine.keystore = UnavailableKeyStore()
    _, _, err = machine.run("setup", terminal=_Terminal(answers))
    assert "GATE_CRITIC_API_KEY" in err and machine.files() == before


def test_custom_critic_needs_a_model(machine: _Machine) -> None:
    """Without a model every Wave 2 call would fail closed, so the plan is refused (§28.6)."""
    options = ("--critic", "custom", "--critic-api-url", "https://llm.example/v1/chat/completions")
    plan = machine.json("setup", "--dry-run", "--json", *options, code=1)
    assert "--critic-model" in plan["blocked"]
    plan = machine.json("setup", "--dry-run", "--json", *options, "--critic-model", "m")
    assert plan["argv"][plan["argv"].index("--critic-model") + 1] == "m"
    secret_url = f"https://me:{API_KEY}@llm.example/v1"
    code, out, err = machine.run(
        "setup", "--yes", "--critic", "custom", "--critic-api-url", secret_url
    )
    assert (code, API_KEY in out + err) == (2, False)


def test_an_orphaned_lock_is_never_replaced(machine: _Machine) -> None:
    """Deleting a locked policy must not lead to a fresh, weaker one (§28.6)."""
    _configure(machine)
    machine.policy.chmod(0o644)
    machine.policy.unlink()
    before = machine.files()
    code, _, err = machine.run("setup", "--yes", "--scope", "project")
    assert (code, "gate restore" in err) == (1, True)
    assert machine.files() == before


def test_a_daemon_of_another_policy_is_left_alone(machine: _Machine, tmp_path: Path) -> None:
    """There is one background daemon; setup never takes it from another project (§28.6)."""
    other = tmp_path / "other"
    other.mkdir()
    machine.ok("init", "--dir", str(other))
    machine.ok("up", "--policy", str(other / "gate.yaml"))
    plan = machine.json("setup", "--dry-run", "--json", "--mode", "enforce", code=1)
    assert "gate down" in plan["blocked"]
    terminal = _Terminal({})
    _, err = machine.ok("setup", terminal=terminal)
    assert "mode" not in terminal.asked and str(other) in err
    assert len(machine.spawner.spawned) == 1 and machine.spawner.terminated == []


@pytest.mark.skipif(sys.platform == "win32", reason="no OS service and no mode bits on Windows")
def test_an_os_service_is_reported_and_settings_keep_their_mode(machine: _Machine) -> None:
    """Setup starts no second daemon and does not make a private settings file readable (§28.6)."""
    service = importlib.import_module("gate.service")
    name = "launchd_plist_path" if sys.platform == "darwin" else "systemd_unit_path"
    unit = getattr(service, name)(machine.home)
    unit.parent.mkdir(parents=True)
    unit.write_text("x", encoding="utf-8")
    machine.hooks.parent.mkdir()
    machine.hooks.write_text('{"env": {"A": "b"}}', encoding="utf-8")
    machine.hooks.chmod(0o600)
    machine.ok("setup", "--yes")
    assert machine.spawner.spawned == []
    assert unit.read_text(encoding="utf-8") == "x"
    assert stat.S_IMODE(machine.hooks.stat().st_mode) == 0o600
    assert json.loads(machine.hooks.read_text(encoding="utf-8"))["env"] == {"A": "b"}
    assert machine.run("setup", "--yes", "--mode", "shadow")[0] == 1


# --------------------------------------------------------------------------- §28.6 policy editor


def _edit(text: str, changes: dict[tuple[str, ...], object]) -> str:
    module = importlib.import_module("gate.policy_edit")
    edited: bytes = module.edit_policy(text.encode("utf-8"), changes)
    return edited.decode("utf-8")


def test_policy_editor_changes_only_the_named_values() -> None:
    """Replace in place, insert into a block, append a block (§28.6)."""
    edited = _edit(CUSTOM_POLICY, {("security_unit", "critic_enabled"): True})
    assert edited == CUSTOM_POLICY.replace("critic_enabled: false", "critic_enabled: true")

    key_file = "C:\\Users\\me\\keys\\audit: signing.key"
    signed = _edit(CUSTOM_POLICY, {("audit", "sign"): True, ("audit", "key_file"): key_file})
    assert yaml.safe_load(signed)["audit"] == {"sign": True, "key_file": key_file}
    assert [line for line in CUSTOM_POLICY.splitlines() if line not in signed.splitlines()] == []

    block = "audit:\n    # signing is off\n    sign: false\nother: 1\n"
    inserted = _edit(block, {("audit", "key_file"): "k"})
    assert yaml.safe_load(inserted) == {"audit": {"sign": False, "key_file": "k"}, "other": 1}
    assert "    # signing is off\n" in inserted and "\n    key_file:" in inserted
    assert _edit(signed, {("audit", "sign"): True}) == signed


@pytest.mark.parametrize("prefix", ["", "\ufeff"])
@pytest.mark.parametrize("tail", ["", "\r\n"])
def test_policy_editor_keeps_windows_files_intact(prefix: str, tail: str) -> None:
    """CRLF, a BOM and a missing final newline survive (§28.6)."""
    text = f"{prefix}a: 1  # note\r\nb:\r\n  c: false{tail}"
    edited = _edit(text, {("b", "c"): True, ("audit", "sign"): True})
    assert edited.startswith(f"{prefix}a: 1  # note\r\nb:\r\n  c: true\r\n")
    assert "\n" not in edited.replace("\r\n", "")
    assert yaml.safe_load(edited) == {"a": 1, "b": {"c": True}, "audit": {"sign": True}}


@pytest.mark.parametrize(
    "text",
    [
        "audit: {sign: false}\n",
        "base: &x\n  sign: false\naudit: *x\n",
        "a: 1\n---\naudit:\n  sign: false\n",
        "- a list\n",
        "audit: [\n",
    ],
)
def test_policy_editor_refuses_what_it_cannot_edit_safely(text: str) -> None:
    """Flow mappings, aliases, several documents and non-mappings raise (§28.6)."""
    module = importlib.import_module("gate.policy_edit")
    with pytest.raises(module.PolicyEditError):
        module.edit_policy(text.encode("utf-8"), {("audit", "sign"): True})


def test_audit_enable_keeps_every_comment(machine: _Machine) -> None:
    """``gate audit enable`` uses the same editor, not a YAML re-dump (§28.6)."""
    _configure(machine)
    machine.ok("audit", "enable")
    text = machine.policy.read_text(encoding="utf-8")
    for comment in ("# built-in labels", "# do not remove", "# trailing note"):
        assert comment in text, comment
    assert _config(machine)["audit"]["sign"] is True
    assert _lock_status(machine.policy) == "ok"


# --------------------------------------------------------------------------- §28.7 skills


def test_skill_targets_follow_the_home_directory(machine: _Machine) -> None:
    """Four known agents; only existing directories count as detected (§28.7)."""
    (machine.home / ".cursor").mkdir()
    targets = _pack().skill_targets()
    assert [target.agent for target in targets] == list(AGENTS)
    for target in targets:
        assert target.path == machine.home / f".{target.agent}" / "skills" / "gate-daemon"
        assert target.detected is (target.agent == "cursor")
        assert target.status == "absent"


def test_setup_installs_skills_only_where_asked(machine: _Machine) -> None:
    """``--skill`` alone touches one directory: no policy, no other agent (§28.4, §28.7)."""
    for name in (".claude", ".gemini"):
        (machine.home / name).mkdir()
    directory = machine.home / ".claude" / "skills" / "gate-daemon"
    directory.mkdir(parents=True)
    (directory / "SKILL.md").write_text("old\n", encoding="utf-8")
    (directory / "mine.txt").write_text("keep\n", encoding="utf-8")
    state = machine.json("setup", "--inspect", "--json")
    assert state["skills"][0]["status"] == "different"

    machine.ok("setup", "--yes", "--skill", "claude")
    written = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
    assert written == SKILL_NAMES | {"mine.txt"}
    assert (directory / "mine.txt").read_text(encoding="utf-8") == "keep\n"
    assert list((machine.home / ".gemini").iterdir()) == []
    assert list(machine.project.iterdir()) == [] and list(machine.config.iterdir()) == []
    assert _pack().skill_targets()[0].status == "current"

    machine.ok("setup", "--yes", "--skill", "detected")
    assert (machine.home / ".gemini/skills/gate-daemon/references/CLI.md").is_file()
    assert not (machine.home / ".cursor").exists()
    assert machine.run("setup", "--yes", "--skill", "cursor")[0] == 1
    assert not (machine.home / ".cursor").exists()


def test_a_linked_skill_directory_is_never_written_through(
    machine: _Machine, tmp_path: Path
) -> None:
    """A symbolic link would take the write outside the chosen directory (§28.7)."""
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    link = machine.home / ".agents" / "skills" / "gate-daemon"
    link.parent.mkdir(parents=True)
    try:
        os.symlink(elsewhere, link, target_is_directory=True)
    except OSError:
        pytest.skip("symbolic links need a privilege on this Windows")
    pack = _pack()
    target = pack.skill_targets()[1]
    assert target.status == "linked"
    with pytest.raises(pack.SkillError):
        pack.install_skill(target)
    assert list(elsewhere.iterdir()) == []


def test_gate_init_stays_repo_scoped(machine: _Machine) -> None:
    """``gate init`` never writes to the home directory; ``gate setup`` offers skills (§28.7)."""
    for agent in AGENTS:
        (machine.home / f".{agent}").mkdir()
    machine.ok("init")
    assert all(not path.is_file() for path in machine.home.rglob("*"))
    assert "setup" in machine.ok("--help")[0]


def test_skill_zip_is_reproducible_and_uploadable(tmp_path: Path) -> None:
    """One ``gate-daemon/`` folder, fixed metadata, stored entries, no private file (§28.7)."""
    pack = _pack()
    first = pack.build_skill_zip(tmp_path / "a", version="9.9.9")
    second = pack.build_skill_zip(tmp_path / "b", version="9.9.9")
    assert first.name == "gate-daemon-9.9.9-skill.zip"
    assert first.read_bytes() == second.read_bytes()
    with zipfile.ZipFile(first) as archive:
        assert archive.testzip() is None
        entries = archive.infolist()
        contents = {entry.filename: archive.read(entry) for entry in entries}
    assert set(contents) == {f"gate-daemon/{name}" for name in SKILL_NAMES}
    assert [entry.filename for entry in entries] == sorted(contents)
    for entry in entries:
        assert entry.date_time == (1980, 1, 1, 0, 0, 0)
        assert entry.compress_type == zipfile.ZIP_STORED
        assert (entry.create_system, entry.external_attr >> 16 & 0o777) == (3, 0o644)
    assert {name.removeprefix("gate-daemon/"): data for name, data in contents.items()} == (
        pack.skill_files()
    )
    for name, data in contents.items():
        assert b"\r" not in data, name
        assert b"](../" not in data, f"{name} has a link that is dead outside the repository"


def test_skill_zip_command_prints_the_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """``python -m gate.skill_pack --out-dir DIR`` uses the package version (§28.7)."""
    assert _pack().main(["--out-dir", str(tmp_path / "dist")]) == 0
    path = Path(capsys.readouterr().out.strip())
    version = importlib.import_module("gate").__version__
    assert path == tmp_path / "dist" / f"gate-daemon-{version}-skill.zip"
    assert path.is_file()


def test_skill_md_prefers_its_own_references() -> None:
    """``./references/`` first, ``bundled_path`` as the fallback, setup read-only (§28.7)."""
    text = (REPO_ROOT / "skills" / "gate-daemon" / "SKILL.md").read_text(encoding="utf-8")
    for name in ("CLI", "POLICY", "INTEGRATIONS"):
        assert f"./references/{name}.md" in text, name
    assert text.index("./references/") < text.index("bundled_path(")
    may, must_not = text.split("**You must not:**")
    assert "gate setup --inspect --json" in may and "gate setup --dry-run --json" in may
    assert "gate setup" in must_not.split("\n## ")[0]
