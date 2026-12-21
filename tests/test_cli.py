"""v0.2.1 contracts for the ``gate`` CLI and the ``.gate.lock`` policy lockfile.

See ``SPEC.md`` §8.3 (lockfile), §8.5 (credentials) and §8.6 (CLI). The OS keyring is always
replaced by an injected in-memory store (or a stubbed-out ``keyring`` package), so these tests
run on headless CI and can never touch a real keyring.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import stat
import sys
import tomllib
from collections.abc import Iterator
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

import gate
from gate.main import create_app, parse_config
from gate.models import GateVerdict
from gate.units.security import SecurityGateUnit, SecurityPolicy
from tests.helpers import (
    REPO_ROOT,
    InMemoryKeyStore,
    UnavailableKeyStore,
    base_policy,
    make_event,
    write_gate_yaml,
)

KEY = "sk-test-0123456789abcdefSECRET"
SERVICE = "gate-daemon"
CHECK_IDS = ["policy", "lockfile", "self_protect", "hooks", "writable", "critic"]
PRE_TOOL = "/hook/claude/pre-tool"
AUTHZEN = "/access/v1/evaluation"


def _cli() -> ModuleType:
    return importlib.import_module("gate.cli")


def _run(
    capsys: pytest.CaptureFixture[str], *argv: str, keystore: Any = None
) -> tuple[int, str, str]:
    """Run ``gate.cli.main`` and return ``(exit code, stdout, stderr)``."""
    try:
        code = _cli().main(list(argv), keystore=keystore)
    except SystemExit as exc:  # argparse usage errors
        code = exc.code if isinstance(exc.code, int) else 1
    captured = capsys.readouterr()
    return code, captured.out, captured.err


def _no_prompt(*args: Any, **kwargs: Any) -> str:
    raise AssertionError("getpass must not be called")


@pytest.fixture
def config_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point ``GATE_CONFIG_DIR`` at an isolated (not yet existing) directory."""
    path = tmp_path / "user-config" / "gate"
    monkeypatch.setenv("GATE_CONFIG_DIR", str(path))
    return path


def _config_json(config_dir: Path) -> Any:
    return json.loads((config_dir / "config.json").read_text(encoding="utf-8"))


def _all_bytes(root: Path) -> bytes:
    return b"".join(p.read_bytes() for p in sorted(root.rglob("*")) if p.is_file())


# =========================================================================== gate config set


def test_config_set_stores_key_only_in_keyring(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Write provider metadata to ``config.json`` and the key only to the keyring."""
    store = InMemoryKeyStore()

    code, out, err = _run(
        capsys, "config", "set", "--provider", "claude", "--api-key", KEY, keystore=store
    )

    assert code == 0
    assert _config_json(config_dir) == {"provider": "claude", "model": "claude-haiku-5-5"}
    assert store.entries == {(SERVICE, "claude"): KEY}
    assert KEY.encode() not in _all_bytes(config_dir)
    assert KEY not in out + err


def test_config_set_with_model_and_url(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Persist ``--model`` and ``--api-url`` alongside the provider."""
    store = InMemoryKeyStore()

    code, _, _ = _run(
        capsys,
        "config",
        "set",
        "--provider",
        "openai",
        "--model",
        "gpt-test",
        "--api-url",
        "https://gateway.example/v1/chat/completions",
        "--api-key",
        KEY,
        keystore=store,
    )

    assert code == 0
    assert _config_json(config_dir) == {
        "provider": "openai",
        "model": "gpt-test",
        "api_url": "https://gateway.example/v1/chat/completions",
    }
    assert store.entries == {(SERVICE, "openai"): KEY}


def test_config_set_prompts_with_getpass(
    capsys: pytest.CaptureFixture[str], config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Prompt with ``getpass.getpass`` when ``--api-key`` is omitted."""
    prompts: list[str] = []

    def fake_getpass(prompt: str = "Password: ", stream: Any = None) -> str:
        prompts.append(prompt)
        return KEY

    monkeypatch.setattr("getpass.getpass", fake_getpass)
    store = InMemoryKeyStore()

    code, out, err = _run(capsys, "config", "set", "--provider", "grok", keystore=store)

    assert code == 0
    assert len(prompts) == 1
    assert store.entries == {(SERVICE, "grok"): KEY}
    assert _config_json(config_dir)["provider"] == "grok"
    assert KEY not in out + err


def test_config_set_empty_key_is_rejected(
    capsys: pytest.CaptureFixture[str], config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exit 1 and write nothing when the prompted key is empty."""
    monkeypatch.setattr("getpass.getpass", lambda *a, **k: "")
    store = InMemoryKeyStore()

    code, _, _ = _run(capsys, "config", "set", "--provider", "gemini", keystore=store)

    assert code == 1
    assert store.entries == {}
    assert not (config_dir / "config.json").exists()


def test_config_set_ollama_needs_no_key(
    capsys: pytest.CaptureFixture[str], config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never prompt for (or touch the keyring for) a keyless Ollama setup."""
    monkeypatch.setattr("getpass.getpass", _no_prompt)

    code, _, _ = _run(
        capsys, "config", "set", "--provider", "ollama", keystore=UnavailableKeyStore()
    )

    assert code == 0
    assert _config_json(config_dir) == {"provider": "ollama", "model": "llama3.1"}


def test_config_set_custom_requires_api_url(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Treat ``custom`` without ``--api-url`` as a usage error."""
    code, _, _ = _run(
        capsys,
        "config",
        "set",
        "--provider",
        "custom",
        "--api-key",
        KEY,
        keystore=InMemoryKeyStore(),
    )

    assert code == 2
    assert not (config_dir / "config.json").exists()


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://llm.example/v1/chat/completions", True),
        ("http://localhost:11434/v1/chat/completions", True),
        ("http://127.0.0.1:8080/v1/chat/completions", True),
        ("http://[::1]:8080/v1/chat/completions", True),
        ("http://llm.example/v1/chat/completions", False),
        ("ftp://llm.example/x", False),
        ("not a url", False),
    ],
)
def test_config_set_api_url_must_be_https_or_loopback(
    capsys: pytest.CaptureFixture[str], config_dir: Path, url: str, ok: bool
) -> None:
    """Refuse to send a key over plaintext HTTP to a non-loopback host."""
    code, _, _ = _run(
        capsys,
        "config",
        "set",
        "--provider",
        "custom",
        "--model",
        "m",
        "--api-url",
        url,
        "--api-key",
        KEY,
        keystore=InMemoryKeyStore(),
    )

    assert code == (0 if ok else 2)
    assert (config_dir / "config.json").exists() is ok


def test_config_set_unknown_provider(capsys: pytest.CaptureFixture[str], config_dir: Path) -> None:
    """Reject an unknown provider as a usage error."""
    code, _, _ = _run(
        capsys,
        "config",
        "set",
        "--provider",
        "skynet",
        "--api-key",
        KEY,
        keystore=InMemoryKeyStore(),
    )

    assert code == 2
    assert not (config_dir / "config.json").exists()


def test_config_set_without_keyring_fails_gracefully(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Exit 1, write nothing, and point to ``GATE_CRITIC_API_KEY`` when no keyring is usable."""
    code, out, err = _run(
        capsys,
        "config",
        "set",
        "--provider",
        "claude",
        "--api-key",
        KEY,
        keystore=UnavailableKeyStore(),
    )

    assert code == 1
    assert "GATE_CRITIC_API_KEY" in err
    assert KEY not in out + err
    assert not (config_dir / "config.json").exists()


@pytest.mark.real_keyring
def test_default_keystore_without_keyring_package(monkeypatch: pytest.MonkeyPatch) -> None:
    """Raise ``KeyringUnavailableError`` when the ``keyring`` package cannot be imported."""
    monkeypatch.setitem(sys.modules, "keyring", None)
    credentials = importlib.import_module("gate.credentials")

    with pytest.raises(credentials.KeyringUnavailableError):
        credentials.default_keystore()


@pytest.mark.real_keyring
def test_config_set_real_default_keystore_unavailable(
    capsys: pytest.CaptureFixture[str], config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail gracefully through the real ``default_keystore()`` on a keyring-less machine."""
    monkeypatch.setitem(sys.modules, "keyring", None)

    code, out, err = _run(capsys, "config", "set", "--provider", "openai", "--api-key", KEY)

    assert code == 1
    assert "GATE_CRITIC_API_KEY" in err
    assert KEY not in out + err
    assert not (config_dir / "config.json").exists()


def test_config_set_replaces_previous_config(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Replace (not merge) the previous ``config.json``."""
    store = InMemoryKeyStore()
    _run(
        capsys,
        "config",
        "set",
        "--provider",
        "openai",
        "--api-url",
        "https://gateway.example/v1/chat/completions",
        "--api-key",
        KEY,
        keystore=store,
    )

    code, _, _ = _run(
        capsys, "config", "set", "--provider", "gemini", "--api-key", KEY, keystore=store
    )

    assert code == 0
    assert _config_json(config_dir) == {"provider": "gemini", "model": "gemini-3.5-flash-lite"}


# =========================================================================== gate config show


def _show(capsys: pytest.CaptureFixture[str], keystore: Any) -> tuple[int, dict[str, str], str]:
    code, out, err = _run(capsys, "config", "show", keystore=keystore)
    lines = dict(line.split(": ", 1) for line in out.strip().splitlines())
    assert list(lines) == ["provider", "api_url", "model", "api_key"]
    return code, lines, out + err


def test_config_show_after_set(capsys: pytest.CaptureFixture[str], config_dir: Path) -> None:
    """Show the stored provider, defaults, and ``set (keyring)`` without the raw key."""
    store = InMemoryKeyStore()
    _run(capsys, "config", "set", "--provider", "claude", "--api-key", KEY, keystore=store)

    code, lines, raw = _show(capsys, store)

    assert code == 0
    assert lines == {
        "provider": "claude (config)",
        "api_url": "https://api.anthropic.com/v1/messages (default)",
        "model": "claude-haiku-5-5 (config)",
        "api_key": "set (keyring)",
    }
    assert KEY not in raw


def test_config_show_defaults(capsys: pytest.CaptureFixture[str], config_dir: Path) -> None:
    """Show Gemini defaults and ``not set`` when nothing is configured."""
    code, lines, _ = _show(capsys, InMemoryKeyStore())

    assert code == 0
    assert lines["provider"] == "gemini (default)"
    assert lines["model"] == "gemini-3.5-flash-lite (default)"
    assert lines["api_key"] == "not set"


def test_config_show_env_precedence(
    capsys: pytest.CaptureFixture[str], config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Report env overrides (``GATE_CRITIC_*``) over keyring and ``config.json``."""
    store = InMemoryKeyStore({(SERVICE, "openai"): "kr-key", (SERVICE, "claude"): "kr-claude"})
    _run(capsys, "config", "set", "--provider", "claude", "--api-key", KEY, keystore=store)
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "openai")
    monkeypatch.setenv("GATE_CRITIC_MODEL", "gpt-env")
    monkeypatch.setenv("GATE_CRITIC_API_URL", "https://env.example/v1/chat/completions")
    monkeypatch.setenv("GATE_CRITIC_API_KEY", "env-secret-key")

    code, lines, raw = _show(capsys, store)

    assert code == 0
    assert lines == {
        "provider": "openai (env)",
        "api_url": "https://env.example/v1/chat/completions (env)",
        "model": "gpt-env (env)",
        "api_key": "set (env)",
    }
    assert "env-secret-key" not in raw and "kr-key" not in raw


def test_config_show_keyless_provider(capsys: pytest.CaptureFixture[str], config_dir: Path) -> None:
    """Show ``not required`` for a keyless provider without a key."""
    _run(capsys, "config", "set", "--provider", "ollama", keystore=InMemoryKeyStore())

    _, lines, _ = _show(capsys, InMemoryKeyStore())

    assert lines["provider"] == "ollama (config)"
    assert lines["api_key"] == "not required"


def test_config_show_keyring_unavailable(
    capsys: pytest.CaptureFixture[str], config_dir: Path
) -> None:
    """Show ``not set`` (exit 0) when the keyring cannot be used and no env key exists."""
    code, lines, _ = _show(capsys, UnavailableKeyStore())

    assert code == 0
    assert lines["api_key"] == "not set"


def test_config_show_invalid_config(capsys: pytest.CaptureFixture[str], config_dir: Path) -> None:
    """Exit 1 on an invalid ``config.json`` and never echo a plaintext key from it."""
    config_dir.mkdir(parents=True)
    (config_dir / "config.json").write_text(
        json.dumps({"provider": "openai", "api_key": KEY}), encoding="utf-8"
    )

    code, out, err = _run(capsys, "config", "show", keystore=InMemoryKeyStore())

    assert code == 1
    assert KEY not in out + err


# =========================================================================== gate init


def _settings_hooks(path: Path) -> dict[str, list[dict[str, Any]]]:
    data = json.loads(path.read_text(encoding="utf-8"))
    hooks = {
        event: [hook for entry in data["hooks"][event] for hook in entry["hooks"]]
        for event in ("PreToolUse", "PostToolUse")
    }
    return hooks


def test_init_generates_extending_policy_and_fail_closed_hooks(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Generate a valid ``gate.yaml`` extending ``gate:default`` and blocking hooks."""
    code, _, _ = _run(capsys, "init", "--dir", str(tmp_path))

    assert code == 0
    raw = (tmp_path / "gate.yaml").read_bytes()
    document = yaml.safe_load(raw)
    assert document["extends"] == ["gate:default"]
    assert document["policy_version"] == "0.3.2"  # v0.3.2 release (SPEC §9.10)
    assert document["allow_mode"] == "passthrough"
    assert document["loop_breaker"] == {"max_denials": 3}
    assert document["security_unit"]["context_mode"] == "BLIND"
    resolved = parse_config(raw)
    SecurityPolicy.from_config(resolved["security_unit"])

    hooks = _settings_hooks(tmp_path / ".claude" / "settings.json")
    assert hooks["PreToolUse"] and hooks["PostToolUse"]
    assert all(hook["onFailure"] == "block" for group in hooks.values() for hook in group)
    assert any(
        h["url"] == "http://127.0.0.1:8000/hook/claude/pre-tool" for h in hooks["PreToolUse"]
    )
    assert any(
        h["url"] == "http://127.0.0.1:8000/hook/claude/post-tool" for h in hooks["PostToolUse"]
    )


def _rules(directory: Path) -> dict[str, dict[str, Any]]:
    document = yaml.safe_load((directory / "gate.yaml").read_text(encoding="utf-8"))
    return {rule["id"]: rule for rule in document["security_unit"]["rules"]}


def test_init_scans_directory(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """Exclude existing build dirs from the ``rm`` rule and deny ``rm`` in ``migrations/``."""
    for name in ("dist", "node_modules", "migrations", "src"):
        (tmp_path / name).mkdir()

    code, _, _ = _run(capsys, "init", "--dir", str(tmp_path))

    assert code == 0
    rules = _rules(tmp_path)
    assert rules["rm-needs-approval"]["decision"] == "ASK"
    assert set(rules["rm-needs-approval"]["exclude_target_glob"]) == {
        "dist/**",
        "node_modules/**",
        "/tmp/**",
    }
    assert rules["rm-migrations"]["decision"] == "DENY"

    unit = SecurityGateUnit(policy_version="0.2.1")
    unit.bind("session-1", parse_config((tmp_path / "gate.yaml").read_bytes())["security_unit"])

    def rm(target: str) -> GateVerdict | None:
        return unit.check_deterministic(make_event("Bash", {"command": f"rm -rf {target}"}))

    assert rm("dist/bundle.js") is None
    ask = rm("src/app.py")
    assert ask is not None and ask.decision == "ASK"
    deny = rm("migrations/0001.sql")
    assert deny is not None and deny.decision == "DENY"


def test_init_without_detected_dirs(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """Emit only ``/tmp/**`` exclusions and no migrations rule in an empty directory."""
    _run(capsys, "init", "--dir", str(tmp_path))

    rules = _rules(tmp_path)
    assert rules["rm-needs-approval"]["exclude_target_glob"] == ["/tmp/**"]
    assert "rm-migrations" not in rules


@pytest.mark.parametrize("existing", ["gate.yaml", ".claude/settings.json"])
def test_init_never_overwrites_without_force(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, existing: str
) -> None:
    """Exit 1 and write nothing at all if either target file already exists."""
    target = tmp_path / existing
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text("keep me", encoding="utf-8")

    code, _, _ = _run(capsys, "init", "--dir", str(tmp_path))

    assert code == 1
    assert target.read_text(encoding="utf-8") == "keep me"
    other = {"gate.yaml", ".claude/settings.json"} - {existing}
    assert not (tmp_path / other.pop()).exists()


def test_init_force_overwrites(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """Overwrite both files with ``--force``."""
    (tmp_path / "gate.yaml").write_text("old", encoding="utf-8")

    code, _, _ = _run(capsys, "init", "--dir", str(tmp_path), "--force")

    assert code == 0
    assert yaml.safe_load((tmp_path / "gate.yaml").read_text())["extends"] == ["gate:default"]


def test_init_defaults_to_cwd(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Initialize the current directory when ``--dir`` is omitted."""
    monkeypatch.chdir(tmp_path)

    code, _, _ = _run(capsys, "init")

    assert code == 0
    assert (tmp_path / "gate.yaml").exists()
    assert (tmp_path / ".claude" / "settings.json").exists()


# =========================================================================== gate lock


def _digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _policy_file(directory: Path) -> Path:
    return write_gate_yaml(directory, base_policy(), policy_version="0.2.1")


def test_lock_writes_lockfile_and_hardening_hints(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Write ``.gate.lock`` (exact JSON format) and print ``chmod 444`` + the env export."""
    policy = _policy_file(tmp_path)
    digest = _digest(policy)

    code, out, _ = _run(capsys, "lock", "--config", str(policy))

    assert code == 0
    lockfile = tmp_path / ".gate.lock"
    expected = {"policy": "gate.yaml", "sha256": digest, "version": 1}
    assert (
        lockfile.read_text(encoding="utf-8")
        == json.dumps(expected, sort_keys=True, indent=2) + "\n"
    )
    assert ("attrib +R" if sys.platform == "win32" else "chmod 444") in out  # SPEC §25.3
    assert f"GATE_POLICY_SHA256={digest}" in out


def test_lock_refuses_invalid_policy(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    """Refuse to lock a policy that does not validate."""
    policy = tmp_path / "gate.yaml"
    policy.write_text(
        yaml.safe_dump({"policy_version": "0.2.1", "security_unit": {"context_mode": "BLIND"}}),
        encoding="utf-8",
    )

    code, _, _ = _run(capsys, "lock", "--config", str(policy))

    assert code == 1
    assert not (tmp_path / ".gate.lock").exists()


def test_lock_defaults_to_gate_config_env(
    capsys: pytest.CaptureFixture[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Lock ``$GATE_CONFIG`` when ``--config`` is omitted."""
    policy = _policy_file(tmp_path)
    monkeypatch.setenv("GATE_CONFIG", str(policy))
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)

    code, _, _ = _run(capsys, "lock")

    assert code == 0
    assert json.loads((tmp_path / ".gate.lock").read_text())["sha256"] == _digest(policy)


def test_lock_overwrites_after_policy_change(
    capsys: pytest.CaptureFixture[str], tmp_path: Path
) -> None:
    """Re-lock after an intentional policy change."""
    policy = _policy_file(tmp_path)
    _run(capsys, "lock", "--config", str(policy))
    write_gate_yaml(tmp_path, base_policy(rules=[]), policy_version="0.2.2")

    code, _, _ = _run(capsys, "lock", "--config", str(policy))

    assert code == 0
    assert json.loads((tmp_path / ".gate.lock").read_text())["sha256"] == _digest(policy)


# =========================================================================== lockfile lockdown


def test_lockfile_name() -> None:
    """Pin the lockfile name."""
    assert importlib.import_module("gate.main").LOCKFILE_NAME == ".gate.lock"


@pytest.fixture
def locked_policy(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> Path:
    """Return a policy locked with ``gate lock``."""
    policy = _policy_file(tmp_path)
    assert _run(capsys, "lock", "--config", str(policy))[0] == 0
    return policy


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    """Return an isolated ``audit.jsonl`` location."""
    return tmp_path / "audit.jsonl"


def _pre_tool(tool: str, tool_input: dict[str, Any]) -> dict[str, Any]:
    return {
        "session_id": "lock-session",
        "transcript_path": "/tmp/t.jsonl",
        "cwd": "/repo",
        "permission_mode": "default",
        "hook_event_name": "PreToolUse",
        "tool_name": tool,
        "tool_input": tool_input,
    }


def _decision(policy: Path, audit_path: Path) -> dict[str, Any]:
    with TestClient(create_app(config_path=policy, audit_path=audit_path)) as client:
        hook = client.post(PRE_TOOL, json=_pre_tool("Read", {"file_path": "README.md"})).json()
        authzen = client.post(
            AUTHZEN,
            json={
                "subject": {"type": "agent", "id": "claude-code"},
                "action": {"name": "Read"},
                "resource": {
                    "type": "tool_call",
                    "id": "Read",
                    "properties": {"file_path": "README.md"},
                },
                "context": {"session_id": "lock-authzen"},
            },
        ).json()
    return {"hook": hook, "authzen": authzen}


def _assert_lockdown(result: dict[str, Any]) -> None:
    assert result["hook"]["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert result["authzen"]["decision"] is False
    assert result["authzen"]["context"]["gate"] == "policy-lock"
    assert result["authzen"]["context"]["rule_id"] == "builtin:policy-lock"


def test_matching_lockfile_runs_normally(locked_policy: Path, audit_path: Path) -> None:
    """Serve normally when ``.gate.lock`` matches the policy."""
    result = _decision(locked_policy, audit_path)

    assert result["hook"] == {}
    assert result["authzen"]["decision"] is True


def test_tampered_policy_enters_lockdown(locked_policy: Path, audit_path: Path) -> None:
    """Enter Lockdown Mode when the policy changed after ``gate lock``."""
    with locked_policy.open("a", encoding="utf-8") as handle:
        handle.write("# loosened\n")

    _assert_lockdown(_decision(locked_policy, audit_path))


@pytest.mark.parametrize(
    "content",
    [
        "",
        "not json",
        "[]",
        '{"version": 1}',
        '{"version": 1, "sha256": "xyz"}',
        '{"version": 1, "sha256": 42}',
        "VALID_BUT_VERSION_2",
        "VALID_BUT_NO_VERSION",
    ],
    ids=[
        "empty",
        "not-json",
        "array",
        "no-digest",
        "bad-digest",
        "digest-type",
        "v2",
        "no-version",
    ],
)
def test_malformed_lockfile_enters_lockdown(
    locked_policy: Path, audit_path: Path, content: str
) -> None:
    """Fail closed on any malformed lockfile, even if it carries the right digest."""
    digest = _digest(locked_policy)
    if content == "VALID_BUT_VERSION_2":
        content = json.dumps({"policy": "gate.yaml", "sha256": digest, "version": 2})
    elif content == "VALID_BUT_NO_VERSION":
        content = json.dumps({"policy": "gate.yaml", "sha256": digest})
    (locked_policy.parent / ".gate.lock").write_text(content, encoding="utf-8")

    _assert_lockdown(_decision(locked_policy, audit_path))


def test_lockfile_digest_is_case_insensitive(locked_policy: Path, audit_path: Path) -> None:
    """Accept an upper-case, whitespace-padded digest like ``GATE_POLICY_SHA256`` does."""
    lock = {"policy": "gate.yaml", "sha256": f" {_digest(locked_policy).upper()}\n", "version": 1}
    (locked_policy.parent / ".gate.lock").write_text(json.dumps(lock), encoding="utf-8")

    assert _decision(locked_policy, audit_path)["hook"] == {}


def test_env_digest_takes_precedence_over_lockfile(
    locked_policy: Path, audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Ignore a stale lockfile when ``GATE_POLICY_SHA256`` matches."""
    (locked_policy.parent / ".gate.lock").write_text("garbage", encoding="utf-8")
    monkeypatch.setenv("GATE_POLICY_SHA256", _digest(locked_policy))

    assert _decision(locked_policy, audit_path)["hook"] == {}


def test_env_mismatch_wins_over_matching_lockfile(
    locked_policy: Path, audit_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Enter lockdown on an env mismatch even if the lockfile matches."""
    monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)

    _assert_lockdown(_decision(locked_policy, audit_path))


def test_no_lock_at_all_runs_normally(tmp_path: Path, audit_path: Path) -> None:
    """Run normally without a lockfile and without ``GATE_POLICY_SHA256``."""
    assert _decision(_policy_file(tmp_path), audit_path)["hook"] == {}


@pytest.mark.parametrize(
    ("tool", "payload"),
    [
        ("Write", {"file_path": ".gate.lock", "content": "{}"}),
        ("Edit", {"file_path": "/repo/.gate.lock", "old_string": "a", "new_string": "b"}),
        ("Bash", {"command": "rm -f .gate.lock"}),
        ("Bash", {"command": "chmod 644 .gate.lock"}),
    ],
)
def test_lockfile_is_self_protected(tool: str, payload: dict[str, Any]) -> None:
    """Deny agent modifications of ``.gate.lock`` via ``builtin:self-protect``."""
    unit = SecurityGateUnit(policy_version="0.2.1")
    unit.bind("session-1", base_policy())

    verdict = unit.check_deterministic(make_event(tool, payload))

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "builtin:self-protect"


def test_lockfile_read_is_allowed() -> None:
    """Allow read-only tools on ``.gate.lock``."""
    unit = SecurityGateUnit(policy_version="0.2.1")
    unit.bind("session-1", base_policy())
    assert unit.check_deterministic(make_event("Read", {"file_path": ".gate.lock"})) is None


# =========================================================================== gate check


@pytest.fixture
def project(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> Iterator[Path]:
    """Return a fully hardened project: ``gate init`` + ``gate lock`` + ``chmod 444``."""
    root = tmp_path / "project"
    root.mkdir()
    assert _run(capsys, "init", "--dir", str(root))[0] == 0
    assert _run(capsys, "lock", "--config", str(root / "gate.yaml"))[0] == 0
    for name in ("gate.yaml", ".gate.lock"):
        (root / name).chmod(0o444)
    yield root
    for name in ("gate.yaml", ".gate.lock"):
        if (root / name).exists():
            (root / name).chmod(0o644)


def _key_store() -> InMemoryKeyStore:
    return InMemoryKeyStore({(SERVICE, "gemini"): KEY})


def _check(
    capsys: pytest.CaptureFixture[str], root: Path, *extra: str, keystore: Any = None
) -> tuple[int, dict[str, str], str]:
    code, out, err = _run(
        capsys,
        "check",
        "--config",
        str(root / "gate.yaml"),
        *extra,
        keystore=keystore if keystore is not None else _key_store(),
    )
    statuses: dict[str, str] = {}
    order: list[str] = []
    for line in out.strip().splitlines():
        status, rest = line.split(" ", 1)
        check_id = rest.split(":", 1)[0]
        statuses[check_id] = status
        order.append(check_id)
    assert order == CHECK_IDS
    assert set(statuses.values()) <= {"OK", "WARN", "FAIL"}
    return code, statuses, out + err


def _snapshot(root: Path) -> dict[str, tuple[bytes, int]]:
    return {
        str(p.relative_to(root)): (p.read_bytes(), stat.S_IMODE(p.stat().st_mode))
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def _unlock(path: Path) -> None:
    path.chmod(0o644)


def test_check_healthy_project(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Report six ``OK`` lines and exit 0 for a hardened project, modifying nothing."""
    before = _snapshot(project)

    code, statuses, raw = _check(capsys, project)

    assert code == 0
    assert statuses == dict.fromkeys(CHECK_IDS, "OK")
    assert KEY not in raw
    assert _snapshot(project) == before


def test_check_missing_lockfile_warns(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Warn when no lockfile and no ``GATE_POLICY_SHA256`` exist."""
    lockfile = project / ".gate.lock"
    lockfile.chmod(lockfile.stat().st_mode | stat.S_IWRITE)  # Windows refuses read-only deletes
    lockfile.unlink()

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["lockfile"] == "WARN"


def test_check_tampered_policy_fails(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Fail the lockfile check after the policy changed."""
    policy = project / "gate.yaml"
    _unlock(policy)
    with policy.open("a", encoding="utf-8") as handle:
        handle.write("# loosened\n")
    policy.chmod(0o444)
    before = _snapshot(project)

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["lockfile"] == "FAIL"
    assert statuses["policy"] == "OK"
    assert _snapshot(project) == before


def test_check_malformed_lockfile_fails(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Fail the lockfile check on a malformed lockfile."""
    lock = project / ".gate.lock"
    _unlock(lock)
    lock.write_text("not json", encoding="utf-8")
    lock.chmod(0o444)

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["lockfile"] == "FAIL"


def test_check_env_digest_mismatch_fails(
    capsys: pytest.CaptureFixture[str], project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Check ``GATE_POLICY_SHA256`` first, as the daemon does."""
    monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["lockfile"] == "FAIL"


def test_check_disabled_self_protect_fails(
    capsys: pytest.CaptureFixture[str], project: Path
) -> None:
    """Fail when the effective policy disables self-protection (no ``extends``)."""
    policy = project / "gate.yaml"
    _unlock(policy)
    write_gate_yaml(project, base_policy(self_protect=False), policy_version="0.2.1")

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["policy"] == "OK"
    assert statuses["self_protect"] == "FAIL"


def test_check_invalid_policy_fails(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Fail ``policy`` (and ``self_protect``) on a policy that does not validate."""
    policy = project / "gate.yaml"
    _unlock(policy)
    policy.write_text(
        yaml.safe_dump({"policy_version": "x", "extends": ["gate:nope"]}), encoding="utf-8"
    )

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["policy"] == "FAIL"
    assert statuses["self_protect"] == "FAIL"


def _rewrite_hooks(project: Path, mutate: Any) -> None:
    path = project / ".claude" / "settings.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    mutate(data)
    path.write_text(json.dumps(data), encoding="utf-8")


@pytest.mark.parametrize(
    "mutate",
    [
        lambda d: d["hooks"]["PreToolUse"][0]["hooks"][0].pop("onFailure"),
        lambda d: d["hooks"]["PreToolUse"][0]["hooks"][0].update(onFailure="allow"),
        lambda d: d["hooks"]["PostToolUse"][0]["hooks"][0].pop("onFailure"),
        lambda d: d["hooks"].pop("PreToolUse"),
    ],
    ids=["pre-missing", "pre-allow", "post-missing", "no-pre-hook"],
)
def test_check_hooks_must_fail_closed(
    capsys: pytest.CaptureFixture[str], project: Path, mutate: Any
) -> None:
    """Fail unless every PreToolUse/PostToolUse hook uses ``"onFailure": "block"``."""
    _rewrite_hooks(project, mutate)

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["hooks"] == "FAIL"


def test_check_missing_hooks_file_fails(capsys: pytest.CaptureFixture[str], project: Path) -> None:
    """Fail when ``.claude/settings.json`` is missing."""
    (project / ".claude" / "settings.json").unlink()

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["hooks"] == "FAIL"


def test_check_hooks_option(
    capsys: pytest.CaptureFixture[str], project: Path, tmp_path: Path
) -> None:
    """Read the hooks file given by ``--hooks``."""
    custom = tmp_path / "elsewhere" / "settings.json"
    custom.parent.mkdir()
    custom.write_text((project / ".claude" / "settings.json").read_text(), encoding="utf-8")
    (project / ".claude" / "settings.json").unlink()

    code, statuses, _ = _check(capsys, project, "--hooks", str(custom))

    assert code == 0
    assert statuses["hooks"] == "OK"


@pytest.mark.parametrize("name", ["gate.yaml", ".gate.lock"])
def test_check_writable_files_warn(
    capsys: pytest.CaptureFixture[str], project: Path, name: str
) -> None:
    """Warn when the policy or the lockfile has any write permission bit set."""
    (project / name).chmod(0o644)

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["writable"] == "WARN"


def test_check_plaintext_key_in_config_fails(
    capsys: pytest.CaptureFixture[str], project: Path, config_dir: Path
) -> None:
    """Fail the critic check on a plaintext key in ``config.json`` without printing it."""
    config_dir.mkdir(parents=True)
    (config_dir / "config.json").write_text(
        json.dumps({"provider": "gemini", "api_key": KEY}), encoding="utf-8"
    )

    code, statuses, raw = _check(capsys, project)

    assert code == 1
    assert statuses["critic"] == "FAIL"
    assert KEY not in raw


@pytest.mark.parametrize(
    "keystore", [InMemoryKeyStore(), UnavailableKeyStore()], ids=["empty", "unavailable"]
)
def test_check_missing_key_warns(
    capsys: pytest.CaptureFixture[str], project: Path, keystore: Any
) -> None:
    """Warn when the provider needs a key and none is available."""
    code, statuses, _ = _check(capsys, project, keystore=keystore)

    assert code == 1
    assert statuses["critic"] == "WARN"


def test_check_env_key_is_enough(
    capsys: pytest.CaptureFixture[str], project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Accept ``GATE_CRITIC_API_KEY`` even without a usable keyring."""
    monkeypatch.setenv("GATE_CRITIC_API_KEY", KEY)

    code, statuses, raw = _check(capsys, project, keystore=UnavailableKeyStore())

    assert code == 0
    assert statuses["critic"] == "OK"
    assert KEY not in raw


def test_check_mocked_critic_warns(
    capsys: pytest.CaptureFixture[str], project: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Warn when ``GATE_CRITIC_MOCK`` bypasses the real critic."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")

    code, statuses, _ = _check(capsys, project)

    assert code == 1
    assert statuses["critic"] == "WARN"


# =========================================================================== packaging


def test_packaging_wiring() -> None:
    """Declare the ``gate`` console script, the ``keyring`` dependency, and version 0.3.2."""
    pyproject = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    project = pyproject["project"]

    assert project["version"] == "0.3.2"
    assert project["scripts"]["gate"] == "gate.cli:main"
    assert any(dep.replace(" ", "").startswith("keyring") for dep in project["dependencies"])
    assert gate.__version__ == "0.3.2"
