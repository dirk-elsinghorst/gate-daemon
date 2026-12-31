"""v0.3.2 contracts (``SPEC.md`` §25). Fully offline.

One focused test per behavioral contract:

- Windows path normalization: backslash ``builtin:self-protect`` denials, and backslash
  ``exclude_target_glob`` handling that never weakens the §8.1 escape and traversal guards
  (§25.1);
- read-only atomic replacement that clears ``S_IWRITE`` only to retry, and leaves the file
  untouched when the retry fails (§25.2);
- the Windows service lifecycle: ``--install-service`` guidance, detached spawn flags, a
  liveness probe that never calls ``os.kill``, and OS-accurate read-only hints (§25.3);
- grouped ``gate --help`` (§25.4);
- ``gate audit pubkey``: key sources, no secret leaks, clean failures, and the reserved word
  (§25.5);
- the cross-agent ``SKILL.md`` and the wheel-bundled docs (§25.6).

Windows branches are reached through explicit ``platform`` arguments, ``sys.platform`` or a
simulated ``PermissionError``, never by patching ``os.name``. New names are looked up lazily, so
before they exist each test fails on its own.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import os
import re
import signal
import stat
import subprocess
import sys
import tomllib
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
import yaml

from gate.units.security import SecurityGateUnit
from tests.helpers import (
    REPO_ROOT,
    InMemoryKeyStore,
    UnavailableKeyStore,
    base_policy,
    make_event,
    write_gate_yaml,
)

pytestmark = pytest.mark.zero_key_default

# Built from pieces so that this file itself never carries the literals it forbids.
PRIVATE_REFERENCES = ("ROAD" + "MAP.md", "CLA" + "UDE.md", "." + "github/")
HMAC_SECRET = "f" * 24 + "audit-hmac-canary-0123456789"
SKILL = REPO_ROOT / "skills" / "gate-daemon" / "SKILL.md"
BUNDLED = {
    "docs/CLI.md": "gate/_bundled/docs/CLI.md",
    "docs/POLICY.md": "gate/_bundled/docs/POLICY.md",
    "docs/INTEGRATIONS.md": "gate/_bundled/docs/INTEGRATIONS.md",
    "skills/gate-daemon/SKILL.md": "gate/_bundled/skills/gate-daemon/SKILL.md",
}
HELP_GROUPS = {
    "Start:": ("demo", "setup", "init", "config"),
    "Daemon:": ("up", "down", "status", "reload", "stop", "resume", "session", "hook"),
    "Policy & Audit:": ("lock", "restore", "policy", "audit", "audit-keygen", "verify-audit"),
    "Inspect:": ("check", "explain", "trace", "telemetry"),
}


# --------------------------------------------------------------------------- helpers


def _run(*argv: str, keystore: Any = None, runner: Any = None) -> tuple[int, str, str]:
    """Run ``gate.cli.main`` with captured output."""
    kwargs: dict[str, Any] = {"keystore": keystore if keystore is not None else InMemoryKeyStore()}
    if runner is not None:
        kwargs["runner"] = runner
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code: int = importlib.import_module("gate.cli").main(list(argv), **kwargs)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _keypair() -> tuple[bytes, bytes]:
    """Return a fresh ``(private PEM, public PEM)`` pair as ``gate audit-keygen`` writes it."""
    pair: tuple[bytes, bytes] = importlib.import_module("gate.audit").generate_keypair()
    return pair


def _signed_policy(directory: Path, **audit: Any) -> Path:
    """Write a valid ``gate.yaml`` with the given ``audit:`` block."""
    directory.mkdir(parents=True, exist_ok=True)
    path = write_gate_yaml(directory, base_policy())
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    document["audit"] = audit
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _private_body(private_pem: bytes) -> list[str]:
    """Return the base64 body lines of a PEM private key (what must never leak)."""
    return [line for line in private_pem.decode("ascii").splitlines() if "-----" not in line]


def _assert_no_secret(private_pem: bytes, *streams: str) -> None:
    """Assert no private key material or HMAC secret appears in ``streams``."""
    for text in streams:
        assert "PRIVATE KEY" not in text
        assert HMAC_SECRET not in text
        for line in _private_body(private_pem):
            assert line not in text


class _NoRunner:
    """A ``Runner`` that fails the test if any service-manager command is run."""

    def __call__(self, argv: Any) -> int:
        """Refuse to run ``argv``."""
        raise AssertionError(f"ran a service command: {argv}")


# --------------------------------------------------------------------------- §25.1 paths


@pytest.mark.parametrize(
    "path",
    [
        "C:\\repo\\.claude\\settings.json",
        "C:\\repo\\gate.yaml",
        "C:\\repo\\.gate.lock",
        "C:\\repo\\src\\gate\\main.py",
    ],
)
def test_self_protect_denies_windows_backslash_paths(path: str) -> None:
    r"""Drive-letter paths with ``\`` separators hit ``builtin:self-protect`` (§25.1)."""
    unit = SecurityGateUnit(policy_version="0.3.2")
    unit.bind("session-1", base_policy())
    for tool, payload in (
        ("Write", {"file_path": path, "content": "x"}),
        ("Bash", {"command": f"rm -f '{path}'"}),
    ):
        verdict = unit.check_deterministic(make_event(tool, payload))
        assert verdict is not None, (tool, path)
        assert verdict.decision == "DENY"
        assert verdict.rule_id == "builtin:self-protect"


def test_backslash_targets_match_but_exclusions_never_loosen(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    r"""Matching normalizes ``\`` on every OS; exclusion only on Windows, never past ``..``."""
    targets = importlib.import_module("gate.targets")
    dist = [targets.compile_glob("dist/**")]

    assert targets.normalize_target("C:\\repo\\notes\\a.txt") == "C:/repo/notes/a.txt"
    assert targets.paths_related("C:\\repo\\notes\\a.txt", "notes/a.txt")
    assert targets.glob_target_matches("notes\\*", "notes/a.txt")
    assert targets.glob_matches(dist, targets.normalize_target("dist\\sub\\x.js"))

    monkeypatch.setattr(sys, "platform", "win32")
    assert targets.remaining_targets({"file_path": "dist\\old.js"}, dist) == ()
    assert targets.remaining_targets({"file_path": "dist\\..\\src\\app.py"}, dist) == (
        "src/app.py",
    )
    for word in ("'dist\\old.js'", "dist/$X", "dist/*", "dist/../src/app.py"):
        assert targets.remaining_targets({"command": f"rm {word}"}, dist) != (), word

    monkeypatch.setattr(sys, "platform", "linux")
    assert targets.remaining_targets({"file_path": "dist\\old.js"}, dist) != ()


# --------------------------------------------------------------------------- §25.2 atomic replace


def _windows_replace(calls: list[tuple[str, str]], *, always_fail: bool) -> Callable[..., None]:
    """Simulate Windows ``os.replace``: refuse a read-only (or every) destination."""
    real = os.replace

    def replace(src: Any, dst: Any) -> None:
        calls.append((str(src), str(dst)))
        target = Path(dst)
        if always_fail or (target.exists() and not target.stat().st_mode & stat.S_IWRITE):
            raise PermissionError(13, "Access is denied", str(dst))
        real(src, dst)

    return replace


def test_atomic_write_clears_readonly_bit_only_to_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A read-only destination is replaced on retry and keeps the intended mode (§25.2)."""
    fsutil = importlib.import_module("gate.fsutil")
    target = tmp_path / "gate.yaml"
    target.write_text("old\n", encoding="utf-8")
    target.chmod(0o444)
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(fsutil.os, "replace", _windows_replace(calls, always_fail=False))

    fsutil.atomic_write(target, "new\n", 0o444)

    assert target.read_text(encoding="utf-8") == "new\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o444
    assert len(calls) == 2
    assert sorted(p.name for p in tmp_path.iterdir()) == ["gate.yaml"]


def test_atomic_write_leaves_file_untouched_when_replace_keeps_failing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A file held open elsewhere keeps its bytes and mode; the error names it (§25.2)."""
    fsutil = importlib.import_module("gate.fsutil")
    target = tmp_path / "gate.yaml"
    target.write_text("old\n", encoding="utf-8")
    target.chmod(0o444)
    calls: list[tuple[str, str]] = []
    monkeypatch.setattr(fsutil.os, "replace", _windows_replace(calls, always_fail=True))

    with pytest.raises(PermissionError) as info:
        fsutil.atomic_write(target, "new\n", 0o444)

    assert str(target) in str(info.value)
    assert "another process" in str(info.value)
    assert len(calls) == 2
    assert target.read_text(encoding="utf-8") == "old\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o444
    assert sorted(p.name for p in tmp_path.iterdir()) == ["gate.yaml"]


# --------------------------------------------------------------------------- §25.3 services


def test_install_service_on_windows_exits_with_wsl2_guidance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows gets ``gate up`` / WSL2 guidance, exit 1, and nothing written (§25.3)."""
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.chdir(tmp_path)
    write_gate_yaml(tmp_path, base_policy())
    runs: list[tuple[str, ...]] = [
        ("up", "--install-service", "--platform", "windows"),
        ("down", "--uninstall-service", "--platform", "windows"),
    ]
    for argv in runs:
        code, out, err = _run(*argv, runner=_NoRunner())
        assert code == 1, (argv, err)
        assert "gate up" in err and "WSL2" in err and "systemd --user" in err, err
        assert "Traceback" not in out + err

    monkeypatch.setattr(sys, "platform", "win32")
    code, _, err = _run("up", "--install-service", runner=_NoRunner())
    assert code == 1
    assert "WSL2" in err and "Traceback" not in err
    assert not (tmp_path / "home").exists()


def test_windows_spawner_detaches_and_never_probes_with_os_kill(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Windows spawn flags, a non-destructive ``alive`` and a clean ``terminate`` (§25.3)."""
    service = importlib.import_module("gate.service")
    assert service.CREATE_NEW_PROCESS_GROUP == 0x00000200
    assert service.DETACHED_PROCESS == 0x00000008
    if sys.platform == "win32":  # exercise the real ctypes probe live on Windows runners
        assert service.windows_process_alive(os.getpid()) is True
    spawned: dict[str, Any] = {}

    class FakePopen:
        """Capture ``Popen`` keyword arguments."""

        pid = 4321

        def __init__(self, argv: Any, **kwargs: Any) -> None:
            spawned.update(kwargs)

    monkeypatch.setattr(subprocess, "Popen", FakePopen)
    spawner = service.PopenSpawner(platform="win32")
    pid = spawner.spawn(["gate-daemon"], env={}, cwd=tmp_path, log_path=tmp_path / "d.log")
    assert pid == 4321
    flags = service.CREATE_NEW_PROCESS_GROUP | service.DETACHED_PROCESS
    assert spawned["creationflags"] & flags == flags
    assert not spawned.get("start_new_session")

    def forbidden(*args: Any) -> Any:
        """Fail on any POSIX-only probe."""
        raise AssertionError(f"POSIX probe on Windows: {args}")

    probes: list[int] = []

    def probe(pid: int) -> bool:
        """Record a Win32 liveness probe; the process is (stubbornly) alive."""
        probes.append(pid)
        return True

    monkeypatch.setattr(service.os, "waitpid", forbidden)
    monkeypatch.setattr(service.os, "kill", forbidden)
    monkeypatch.setattr(service, "windows_process_alive", probe)
    assert spawner.alive(4321) is True
    assert probes == [4321]

    def gone(pid: int, sig: int) -> None:
        """Simulate ``TerminateProcess`` on a process that no longer exists."""
        raise OSError(22, "The parameter is incorrect")

    monkeypatch.setattr(service.os, "kill", gone)
    monkeypatch.delattr(signal, "SIGKILL", raising=False)  # absent on Windows already
    spawner.terminate(4321, timeout_s=0.0)


def test_lock_and_check_hints_are_accurate_per_os(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """POSIX keeps ``chmod 444``; Windows gets ``attrib +R`` and the NTFS ACL caveat (§25.3)."""
    policy = write_gate_yaml(tmp_path, base_policy())
    monkeypatch.setattr(sys, "platform", "linux")
    code, out, err = _run("lock", "--config", str(policy))
    assert code == 0, err
    assert "chmod 444" in out and "attrib" not in out

    monkeypatch.setattr(sys, "platform", "win32")
    code, out, err = _run("lock", "--config", str(policy))
    assert code == 0, err
    assert "attrib +R" in out and "chmod 444" not in out
    assert "ACL" in out and "0444" not in out

    _, out, _ = _run("check", "--config", str(policy))
    writable = [line for line in out.splitlines() if "writable" in line]
    assert writable and "attrib +R" in writable[0] and "chmod" not in writable[0]


# --------------------------------------------------------------------------- §25.4 help


def test_grouped_help_lists_every_command_with_quickstart_footer() -> None:
    """``gate --help`` shows four groups, every command once, and a 2-line footer (§25.4)."""
    cli = importlib.import_module("gate.cli")
    commands = {
        name
        for action in cli._parser()._actions
        if hasattr(action, "choices") and isinstance(action.choices, dict)
        for name in action.choices
    }
    assert commands == {name for names in HELP_GROUPS.values() for name in names}

    code, out, _ = _run("--help")
    assert code == 0
    lines = out.splitlines()
    starts = {heading: lines.index(heading) for heading in HELP_GROUPS}
    bounds = sorted(starts.values()) + [len(lines)]
    for heading, names in HELP_GROUPS.items():
        begin = starts[heading]
        end = min(b for b in bounds if b > begin)
        section = [line.split()[0] for line in lines[begin + 1 : end] if line.startswith("  ")]
        for name in names:
            assert name in section, (heading, name)
    footer = [line for line in lines if line.strip()][-2:]
    assert footer[0].startswith("Quickstart:") and "gate demo" in footer[0]
    assert "gate init" in footer[1] and "gate up --shadow" in footer[1]
    assert _run("up", "--help")[0] == 0


# --------------------------------------------------------------------------- §25.5 audit pubkey


def test_audit_pubkey_prints_the_public_key_from_key_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Sibling ``.pub`` or in-memory derivation, byte-identical, no secrets (§25.5)."""
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_SECRET)
    private_pem, public_pem = _keypair()
    keys = tmp_path / "keys"
    keys.mkdir()
    private = keys / "audit-signing.key"
    public = keys / "audit-signing.pub"
    private.write_bytes(private_pem)
    public.write_bytes(public_pem)
    policy = _signed_policy(tmp_path, sign=True, key_file=str(private))

    code, out, err = _run("audit", "pubkey", "--policy", str(policy))
    assert code == 0, err
    assert out.encode("utf-8") == public_pem
    _assert_no_secret(private_pem, out, err)

    public.unlink()
    code, out, err = _run("audit", "pubkey", "--policy", str(policy))
    assert code == 0, err
    assert out.encode("utf-8") == public_pem
    _assert_no_secret(private_pem, out, err)

    public.write_bytes(_keypair()[1])  # stale sibling: ignored with a warning
    code, out, err = _run("audit", "pubkey", "--policy", str(policy))
    assert code == 0 and out.encode("utf-8") == public_pem
    assert str(public) in err
    _assert_no_secret(private_pem, out, err)

    unsigned = _signed_policy(tmp_path / "other", sign=False)
    code, out, err = _run("audit", "pubkey", "--policy", str(unsigned), "--key-file", str(private))
    assert code == 0, err
    assert out.encode("utf-8") == public_pem


def test_audit_pubkey_derives_from_key_env_without_any_pub_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A key held only in ``$<audit.key_env>`` yields its public half (§25.5)."""
    private_pem, public_pem = _keypair()
    monkeypatch.setenv("GATE_AUDIT_SIGNING_KEY", private_pem.decode("ascii"))
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_SECRET)
    policy = _signed_policy(tmp_path, sign=True)

    code, out, err = _run(
        "audit", "pubkey", "--policy", str(policy), keystore=UnavailableKeyStore()
    )

    assert code == 0, err
    assert out.encode("utf-8") == public_pem
    assert not list(tmp_path.rglob("*.pub"))
    _assert_no_secret(private_pem, out, err)


def test_audit_pubkey_exits_1_cleanly_when_signing_is_off_or_the_key_is_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disabled signing, a missing file, an empty env or a bad key: exit 1, no stdout (§25.5)."""
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_SECRET)
    bad = tmp_path / "bad.key"
    bad.write_text("-----BEGIN PRIVATE KEY-----\nnot-a-key\n-----END PRIVATE KEY-----\n")
    cases = [
        _signed_policy(tmp_path / "off", sign=False),
        _signed_policy(tmp_path / "missing", sign=True, key_file=str(tmp_path / "nope.key")),
        _signed_policy(tmp_path / "env", sign=True),
        _signed_policy(tmp_path / "bad", sign=True, key_file=str(bad)),
    ]
    for policy in cases:
        code, out, err = _run(
            "audit", "pubkey", "--policy", str(policy), keystore=UnavailableKeyStore()
        )
        assert code == 1, (policy, err)
        assert out == ""
        assert err.startswith("gate: ") and "Traceback" not in err
        assert HMAC_SECRET not in err and "not-a-key" not in err


def test_audit_pubkey_is_reserved_and_documented(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``./pubkey`` is still a log path; ``gate audit pubkey`` has a parser and docs (§25.5)."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / "pubkey").write_text("", encoding="utf-8")
    code, out, err = _run("audit", "./pubkey")
    assert code == 0, err
    assert "no decisions recorded" in out

    parser = importlib.import_module("gate.cli")._audit_pubkey_parser()
    flags = {o for a in parser._actions for o in a.option_strings if o.startswith("--")}
    assert {"--policy", "--key-file"} <= flags
    text = (REPO_ROOT / "docs" / "CLI.md").read_text(encoding="utf-8")
    headings = [line.lower() for line in text.splitlines() if line.startswith("#")]
    assert any("gate audit pubkey" in heading for heading in headings)
    assert "--key-file" in text


# --------------------------------------------------------------------------- §25.6 bundling


def _project() -> dict[str, Any]:
    """Load ``pyproject.toml``."""
    with (REPO_ROOT / "pyproject.toml").open("rb") as handle:
        data: dict[str, Any] = tomllib.load(handle)
    return data


def test_skill_md_is_compact_cross_agent_and_safety_first() -> None:
    """``SKILL.md``: frontmatter, ≤150 lines, safety boundary first, routing table (§25.6)."""
    assert SKILL.is_file(), "missing skills/gate-daemon/SKILL.md"
    text = SKILL.read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 150
    match = re.match(r"---\n(.*?)\n---\n", text, re.DOTALL)
    assert match is not None, "missing YAML frontmatter"
    front = yaml.safe_load(match.group(1))
    assert isinstance(front, dict) and front["name"] == "gate-daemon"
    description = front["description"]
    assert isinstance(description, str) and 0 < len(description) <= 1024
    assert not re.search(r"anthropic|claude", description, re.IGNORECASE)
    for trigger in ("gate.yaml", "polic", "audit", "hook"):
        assert trigger in description.lower(), trigger

    body = text[match.end() :]
    preamble, *sections = re.split(r"^(?=## )", body, flags=re.MULTILINE)
    assert len([line for line in preamble.splitlines() if line.strip()]) <= 5
    assert sections, "SKILL.md has no ## sections"
    boundary = sections[0]
    assert "safety" in boundary.splitlines()[0].lower()
    for token in ("gate.yaml", "gate lock", ".claude/settings.json", "gate down"):
        assert token in boundary, token
    assert re.search(r"must not|never", boundary, re.IGNORECASE)

    version = _project()["project"]["version"]
    for link in ("docs/CLI.md", "docs/POLICY.md", "docs/INTEGRATIONS.md"):
        assert link in body, link
    spec_url = f"https://github.com/dirk-elsinghorst/gate-daemon/blob/v{version}/SPEC.md"
    assert spec_url in body
    for reference in PRIVATE_REFERENCES:
        assert reference not in text, reference


def test_wheel_force_includes_the_docs_and_bundled_path_reads_them() -> None:
    """``force-include`` maps 4 files into ``gate/_bundled``; ``bundled_path`` serves them."""
    wheel = _project()["tool"]["hatch"]["build"]["targets"]["wheel"]
    assert wheel.get("force-include") == BUNDLED
    assert not (REPO_ROOT / "src" / "gate" / "_bundled").exists()

    bundled = importlib.import_module("gate.bundled_docs")
    assert tuple(bundled.BUNDLED_FILES) == tuple(BUNDLED)
    for name in BUNDLED:
        path = bundled.bundled_path(name)
        assert path.read_bytes() == (REPO_ROOT / name).read_bytes(), name
    for bad in ("../pyproject.toml", "SPEC.md", "docs/../SPEC.md"):
        with pytest.raises(ValueError):
            bundled.bundled_path(bad)
