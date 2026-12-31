"""v0.3.4: help examples, the runnable guides and stale config of the OS service.

Every example in ``--help`` must parse. Every ``yaml`` block of ``docs/HOWTO.md`` and
``docs/FAQ.md`` is a valid addition to the policy that ``gate init`` writes, and every
``gate explain ... # -> DECISION`` line in them is run and must give that decision.
"""

from __future__ import annotations

import argparse
import contextlib
import copy
import io
import json
import os
import re
import shlex
import sys
import tomllib
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from gate import __version__, cli, cli_examples, cli_service, main
from gate.audit import line_digest
from gate.policy_files import config_dir
from gate.templates import starter_policy
from tests.helpers import REPO_ROOT

DOCS = REPO_ROOT / "docs"
GUIDES = ("HOWTO.md", "FAQ.md")
PRIVATE = ("ROAD" + "MAP.md", "CLA" + "UDE.md", "." + "github/")

pytestmark = pytest.mark.zero_key_default


class _Spawner:
    """In-memory process table; nothing is ever started or stopped."""

    def __init__(self, *live: int) -> None:
        self.live = set(live)
        self.stopped: list[int] = []

    def spawn(
        self, argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, log_path: Path
    ) -> int:
        """Fail: no test here may start a daemon."""
        raise AssertionError("a daemon was spawned")

    def alive(self, pid: int) -> bool:
        """Return whether the pretend process runs."""
        return pid in self.live

    def terminate(self, pid: int, *, timeout_s: float) -> None:
        """Record the stop."""
        self.stopped.append(pid)


def _run(*argv: str, spawner: Any = None, runner: Any = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv), spawner=spawner or _Spawner(), runner=runner)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("USERPROFILE", str(tmp_path / "home"))  # Path.home() on Windows
    for name in ("CLAUDECODE", "GEMINI_CLI", "CI", "GATE_HOST", "GATE_PORT", "GATE_AUDIT_PATH"):
        monkeypatch.delenv(name, raising=False)


# --------------------------------------------------------------------------- 1. help examples


def _parsers() -> dict[str, argparse.ArgumentParser]:
    found: dict[str, argparse.ArgumentParser] = {}

    def walk(parser: argparse.ArgumentParser, name: str) -> None:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction):
                for command, child in action.choices.items():
                    found[f"{name}{command}"] = child
                    walk(child, f"{name}{command} ")

    walk(cli._parser(), "")
    found["audit enable"] = cli._audit_enable_parser()
    found["audit pubkey"] = cli._audit_pubkey_parser()
    return found


def _command(line: str) -> list[str]:
    """Split a documented command; ``#`` starts a comment."""
    words = shlex.split(re.sub(r"\s>\s\S+$", "", line), comments=True)  # no redirection
    assert words[0] == "gate", line
    return words[1:]


def test_every_help_example_parses() -> None:
    """No example has a wrong flag, a missing argument or an invalid combination."""
    parsers = _parsers()
    assert set(cli_examples.EXAMPLES) <= set(parsers)
    for name, lines in cli_examples.EXAMPLES.items():
        assert 1 <= len(lines) <= 4, name
        for line in lines:
            argv = _command(line)
            assert " ".join(argv).startswith(name), (name, line)
            cli.parse_arguments(argv)  # raises SystemExit on a usage error
            assert len(line) <= 120, line


def test_examples_are_shown_line_by_line() -> None:
    """``--help`` keeps one command per line for every command where the usage is not obvious."""
    for name in (
        *("explain", "setup", "init", "config", "config set", "lock", "restore", "check"),
        *("audit", "audit enable", "audit pubkey", "verify-audit", "audit-keygen", "stop"),
        *("resume", "session", "session unfreeze", "telemetry", "telemetry init"),
        *("telemetry enable", "policy", "policy show", "up", "down", "reload", "status"),
        *("trace", "demo"),
    ):
        code, shown, err = _run(*name.split(), "--help")
        assert code == 0, err
        head, _, tail = shown.partition("\nExamples:\n")
        assert tail and "usage: gate" in head, name
        for line in cli_examples.EXAMPLES[name]:
            assert f"  {line}\n" in tail, (name, line)


def test_help_names_the_shape_of_every_value() -> None:
    """No option shows argparse's default, such as ``--payload PAYLOAD``."""
    for name, parser in _parsers().items():
        for action in parser._actions:
            if action.option_strings and action.nargs != 0 and not action.choices:
                assert action.metavar, f"gate {name} {action.option_strings[-1]}"


def test_explain_examples_run_and_the_events_format_is_real(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The events lines printed by ``gate explain --help`` are a valid events file."""
    monkeypatch.chdir(tmp_path)
    assert _run("init")[0] == 0
    shown = _run("explain", "--help")[1]
    events = [line.strip() for line in shown.splitlines() if line.strip().startswith('{"type"')]
    assert [json.loads(line)["type"] for line in events] == ["prompt", "result", "call"]
    Path("session.jsonl").write_text("\n".join(events) + "\n", encoding="utf-8")
    decisions = []
    for line in cli_examples.EXAMPLES["explain"]:
        code, out, err = _run(*_command(line), "--json")
        assert code == 0, err
        decisions.append(json.loads(out)["steps"][-1]["decision"])
    assert decisions == ["ASK", "ALLOW", "DENY", "DENY"]


def test_check_help_and_reference_explain_exit_code_1() -> None:
    """A warning, also one about a stale daemon, makes ``gate check`` exit 1."""
    shown = " ".join(_run("check", "--help")[1].split())
    assert "Exit code: 0 if every line is OK, 1 on any WARN or FAIL" in shown
    assert "a running daemon that has not loaded the current config" in shown
    section = (DOCS / "CLI.md").read_text("utf-8").split("### `gate check`")[1].split("\n## ")[0]
    assert "Exit `1`" in section and "stale" in section


# --------------------------------------------------------------------------- 2. guides


@dataclass
class _Section:
    title: str
    blocks: list[tuple[str, str]] = field(default_factory=list)

    def of(self, language: str) -> list[str]:
        return [text for name, text in self.blocks if name == language]


def _sections(name: str) -> list[_Section]:
    sections = [_Section("")]
    language: str | None = None
    lines: list[str] = []
    for line in (DOCS / name).read_text(encoding="utf-8").splitlines():
        if line.strip().startswith("```"):
            if language is None:
                language, lines = line.strip()[3:], []
                assert language, f"{name}: a code block without a language"
            else:
                sections[-1].blocks.append((language, "\n".join(lines) + "\n"))
                language = None
        elif language is not None:
            lines.append(line)
        elif line.startswith("## "):
            sections.append(_Section(line[3:]))
    assert language is None
    return sections


def _shell_lines(section: _Section) -> Iterator[str]:
    """Yield every simple command of the ``bash`` blocks, continuation lines joined."""
    for block in section.of("bash"):
        yield from (line for line in block.replace("\\\n", " ").splitlines() if line.strip())


def _gate_commands(name: str) -> Iterator[tuple[_Section, list[str], str]]:
    for section in _sections(name):
        for line in _shell_lines(section):
            code = line.partition("  #")[0]
            for part in re.split(r"\s(?:&&|\|)\s", re.sub(r"\s>\s\S+", "", code)):
                if part.strip().startswith("gate "):
                    yield section, _command(part), line


def _merged(base: Any, extra: Any) -> Any:
    """Add a documented snippet to a policy; a rule with a known id replaces that rule."""
    if isinstance(base, dict) and isinstance(extra, dict):
        return {
            key: _merged(base[key], extra[key])
            if key in base and key in extra
            else extra.get(key, base.get(key))
            for key in {**base, **extra}
        }
    if isinstance(base, list) and isinstance(extra, list):
        ids = {item["id"] for item in extra if isinstance(item, dict) and "id" in item}
        kept = [i for i in base if not (isinstance(i, dict) and i.get("id") in ids)]
        return kept + [item for item in extra if item not in kept]
    return extra


def _policy(section: _Section) -> dict[str, Any]:
    document: dict[str, Any] = starter_policy("coding", None)
    for block in section.of("yaml"):
        document = _merged(document, yaml.safe_load(block))
    for probe in document["security_unit"].get("probes", []):
        if probe.get("argv"):  # `python3` does not exist on every Windows machine
            probe["argv"] = [sys.executable, *probe["argv"][1:]]
    return document


def _write_section(section: _Section, folder: Path) -> Path:
    """Write a section's policy, Python files and events file; return the policy path."""
    for block in section.of("python"):
        path = re.match(r"# ([\w./-]+\.py)\b", block)
        assert path is not None, "a python block must start with its file name"
        compile(block, path[1], "exec")
        target = folder / path[1]
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(block, encoding="utf-8")
    for block in section.of("jsonl"):
        (folder / "session.jsonl").write_text(block, encoding="utf-8")
    policy = folder / "gate.yaml"
    policy.write_text(yaml.safe_dump(_policy(section)), encoding="utf-8")
    return policy


HOWTO_SECTIONS = _sections("HOWTO.md") if (DOCS / "HOWTO.md").exists() else []


@pytest.mark.parametrize("name", GUIDES)
def test_every_policy_snippet_loads_in_the_real_daemon(name: str, tmp_path: Path) -> None:
    """Each block alone, and all blocks of a section together, start an app without lockdown."""
    count = 0
    for number, section in enumerate(_sections(name)):
        blocks = section.of("yaml")
        singles = [_Section(section.title, [("yaml", block)]) for block in blocks]
        for index, part in enumerate([*singles, section] if blocks else []):
            folder = tmp_path / f"{number}-{index}"
            folder.mkdir()
            policy = _write_section(part, folder)
            app = main.create_app(config_path=policy, audit_path=folder / "audit.jsonl")
            assert app.state.scheduler is not None
            count += 1
    assert count >= (10 if name == "HOWTO.md" else 0)


@pytest.mark.parametrize("section", HOWTO_SECTIONS, ids=lambda s: s.title[:30])
def test_documented_explain_results_are_real(
    section: _Section, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``# -> DENY (rule-id)`` after a ``gate explain`` line is what the command prints."""
    monkeypatch.chdir(tmp_path)
    _write_section(section, tmp_path)
    for line in _shell_lines(section):
        if not line.startswith("gate explain"):
            continue
        expected = re.search(r"# -> (ALLOW|ASK|DENY)(?: \(([^)]+)\))?$", line)
        assert expected is not None, line
        code, out, err = _run(*_command(line), "--json")
        assert code == 0, (line, err)
        step = json.loads(out)["steps"][-1]
        assert (step["decision"], step["rule_id"]) == (expected[1], expected[2]), line


@pytest.mark.parametrize("name", GUIDES)
def test_every_documented_command_parses(name: str) -> None:
    """Every ``gate ...`` command in the guides is a valid command line."""
    commands = 0
    for _, argv, line in _gate_commands(name):
        try:
            cli.parse_arguments(argv)
        except SystemExit:
            pytest.fail(f"{name}: {line}")
        commands += 1
    text = (DOCS / name).read_text(encoding="utf-8")
    parsers = _parsers()
    for inline in re.findall(r"`gate ([a-z][^`]*)`", text):  # command names in prose
        words = inline.split()
        assert words[0] in parsers, inline
    assert commands >= (40 if name == "HOWTO.md" else 1)


def test_documented_probes_work(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The plugin and the HTTP service of the probe recipe flag what the text says."""
    section = next(s for s in HOWTO_SECTIONS if "probe" in s.title.lower())
    _write_section(section, tmp_path)
    toml = tomllib.loads(section.of("toml")[0])
    module, _, function = toml["project"]["entry-points"]["gate.probes"]["acme-dlp"].partition(":")
    plugin: dict[str, Any] = {}
    exec((tmp_path / f"{module}.py").read_text(encoding="utf-8"), plugin)
    assert plugin[function](b'{"text": "call 4111 1111 1111 1111"}') is True
    assert plugin[function](b'{"text": "hello"}') is False
    service: dict[str, Any] = {}
    exec((tmp_path / "risk_service.py").read_text(encoding="utf-8"), service)
    probe = next(p for p in _policy(section)["security_unit"]["probes"] if p.get("type") == "http")
    with TestClient(service["app"]) as client:
        for command, flagged in (("deploy --env prod", True), ("deploy --env dev", False)):
            body = {
                "probe_id": probe["id"],
                "action": "Bash",
                "stdin_source": "payload",
                "data": json.dumps({"command": command}),
            }
            reply = client.post(httpx.URL(probe["url"]).path, json=body)
            assert reply.json() == {"flagged": flagged}


def test_documented_gateway_replies_are_real(tmp_path: Path) -> None:
    """The AuthZEN request and reply, and the ``/ext-authz`` calls, match the daemon."""
    section = next(s for s in HOWTO_SECTIONS if "mcp" in s.title.lower())
    policy = _write_section(section, tmp_path)
    request, reply = (json.loads(block) for block in section.of("json"))
    app = main.create_app(config_path=policy, audit_path=tmp_path / "audit.jsonl")
    with TestClient(app) as client:
        got = client.post("/access/v1/evaluation", json=request).json()
        assert got["decision"] is reply["decision"]
        for key, value in reply["context"].items():
            assert got["context"][key] == value, key
        calls = 0
        for line in _shell_lines(section):
            if "/ext-authz" not in line:
                continue
            words = shlex.split(line, comments=True)
            answer = client.post("/ext-authz", json=json.loads(words[words.index("-d") + 1]))
            expected = re.search(r"# -> (\d+) (\w+)$", line)
            assert expected is not None, line
            assert answer.status_code == int(expected[1]), line
            assert answer.headers["x-gate-decision"] == expected[2], line
            calls += 1
        assert calls >= 2


def test_documented_tail_digest_equals_entry_digest(tmp_path: Path) -> None:
    """The one-liner that is compared with Loki computes ``entry_digest``."""
    text = (DOCS / "HOWTO.md").read_text(encoding="utf-8")
    code = re.search(r'python3 -c "(import hashlib[^"]+)"', text)
    assert code is not None
    log = tmp_path / "audit.jsonl"
    log.write_bytes(b'{"a": 1}\n{"b": 2}\n')
    out = io.StringIO()
    with contextlib.chdir(tmp_path), contextlib.redirect_stdout(out):
        exec(code[1], {})
    assert out.getvalue().strip() == line_digest('{"b": 2}')


@pytest.mark.parametrize("name", GUIDES)
def test_guides_have_live_links_and_no_private_references(name: str) -> None:
    """The release leak guard stays clean; every relative link and anchor exists."""
    text = (DOCS / name).read_text(encoding="utf-8")
    for private in PRIVATE:
        assert private not in text
    workflow = REPO_ROOT / ("." + "github") / "workflows" / "publish-release.yml"
    if workflow.exists():  # not part of the public mirror
        guard = re.search(r"grep -rlE '([^']+)'", workflow.read_text(encoding="utf-8"))
        assert guard is not None and re.search(guard[1], text) is None
    prose = re.sub(r"```.*?```", "", text, flags=re.DOTALL)
    for target in re.findall(r"\]\(([^)\s]+)\)", prose):
        if target.startswith("https://"):
            continue
        path, _, anchor = unquote(target).partition("#")
        linked = (DOCS / path).resolve() if path else DOCS / name
        assert linked.exists(), target
        if anchor:
            headings = re.findall(r"^#+ (.+)$", linked.read_text("utf-8"), flags=re.MULTILINE)
            slugs = {re.sub(r"[^\w\- ]", "", h.lower()).replace(" ", "-") for h in headings}
            assert anchor in slugs, target


def test_readme_and_skill_link_the_guides() -> None:
    """Both guides are findable; the README keeps its 150-line limit."""
    readme = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    skill = (REPO_ROOT / "skills" / "gate-daemon" / "SKILL.md").read_text(encoding="utf-8")
    assert len(readme.splitlines()) <= 150 and len(skill.splitlines()) <= 150
    for name in GUIDES:
        assert f"](docs/{name})" in readme
        assert f"/blob/v{__version__}/docs/{name})" in skill


# --------------------------------------------------------------------------- 3. OS service


@pytest.fixture
def served(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """Serve a locked policy in this process, as a service manager would; yield the policy."""
    policy = tmp_path / "project" / "gate.yaml"
    policy.parent.mkdir()
    monkeypatch.chdir(policy.parent)
    assert _run("init")[0] == 0 and _run("lock")[0] == 0
    monkeypatch.setenv("GATE_CONFIG", str(policy))
    monkeypatch.setenv("GATE_PORT", "8123")
    monkeypatch.setenv("GATE_AUDIT_PATH", str(tmp_path / "audit.jsonl"))
    with TestClient(main.create_served_app()):
        yield policy


def _record() -> dict[str, Any]:
    path = config_dir() / "run" / "serving.json"
    record: dict[str, Any] = json.loads(path.read_text(encoding="utf-8"))
    return record


def _install_unit(monkeypatch: pytest.MonkeyPatch, platform: str) -> None:
    monkeypatch.setattr(cli_service, "_platform", lambda args: platform)
    unit = cli_service.service_file(platform)
    assert unit is not None
    unit.parent.mkdir(parents=True, exist_ok=True)
    unit.write_text("unit", encoding="utf-8")


def test_a_daemon_records_what_it_loaded(served: Path) -> None:
    """However it was started, the daemon writes hashes and no secret, for its lifetime."""
    record = _record()
    assert set(record) == {
        *("pid", "host", "port", "url", "policy", "shadow"),
        *("policy_sha256", "telemetry_sha256"),
    }
    assert (record["pid"], record["url"]) == (os.getpid(), "http://127.0.0.1:8123")
    assert Path(record["policy"]) == served and record["shadow"] is False
    assert record["policy_sha256"] == main.policy_digest(served.read_bytes())
    assert record["telemetry_sha256"] == "none"


def test_the_record_ends_with_its_daemon(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Shutdown removes a daemon's own record, never a newer daemon's; tests write none."""
    monkeypatch.chdir(tmp_path)
    assert _run("init")[0] == 0
    path = config_dir() / "run" / "serving.json"
    with TestClient(main.create_app()):
        assert not path.exists()
    with TestClient(main.create_served_app()):
        assert path.exists()
    assert not path.exists()
    with TestClient(main.create_served_app()):
        newer = {**_record(), "pid": os.getpid() + 1}
        path.write_text(json.dumps(newer), encoding="utf-8")
    assert _record() == newer


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_status_and_check_see_a_stale_service(
    served: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    """A service daemon counts as running and gets the same warnings as ``gate up``'s."""
    _install_unit(monkeypatch, platform)
    spawner = _Spawner(os.getpid())
    code, out, _ = _run("status", "--json", spawner=spawner)
    report = json.loads(out)
    assert code == 0 and set(report) == {"state", "pid", "url", "policy", "shadow", "lock"}
    assert (report["state"], report["url"]) == ("running", "http://127.0.0.1:8123")
    assert " stale: " not in _run("status", spawner=spawner)[1]
    assert "WARN daemon:" not in _run("check", spawner=spawner)[1]

    assert _run("telemetry", "enable", "--target", "aspire")[0] == 0
    served.write_bytes(served.read_bytes() + b"# reviewed\n")
    out = _run("status", spawner=spawner)[1]
    assert " stale: gate.yaml and telemetry.json changed on disk" in out
    assert out.index("`gate lock`") < out.index("`gate reload`")
    assert _run("lock")[0] == 0
    code, out, _ = _run("check", spawner=spawner)
    assert code == 1
    assert "WARN daemon: gate.yaml and telemetry.json changed" in out and "`gate reload`" in out
    assert _run("status", spawner=_Spawner())[0] == 3  # a dead service is stopped, never stale


@pytest.mark.parametrize("platform", ["linux", "darwin"])
def test_reload_restarts_the_service_through_its_manager(
    served: Path, monkeypatch: pytest.MonkeyPatch, platform: str
) -> None:
    """The command that the warning names works: validate, restart, wait for the new daemon."""
    _install_unit(monkeypatch, platform)
    spawner = _Spawner(os.getpid(), 999)
    calls: list[list[str]] = []

    def restart(argv: Sequence[str]) -> int:
        calls.append(list(argv))
        record = {**_record(), "pid": 999}
        path = config_dir() / "run" / "serving.json"
        path.write_text(json.dumps(record), encoding="utf-8")
        return 0

    original = served.read_bytes()
    served.write_bytes(original + b"# not locked\n")
    code, _, err = _run("reload", spawner=spawner, runner=restart)
    assert code == 1 and "left untouched" in err and calls == []

    served.write_bytes(original)
    code, out, err = _run("reload", spawner=spawner, runner=restart)
    assert code == 0, err
    assert "http://127.0.0.1:8123 (pid 999)" in out and spawner.stopped == []
    (call,) = calls
    if platform == "linux":
        assert call == ["systemctl", "--user", "restart", "gate-daemon.service"]
    else:
        assert call[:3] == ["launchctl", "kickstart", "-k"]
        assert re.fullmatch(r"gui/\d+/org\.gate-framework\.gate-daemon", call[3])

    code, _, err = _run("reload", spawner=spawner, runner=lambda argv: 1)
    assert code == 1 and "exited with 1" in err
    code, _, err = _run("reload", "--wait", "0.1", spawner=spawner, runner=lambda argv: 0)
    assert code == 1 and "did not restart" in err


def test_a_foreground_daemon_is_never_restarted_or_stopped(
    served: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Without a unit file nobody knows how it was started, so the advice says so."""
    monkeypatch.setattr(cli_service, "_platform", lambda args: "windows")
    spawner = _Spawner(os.getpid())

    def runner(argv: Sequence[str]) -> int:
        raise AssertionError(argv)

    served.write_bytes(served.read_bytes() + b"# reviewed\n")
    assert _run("lock")[0] == 0
    out = _run("status", spawner=spawner)[1]
    assert "restart gate-daemon to apply changes" in out and "`gate reload`" not in out
    code, _, err = _run("reload", spawner=spawner, runner=runner)
    assert code == 1 and "not started by `gate up`" in err
    code, _, err = _run("down", spawner=spawner, runner=runner)
    assert code == 1 and "not started by `gate up`" in err and spawner.stopped == []


def test_policy_merge_helper_replaces_rules_by_id() -> None:
    """Guard the test helper itself: a snippet must not silently vanish."""
    base = {"rules": [{"id": "a", "v": 1}, {"id": "b"}], "x": 1}
    before = copy.deepcopy(base)
    assert _merged(base, {"rules": [{"id": "a", "v": 2}], "y": 2}) == {
        "rules": [{"id": "b"}, {"id": "a", "v": 2}],
        "x": 1,
        "y": 2,
    }
    assert base == before
