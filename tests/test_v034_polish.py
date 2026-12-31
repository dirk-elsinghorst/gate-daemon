"""v0.3.4 CLI polish: help texts, choice prompts, viewer commands and stale config.

Offline and OS-independent: no Docker, no real daemon and no real ``readline``.
"""

from __future__ import annotations

import argparse
import contextlib
import importlib
import io
import json
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml

from gate import cli, cli_prompt, cli_setup, cli_telemetry
from gate.policy_files import config_dir

GRAFANA = "grafana-lgtm (local Grafana dashboard + logs/metrics/traces via Docker)"


# --------------------------------------------------------------------------- helpers


class _Spawner:
    """In-memory process table."""

    def __init__(self) -> None:
        self.live: set[int] = set()
        self.next = 7000
        self.before_spawn: Callable[[], None] = lambda: None

    def spawn(
        self, argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, log_path: Path
    ) -> int:
        """Pretend to start a process."""
        self.next += 1
        self.live.add(self.next)
        return self.next

    def alive(self, pid: int) -> bool:
        """Return whether the pretend process runs."""
        return pid in self.live

    def terminate(self, pid: int, *, timeout_s: float) -> None:
        """Pretend to stop it."""
        self.live.discard(pid)


class _Http:
    """A daemon that is always ready."""

    def get(self, url: str) -> SimpleNamespace:
        """Answer every readiness probe."""
        return SimpleNamespace(status_code=200)


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("GATE_CONFIG_DIR", str(tmp_path / "config"))
    monkeypatch.setenv("COLUMNS", "200")
    for name in ("CLAUDECODE", "GEMINI_CLI", "CI", "OTEL_EXPORTER_OTLP_ENDPOINT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr("gate.telemetry.otlp_installed", lambda: True)


def _run(*argv: str, spawner: _Spawner | None = None) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = cli.main(list(argv), spawner=spawner or _Spawner(), http_client=_Http())
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _help(*argv: str) -> str:
    code, out, err = _run(*argv, "--help")
    assert code == 0, err
    return " ".join(out.split())


# --------------------------------------------------------------------------- 1. help texts


def _texts(parser: argparse.ArgumentParser, name: str) -> Iterator[tuple[str, str | None]]:
    """Yield the help text of every command and option below ``parser``."""
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            helps = {choice.dest: choice.help for choice in action._choices_actions}
            for command, child in action.choices.items():
                yield f"{name} {command}", helps.get(command)
                yield f"{name} {command} (description)", child.description
                yield from _texts(child, f"{name} {command}")
        elif not isinstance(action, argparse._HelpAction):
            yield f"{name} {'/'.join(action.option_strings) or action.dest}", action.help


def _all_texts() -> dict[str, str | None]:
    texts = dict(_texts(cli._parser(), "gate"))
    for name, parser in (
        ("gate audit enable", cli._audit_enable_parser()),
        ("gate audit pubkey", cli._audit_pubkey_parser()),
    ):
        texts[name] = parser.description
        texts.update(_texts(parser, name))
    return texts


def test_every_command_and_option_has_one_short_help_phrase() -> None:
    """No blank, long or internal help text anywhere in the CLI."""
    texts = _all_texts()
    assert len(texts) > 120
    for name, text in texts.items():
        assert text, f"{name} has no help"
        assert len(text) <= 110 and "\n" not in text, (name, len(text))
        assert "SPEC.md" not in text and "show the plan" not in text, name


def test_setup_and_reload_help_say_what_and_when() -> None:
    """The texts that first-time users asked about."""
    texts = _all_texts()
    assert texts["gate setup --dry-run"] == (
        "preview files and actions for these flags without writing anything"
    )
    assert texts["gate setup --json"] == "output as JSON (for scripts and agents)"
    assert texts["gate reload"] == (
        "restart the running daemon to apply policy or telemetry changes"
    )
    shown = _help("setup")
    assert "previews every change before writing" in shown
    assert "--dry-run, --inspect and --json are mainly for scripts and coding agents" in shown
    assert "restart the running daemon to apply" in _help("reload")


# --------------------------------------------------------------------------- 2. grafana-lgtm


def test_grafana_lgtm_is_explained_wherever_it_is_offered() -> None:
    """Help and the interactive question use the same plain-English label."""
    assert GRAFANA in _help("setup")
    assert GRAFANA in _help("telemetry")
    assert GRAFANA in _help("telemetry", "init")


# --------------------------------------------------------------------------- 3. choice prompts


class _Tty(io.StringIO):
    """Text stream that claims to be a terminal."""

    def isatty(self) -> bool:
        """Return ``True``."""
        return True


class _Readline:
    """Records what the completion helper does to ``readline``."""

    def __init__(self, completer: Any = None, *, backend: str = "readline") -> None:
        self.completer = completer
        self.delims = " \t\n-"
        self.backend = backend
        self.__doc__ = "libedit readline" if backend == "editline" else "GNU readline"
        self.bound: list[str] = []

    def get_completer(self) -> Any:
        """Return the active completer."""
        return self.completer

    def set_completer(self, function: Any = None) -> None:
        """Set the active completer."""
        self.completer = function

    def get_completer_delims(self) -> str:
        """Return the word delimiters."""
        return self.delims

    def set_completer_delims(self, delims: str) -> None:
        """Set the word delimiters."""
        self.delims = delims

    def parse_and_bind(self, line: str) -> None:
        """Record a key binding."""
        self.bound.append(line)

    def matches(self, text: str) -> list[str]:
        """Ask the completer the way ``readline`` does."""
        found: list[str] = []
        while (match := self.completer(text, len(found))) is not None:
            found.append(match)
        return found


CHOICES = ("none", "grafana-lgtm", "otel-tui", "otel-desktop-viewer")


def _terminal(monkeypatch: pytest.MonkeyPatch, readline: Any) -> io.StringIO:
    err = io.StringIO()
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr(sys, "stdout", _Tty())
    monkeypatch.setattr(sys, "stderr", err)
    monkeypatch.setitem(sys.modules, "readline", readline)
    return err


@pytest.mark.parametrize("backend", ["readline", "editline"])
def test_completion_matches_prefixes_and_restores_everything(backend: str) -> None:
    """Case-insensitive prefix match inside the block; the old state comes back, also on error."""

    def previous(text: str, state: int) -> str | None:
        return None

    fake = _Readline(previous, backend=backend)
    with pytest.raises(KeyboardInterrupt), cli_prompt.completion(fake, CHOICES):
        assert fake.matches("GRA") == ["grafana-lgtm"]
        assert fake.matches("otel-") == ["otel-tui", "otel-desktop-viewer"]
        assert fake.matches("") == list(CHOICES) and fake.matches("x") == []
        assert "-" not in fake.delims
        assert fake.bound == ["bind ^I rl_complete" if backend == "editline" else "tab: complete"]
        raise KeyboardInterrupt
    assert (fake.completer, fake.delims) == (previous, " \t\n-")


def test_readline_gets_the_prompt_so_a_redraw_keeps_it(monkeypatch: pytest.MonkeyPatch) -> None:
    """``readline`` redraws from column 0, so ``input()`` must know the prompt."""
    fake = _Readline()
    err = _terminal(monkeypatch, fake)
    prompts: list[str] = []

    def answer(prompt: str = "") -> str:
        prompts.append(prompt)
        assert fake.matches("asp") == ([] if len(prompts) > 1 else ["aspire"])
        return " aspire "

    monkeypatch.setattr("builtins.input", answer)
    assert cli_prompt.read_line("telemetry: ", ("none", "aspire")) == "aspire"
    assert cli_prompt.read_line("url: ") == "aspire"
    assert (prompts, err.getvalue(), fake.completer) == (["telemetry: ", "url: "], "", None)


@pytest.mark.parametrize("stdin", [True, False])
def test_prompts_work_without_readline_or_a_terminal(
    monkeypatch: pytest.MonkeyPatch, stdin: bool
) -> None:
    """Windows has no ``readline``; a redirected stdout must never receive a prompt."""
    fake = _Readline()
    for module, output in ((None, _Tty()), (fake, io.StringIO())):
        err = _terminal(monkeypatch, module)  # ``None``: ``import readline`` raises ImportError
        monkeypatch.setattr(sys, "stdin", _Tty("x\n") if stdin else io.StringIO("x\n"))
        monkeypatch.setattr(sys, "stdout", output)
        assert cli_prompt.read_line("q: ", CHOICES) == "x"
        assert (err.getvalue(), output.getvalue()) == ("q: ", "")
    assert (fake.completer, fake.bound) == (None, [])


def _answers(monkeypatch: pytest.MonkeyPatch, *answers: str) -> io.StringIO:
    err = _terminal(monkeypatch, None)
    monkeypatch.setattr(sys, "stdin", _Tty("".join(f"{answer}\n" for answer in answers)))
    return err


@pytest.mark.parametrize(
    ("answer", "expected"),
    [("", "none"), ("2", "grafana-lgtm"), ("GRAFANA-LGTM", "grafana-lgtm"), (" 3 ", "aspire")],
)
def test_choice_prompts_take_numbers_names_and_enter(
    monkeypatch: pytest.MonkeyPatch, answer: str, expected: str
) -> None:
    """Every choice is numbered, and the default is visible."""
    err = _answers(monkeypatch, answer)
    state = {"telemetry": {"state": "not_configured", "target": None}}
    assert cli_setup._ask_telemetry(state) == expected
    lines = err.getvalue().splitlines()
    assert "  1) none" in lines and f"  2) {GRAFANA}" in lines
    assert lines[-1].startswith("telemetry (1-5 or a name) [none]: ")


@pytest.mark.parametrize("wrong", ["0", "6", "-1", "²", "graf"])
def test_a_wrong_choice_is_asked_again(monkeypatch: pytest.MonkeyPatch, wrong: str) -> None:
    """Numbers out of range and partial names are not guessed."""
    _answers(monkeypatch, wrong, "5")
    state = {"telemetry": {"state": "not_configured", "target": None}}
    assert cli_setup._ask_telemetry(state) == "otel-desktop-viewer"


def test_the_skill_question_takes_several_numbers_or_names(monkeypatch: pytest.MonkeyPatch) -> None:
    """The one question with several answers has the same shortcuts."""
    state = {
        "skills": [
            {"agent": "claude", "detected": True},
            {"agent": "agents", "detected": False},
            {"agent": "gemini", "detected": True},
        ]
    }
    err = _answers(monkeypatch, "9", "3, gemini")
    assert cli_setup._ask_skills(state) == ("claude", "gemini")
    assert "  4) gemini" in err.getvalue().splitlines()
    _answers(monkeypatch, "2")
    assert cli_setup._ask_skills(state) == ("detected",)
    _answers(monkeypatch, "")
    assert cli_setup._ask_skills(state) == ()


# --------------------------------------------------------------------------- 4. telemetry status


def _rows(text: str) -> dict[str, str]:
    return {k: v for k, _, v in (line.partition(": ") for line in text.splitlines())}


@pytest.mark.parametrize("custom", [False, True])
def test_status_repeats_the_grafana_commands(tmp_path: Path, custom: bool) -> None:
    """URL, start and stop are shown for the directory that ``init`` used, also when disabled."""
    directory = tmp_path / "my stack" if custom else config_dir() / "telemetry" / "grafana-lgtm"
    extra = ("--dir", str(directory)) if custom else ()
    code, printed, err = _run("telemetry", "init", "--target", "grafana-lgtm", *extra)
    assert code == 0, err
    compose = directory / "docker-compose.yml"
    start = f'docker compose -f "{compose}" up -d'
    assert start in printed
    assert _run("telemetry", "disable")[0] == 0
    rows = _rows(_run("telemetry", "status")[1])
    assert (rows["state"], rows["target"]) == ("disabled", "grafana-lgtm")
    assert rows["viewer"] == "http://127.0.0.1:3000"
    assert rows["start"] == start
    assert rows["stop"] == f'docker compose -f "{compose}" down'
    assert "note" not in rows

    compose.unlink()
    rows = _rows(_run("telemetry", "status")[1])
    assert "missing" in rows["note"] and "gate telemetry init --target grafana-lgtm" in rows["note"]
    assert (str(directory) in rows["note"].partition("init")[2]) is custom


def test_a_new_default_init_forgets_the_custom_directory(tmp_path: Path) -> None:
    """``status`` follows the latest ``init``; a damaged record falls back to the default."""
    init = ("telemetry", "init", "--target", "grafana-lgtm")
    default = config_dir() / "telemetry" / "grafana-lgtm"
    assert _run(*init, "--dir", str(tmp_path / "x"))[0] == 0
    assert cli_telemetry.grafana_directory() == tmp_path / "x"
    assert _run(*init)[0] == 0
    assert cli_telemetry.grafana_directory() == default
    assert _run(*init, "--dir", str(tmp_path / "x"))[0] == 0
    for damaged in ("{", "[]", '{"dir": 1}', '{"dir": "relative"}'):
        (config_dir() / "telemetry" / "grafana-lgtm.json").write_text(damaged, encoding="utf-8")
        assert cli_telemetry.grafana_directory() == default


@pytest.mark.parametrize(
    ("target", "viewer", "start"),
    [
        ("aspire", "http://localhost:18888", "npx -y @microsoft/aspire-cli dashboard run"),
        ("otel-tui", "terminal", "otel-tui"),
        ("otel-desktop-viewer", "http://localhost:8000", "otel-desktop-viewer"),
    ],
)
def test_status_repeats_the_other_viewers_commands(target: str, viewer: str, start: str) -> None:
    """Every local viewer can be found and started again from ``status``."""
    assert _run("telemetry", "enable", "--target", target)[0] == 0
    rows = _rows(_run("telemetry", "status")[1])
    assert viewer in rows["viewer"] and rows["start"] == start
    assert ("install" in rows) is target.startswith("otel-")


def test_status_without_a_local_viewer_is_unchanged() -> None:
    """No target and a plain OTLP endpoint have no viewer rows."""
    viewer_rows = {"viewer", "start", "stop", "install", "note"}
    assert not viewer_rows & set(_rows(_run("telemetry", "status")[1]))
    assert _run("telemetry", "enable", "--target", "otlp")[0] == 0
    assert not viewer_rows & set(_rows(_run("telemetry", "status")[1]))


# --------------------------------------------------------------------------- 5. stale config


@pytest.fixture
def running(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> tuple[Path, _Spawner]:
    """Start a pretend daemon on a fresh project policy."""
    project = tmp_path / "project"
    project.mkdir()
    monkeypatch.chdir(project)
    spawner = _Spawner()
    assert _run("init", spawner=spawner)[0] == 0
    code, _, err = _run("up", spawner=spawner)
    assert code == 0, err
    return project / "gate.yaml", spawner


def _stale(spawner: _Spawner) -> list[str]:
    """Return which files ``gate status`` calls stale; the JSON fields never change."""
    code, out, err = _run("status", "--json", spawner=spawner)
    assert code in (0, 3), err
    assert set(json.loads(out)) == {"state", "pid", "url", "policy", "shadow", "lock"}
    text = _run("status", spawner=spawner)[1]
    rows = [line.strip().partition(": ") for line in text.splitlines()]
    lines = [value for name, _, value in rows if name == "stale"]
    assert err == "".join(f"gate: warning: {line}\n" for line in lines)
    files = {"policy": "gate.yaml", "telemetry": "telemetry.json"}
    return [name for name, file in files.items() if lines and file in lines[0]]


def _touch(policy: Path) -> None:
    policy.write_bytes(policy.read_bytes() + b"# edited\n")


def _daemon_check(spawner: _Spawner) -> list[str]:
    out = _run("check", spawner=spawner)[1]
    return [line for line in out.splitlines() if " daemon: " in line]


def test_fresh_daemon_is_not_stale(running: tuple[Path, _Spawner]) -> None:
    """Without a change, ``status`` and ``check`` look as before."""
    _, spawner = running
    assert _stale(spawner) == []
    assert _daemon_check(spawner) == []


@pytest.mark.parametrize("changed", ["policy", "telemetry", "both"])
def test_a_changed_file_is_stale_until_reload(running: tuple[Path, _Spawner], changed: str) -> None:
    """Both commands name what changed and the command that applies it."""
    policy, spawner = running
    if changed != "telemetry":
        _touch(policy)
    if changed != "policy":
        assert _run("telemetry", "enable", "--target", "aspire", spawner=spawner)[0] == 0
    names = ["policy", "telemetry"] if changed == "both" else [changed]
    assert _stale(spawner) == names
    (line,) = [x for x in _run("status", spawner=spawner)[1].splitlines() if " stale: " in x]
    (check,) = _daemon_check(spawner)
    assert check.startswith("WARN daemon: ")
    for text in (line, check):
        assert "changed on disk" in text and "`gate reload`" in text
        assert ("gate.yaml" in text, "telemetry.json" in text) == (
            "policy" in names,
            "telemetry" in names,
        )
    assert _run("reload", spawner=spawner)[0] == 0
    assert _stale(spawner) == [] and _daemon_check(spawner) == []

    if changed != "policy":  # removing the file is a change, too
        (config_dir() / "telemetry.json").unlink()
        assert _stale(spawner) == ["telemetry"]


def test_a_stale_locked_policy_names_the_lock_first(running: tuple[Path, _Spawner]) -> None:
    """``gate reload`` alone would refuse a policy that does not match its lock."""
    policy, spawner = running
    assert _run("lock")[0] == 0
    assert _stale(spawner) == []  # locking does not change the policy
    _touch(policy)
    out = _run("status", spawner=spawner)[1]
    assert "`gate lock`" in out and out.index("`gate lock`") < out.index("`gate reload`")


def test_a_change_during_startup_is_not_missed(running: tuple[Path, _Spawner]) -> None:
    """The digests are taken before the process starts, so a race can only warn too much."""
    policy, spawner = running
    spawn = spawner.spawn

    def slow(argv: Sequence[str], **kwargs: Any) -> int:
        _touch(policy)
        return spawn(argv, **kwargs)

    spawner.spawn = slow  # type: ignore[method-assign]
    assert _run("reload", spawner=spawner)[0] == 0
    assert _stale(spawner) == ["policy"]


def test_status_and_inspect_name_the_optional_features(
    running: tuple[Path, _Spawner], monkeypatch: pytest.MonkeyPatch
) -> None:
    """One read-only ``features:`` line, in the text output only; the JSON keys stay as they are."""
    policy, spawner = running

    def shown() -> str:
        lines = []
        for command in (("status",), ("setup", "--inspect")):
            _, out, _ = _run(*command, spawner=spawner)
            (line,) = [x for x in out.splitlines() if x.startswith("features:")]
            lines.append(line.partition(":")[2].strip())
            assert "features" not in json.loads(_run(*command, "--json", spawner=spawner)[1])
        assert lines[0] == lines[1]
        return lines[0]

    monkeypatch.delenv("GATE_CRITIC_ENABLED", raising=False)
    monkeypatch.delenv("GATE_AUDIT_SIGN", raising=False)
    assert shown() == (
        "in gate.yaml: critic off, sanitizer off, ask_resolver off, origin_tracking on, "
        "signed_audit off, allow_mode passthrough"
    )
    document = yaml.safe_load(policy.read_text(encoding="utf-8"))
    document |= {"output_sanitizer": {"enabled": True}, "ask_resolver": {"enabled": True}}
    policy.write_text(yaml.safe_dump(document), encoding="utf-8")
    monkeypatch.setenv("GATE_CRITIC_ENABLED", "1")
    monkeypatch.setenv("GATE_AUDIT_SIGN", "1")
    assert shown() == (
        "in gate.yaml: critic on (env in this shell), sanitizer on, ask_resolver on, "
        "origin_tracking on, signed_audit on (env in this shell), allow_mode passthrough"
    )
    _, out, _ = _run("status", spawner=spawner)
    assert len({line.index(":") for line in out.splitlines()}) == 1, "the labels line up"
    policy.write_text("security_unit: [", encoding="utf-8")
    assert shown() == "unknown (no valid policy)"
    policy.write_text("[" * 3000, encoding="utf-8")  # too deep for the YAML parser
    assert "unknown (no valid policy)" in _run("status", spawner=spawner)[1]


def test_old_state_files_and_stopped_daemons_never_warn(running: tuple[Path, _Spawner]) -> None:
    """A state file from an earlier version has no digests; nothing is claimed about it."""
    policy, spawner = running
    path = config_dir() / "run" / "gate-daemon.json"
    state = json.loads(path.read_text(encoding="utf-8"))
    assert len(state["policy_sha256"]) == 64 and state["telemetry_sha256"] == "none"
    _touch(policy)
    for key in ("policy_sha256", "telemetry_sha256"):
        del state[key]
    path.write_text(json.dumps(state), encoding="utf-8")
    assert _stale(spawner) == [] and _daemon_check(spawner) == []
    spawner.live.clear()
    code, out, _ = _run("status", spawner=spawner)
    assert code == 3 and "stale" not in out and _daemon_check(spawner) == []


# --------------------------------------------------------------------------- 6. provisioning


def test_the_dashboard_is_home_and_listed(tmp_path: Path) -> None:
    """A file provider next to the image's own puts the dashboard in the list and search."""
    directory = tmp_path / "stack"
    code, _, err = _run("telemetry", "init", "--target", "grafana-lgtm", "--dir", str(directory))
    assert code == 0, err
    compose = (directory / "docker-compose.yml").read_bytes()
    provider = (directory / "gate-dashboards.yml").read_bytes()
    assert b"\r" not in compose + provider and provider.endswith(b"\n")
    (service,) = yaml.safe_load(compose)["services"].values()
    mounts = {}
    for volume in service["volumes"]:
        source, target, mode = volume.split(":")
        assert source.startswith("./") and mode == "ro", volume
        assert (directory / source).is_file(), volume
        mounts[target] = source
    home = service["environment"]["GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH"]
    provisioning = "/otel-lgtm/grafana/conf/provisioning/dashboards/"
    (listed,) = [target for target in mounts if target.startswith(provisioning)]
    assert listed != f"{provisioning}grafana-dashboards.yaml"  # the image's own dashboards stay
    document = yaml.safe_load(provider)
    (entry,) = document["providers"]
    assert (document["apiVersion"], entry["type"]) == (1, "file")
    assert entry["options"]["path"] == home and home in mounts


def test_new_module_is_importable_without_readline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Importing the CLI never needs the optional module."""
    monkeypatch.setitem(sys.modules, "readline", None)
    importlib.reload(cli_prompt)
