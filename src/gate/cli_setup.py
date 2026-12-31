"""``gate setup``: inspect, plan and apply a gate-daemon installation (``SPEC.md`` §28).

Questions, previews and progress go to ``stderr``; ``stdout`` only carries the JSON document or the
command that repeats what was applied. Changing anything needs a human: the interactive mode wants
a terminal, and neither it nor ``--yes`` runs in a coding agent's shell. That is a guardrail; the
Policy Lock, ``builtin:self-protect`` and OS permissions are what protect the policy.
"""

from __future__ import annotations

import argparse
import contextlib
import getpass
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

from gate import cli_service, credentials, providers
from gate.cli_prompt import read_line
from gate.cli_telemetry import GRAFANA_LABEL
from gate.cli_types import DAEMON_URL, agent_shell, api_url, daemon_url, env_is_set
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.policy_files import RestoreError, config_dir, expected_digest
from gate.setup_plan import (
    Options,
    Plan,
    SetupError,
    apply_plan,
    build_plan,
    command_argv,
    daemon_blocker,
    quote_command,
)
from gate.setup_state import inspect_setup
from gate.skill_pack import AGENTS
from gate.templates import DEFAULT_TEMPLATE, TEMPLATES

__all__ = ["add_arguments", "check_arguments", "run"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
EXIT_USAGE: Final = 2
TELEMETRY_CHOICES: Final = ("none", "grafana-lgtm", "aspire", "otel-tui", "otel-desktop-viewer")
CRITIC_CHOICES: Final = ("none", *providers.PROVIDERS)
SCOPES: Final = ("project", "global")
MENU: Final = {
    "mode": "switch the daemon between shadow and enforce",
    "critic": "turn the Blind Critic on or off",
    "signed": "turn signed audit logs on",
    "telemetry": "send telemetry to a local viewer, or stop",
    "skill": "install or update the agent skill in your home directory",
    "hooks": "write the Claude Code hooks for a scope and daemon URL",
    "restore": "put the locked policy back (gate restore)",
    "check": "run the read-only security audit (gate check)",
    "exit": "leave",
}
Check = Callable[[argparse.Namespace, KeyStore | None], int]


def _say(text: str = "") -> None:
    print(text, file=sys.stderr, flush=True)


def _err(message: str) -> None:
    _say(f"gate: {message}")


# --------------------------------------------------------------------------- arguments


def _critic_url(value: str) -> str:
    if "@" in urlsplit(value).netloc:  # it would end up in the repeatable command
        raise argparse.ArgumentTypeError("must not contain credentials")
    return api_url(value)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    """Add the options of ``gate setup``.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        The ``setup`` parser.
    """
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument(
        "--inspect",
        action="store_true",
        help="show what is configured and what is wrong, without writing anything",
    )
    modes.add_argument(
        "--dry-run",
        action="store_true",
        help="preview files and actions for these flags without writing anything",
    )
    modes.add_argument("--yes", action="store_true", help="apply these flags without asking")
    parser.add_argument(
        "--json", action="store_true", help="output as JSON (for scripts and agents)"
    )
    parser.add_argument(
        "--policy",
        metavar="PATH",
        help="policy file (default: $GATE_CONFIG, ./gate.yaml, then <config_dir>/gate.yaml)",
    )
    parser.add_argument(
        "--template", choices=TEMPLATES, help="starter policy to create (default: coding)"
    )
    parser.add_argument(
        "--managed",
        action="store_true",
        help="write managed-settings.json (for admins) instead of project hooks",
    )
    parser.add_argument(
        "--scope", choices=SCOPES, help="set up this project only, or all your projects"
    )
    parser.add_argument(
        "--daemon-url",
        type=daemon_url,
        metavar="URL",
        help=f"URL where the hooks reach the daemon (default: {DAEMON_URL})",
    )
    parser.add_argument(
        "--critic",
        choices=CRITIC_CHOICES,
        help="LLM provider for the optional Blind Critic, or none",
    )
    parser.add_argument("--critic-model", metavar="MODEL", help="model name for --critic")
    parser.add_argument(
        "--critic-api-url",
        type=_critic_url,
        metavar="URL",
        help="chat completions URL (needed for --critic custom)",
    )
    parser.add_argument(
        "--signed", action=argparse.BooleanOptionalAction, help="sign every audit log line"
    )
    parser.add_argument(
        "--telemetry",
        choices=TELEMETRY_CHOICES,
        help=f"local viewer for decisions, e.g. {GRAFANA_LABEL}",
    )
    parser.add_argument(
        "--skill",
        action="append",
        choices=(*AGENTS, "detected"),
        help="teach this coding agent to inspect GATE; installs in your home (repeatable)",
    )
    parser.add_argument(
        "--mode",
        choices=("shadow", "enforce", "none"),
        help="shadow: only record; enforce: block; none: do not start the daemon",
    )


def check_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Reject contradictory options (exit ``2``).

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Parser that reports the usage error.
    args : argparse.Namespace
        Parsed ``gate setup`` arguments.
    """
    if args.json and not (args.inspect or args.dry_run):
        parser.error("--json needs --inspect or --dry-run")
    if (args.critic_model or args.critic_api_url) and args.critic in (None, "none"):
        parser.error("--critic-model and --critic-api-url need --critic with a provider")
    if args.critic == "custom" and not args.critic_api_url:
        parser.error("--critic custom needs --critic-api-url")
    if args.managed and (args.scope == "global" or args.template == "mcp-gateway"):
        parser.error("--managed cannot be combined with --scope global or mcp-gateway")


def _options(args: argparse.Namespace) -> Options:
    return Options(
        policy=str(Path(args.policy).absolute()) if args.policy else None,
        template=args.template,
        managed=args.managed,
        scope=args.scope,
        daemon_url=args.daemon_url,
        critic=args.critic,
        critic_model=args.critic_model,
        critic_api_url=args.critic_api_url,
        signed=args.signed,
        telemetry=args.telemetry,
        skills=tuple(dict.fromkeys(args.skill or ())),
        mode=args.mode,
    )


# --------------------------------------------------------------------------- refusals


def _refusal(*, interactive: bool) -> str | None:
    """Return why this run may not change anything (``SPEC.md`` §28.2), if so."""
    variable = agent_shell()
    if variable is not None:
        return f"{variable} is set: a coding agent must not change its own policy setup"
    if interactive and env_is_set("CI"):
        return "CI is set, so nobody can answer the questions"
    if interactive and not (sys.stdin is not None and sys.stdin.isatty()):
        return "stdin is not a terminal, so nobody can answer the questions"
    return None


def _print_refusal(reason: str, options: Options) -> None:
    _err(reason)
    _say("Nothing was changed. Use one of these instead:")
    _say("  gate setup --inspect --json    # read-only: the current state")
    _say("  gate setup --dry-run --json    # read-only: what setup would do")
    _say("For a human to run in their own terminal:")
    _say(f"  {quote_command(command_argv(options))}")


# --------------------------------------------------------------------------- output


def _yes_no(value: object) -> str:
    return "unknown" if value is None else "yes" if value else "no"


def _state_lines(state: Mapping[str, Any]) -> list[str]:
    policy, critic, daemon = state["policy"], state["critic"], state["daemon"]
    valid = {None: "not created yet", True: "valid", False: "INVALID"}[policy["valid"]]
    if critic["enabled"]:
        key = "no key" if critic["key_source"] == "none" else f"key from {critic['key_source']}"
        critic_text = f"on ({critic['provider']}, {key})"
    else:
        critic_text = "off (zero-key Wave 1)"
    if daemon["running"]:
        mode = "shadow" if daemon["shadow"] else "enforce"
        daemon_text = f"running at {daemon['url']} ({mode}, pid {daemon['pid']})"
    else:
        daemon_text = "OS service installed" if daemon["service_installed"] else "not running"
    telemetry = state["telemetry"]["state"].replace("_", " ")
    if state["telemetry"]["target"]:
        telemetry += f" ({state['telemetry']['target']})"
    skills = [f"{s['agent']} {s['status']}" for s in state["skills"] if s["detected"]]
    rows = [
        ("policy", f"{policy['path']} ({valid})"),
        ("template", policy["template"] or "unknown"),
        ("self_protect", _yes_no(policy["self_protect"])),
        (
            "lock",
            "no policy" if state["lock"]["status"] == "unreadable" else state["lock"]["status"],
        ),
        ("critic", critic_text),
        ("signed audit", _yes_no(state["audit"]["signed"])),
        ("features", cli_service.features_text(Path(policy["path"]))),
    ]
    for scope, hooks in state["hooks"].items():
        url = f" -> {hooks['daemon_url']}" if hooks["daemon_url"] else ""
        rows.append((f"{scope} hooks", f"{hooks['status'].replace('_', ' ')}{url}"))
    rows += [
        ("telemetry", telemetry),
        ("daemon", daemon_text),
        ("agent skill", ", ".join(skills) or "no agent directory found"),
    ]
    lines = [f"{name + ':':<15}{value}" for name, value in rows]
    if state["issues"]:
        lines += ["", "Issues:", *(f"  - {issue['message']}" for issue in state["issues"])]
    return lines


def _plan_document(
    options: Options, plan: Plan | None, blocked: str | None, state: Mapping[str, Any]
) -> dict[str, Any]:
    argv = command_argv(options if plan is None else plan.options)
    changes = [] if plan is None else [*plan.changes, *plan.hooks]
    policy = Path(state["policy"]["path"])
    return {
        "version": 1,
        "blocked": blocked,
        "changes": [
            {
                "path": str(change.path),
                "action": change.action,
                "summary": change.summary,
                # Only the policy: .claude/settings.json may hold secrets in ``env``.
                "diff": change.diff() if change.path == policy else None,
            }
            for change in changes
        ],
        "daemon": "none" if plan is None else plan.daemon,
        "command": quote_command(argv),
        "argv": argv,
        "issues": state["issues"],
    }


def _preview_lines(plan: Plan, *, diffs: bool) -> list[str]:
    lines = []
    for change in (*plan.changes, *plan.hooks):
        lines.append(f"  {change.action} {change.path}: {change.summary}")
        diff = change.diff() if diffs else None
        if diff:
            lines += [f"      {line}" for line in diff.splitlines()[2:]]
    if plan.options.critic_key is not None:
        lines.append(f"  store the {plan.options.critic} API key in the OS keyring")
    if plan.daemon != "none":
        mode = "shadow" if plan.shadow else "enforce"
        lines.append(f"  {plan.daemon} the daemon on port {plan.port} ({mode} mode)")
    if plan.empty:
        lines.append("  nothing to change")
    return lines + [f"  note: {note}" for note in plan.notes]


# --------------------------------------------------------------------------- questions


def _choice(answer: str, choices: Sequence[str]) -> str | None:
    """Return the choice that ``answer`` names or numbers, if any."""
    if answer.isascii() and answer.isdigit():
        number = int(answer)
        return choices[number - 1] if 1 <= number <= len(choices) else None
    return answer if answer in choices else None


def _list_choices(choices: Sequence[str], labels: Mapping[str, str]) -> None:
    for number, choice in enumerate(choices, 1):
        _say(f"  {number}) {labels.get(choice, choice)}")


def _ask(
    key: str,
    about: str,
    choices: Sequence[str],
    default: str,
    labels: Mapping[str, str] | None = None,
) -> str:
    """Ask for one of ``choices``; the prompt starts with ``key`` (``SPEC.md`` §28.5)."""
    _say(f"\n{about}")
    _list_choices(choices, labels or {})
    while True:
        answer = read_line(f"{key} (1-{len(choices)} or a name) [{default}]: ", choices).lower()
        choice = _choice(answer or default, choices)
        if choice is not None:
            return choice
        _say(f"\nPlease answer with a number from 1 to {len(choices)} or a name from the list.")


def _ask_value(
    key: str, about: str, kind: str, default: str | None, check: Callable[[str], str]
) -> str:
    _say(f"\n{about}")
    while True:
        shown = f" [{default}]" if default else ""
        answer = read_line(f"{key} ({kind}){shown}: ") or default or ""
        try:
            return check(answer)
        except (argparse.ArgumentTypeError, ValueError) as exc:
            _say(f"\nThat does not work: {exc}.")


def _non_empty(value: str) -> str:
    if not value or not value.isprintable():
        raise ValueError("a value is needed")
    return value


def _confirm() -> bool:
    _say()
    while True:
        answer = read_line("apply these changes? [Y/n]: ").lower()
        if answer in ("", "y", "yes"):
            return True
        if answer in ("n", "no"):
            return False
        _say("\nPlease answer y or n.")


def _ask_skills(state: Mapping[str, Any]) -> tuple[str, ...]:
    """Ask which detected agents get the skill; empty means none."""
    found = [skill["agent"] for skill in state["skills"] if skill["detected"]]
    if not found:
        return ()
    _say("\nInstall the read-only gate-daemon skill for your coding agents (in your home folder)?")
    choices = ("none", "detected", *found)
    _list_choices(choices, {"detected": "detected (all of the agents below)"})
    prompt = f"skill (1-{len(choices)} or names, comma-separated) [none]: "
    while True:
        answer = read_line(prompt, choices).lower() or "none"
        chosen = [_choice(word, choices) for word in answer.replace(",", " ").split()]
        if None not in chosen:
            return tuple(dict.fromkeys(name for name in chosen if name and name != "none"))
        _say("\nPlease answer with numbers or names from the list, or none.")


def _ask_critic(
    state: Mapping[str, Any], keystore: KeyStore | None, default: str
) -> dict[str, Any]:
    """Ask for the critic; returns the matching ``Options`` fields."""
    about = (
        "Blind Critic: an optional LLM check for calls the rules cannot settle. It needs an API "
        "key; none keeps GATE zero-key. The provider is shared with the other optional LLM "
        "features (Architect, ASK resolver, llm_strip sanitizer)."
    )
    provider = _ask("critic", about, CRITIC_CHOICES, default)
    if provider == "none":
        return {"critic": "none"}
    answers: dict[str, Any] = {"critic": provider}
    if provider == "custom":
        answers["critic_api_url"] = _ask_value(
            "critic-api-url",
            "OpenAI-compatible chat completions endpoint.",
            "URL",
            None,
            _critic_url,
        )
        answers["critic_model"] = _ask_value(
            "critic-model", "Model name sent to that endpoint.", "name", None, _non_empty
        )
    if provider == "ollama":
        return answers
    available = bool(os.environ.get("GATE_CRITIC_API_KEY"))
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        available |= bool(store.get_password(credentials.KEYRING_SERVICE, provider))
    except KeyringUnavailableError:
        if available:
            _say("Using the key in GATE_CRITIC_API_KEY.")
            return answers
        if providers.PROVIDERS[provider].requires_key:
            raise SetupError(
                "no usable OS keyring, so an API key cannot be stored; export "
                "GATE_CRITIC_API_KEY in the daemon's environment and run setup again"
            ) from None
        return answers
    hint = "Enter keeps the existing one" if available else "input hidden"
    key = getpass.getpass(f"API key for {provider} ({hint}): ").strip()
    if key:
        answers["critic_key"] = key
    elif not available and providers.PROVIDERS[provider].requires_key:
        _say("No key was given, so the Blind Critic stays off.")
        return {"critic": "none"}
    return answers


def _ask_telemetry(state: Mapping[str, Any]) -> str | None:
    """Ask for a telemetry target; ``None`` keeps the one in use."""
    about = "Telemetry: send metadata-only decisions to a viewer on this machine."
    labels = {"grafana-lgtm": GRAFANA_LABEL}
    current = state["telemetry"]["target"] if state["telemetry"]["state"] == "enabled" else None
    if current is None:
        return _ask("telemetry", about, TELEMETRY_CHOICES, "none", labels)
    choices = ("keep", *TELEMETRY_CHOICES)
    answer = _ask("telemetry", f"{about} Now: {current}.", choices, "keep", labels)
    return None if answer == "keep" else answer


def _ask_url(default: str) -> str:
    return _ask_value("daemon-url", "Where the hooks reach the daemon.", "URL", default, daemon_url)


def _first_questions(
    options: Options, state: Mapping[str, Any], keystore: KeyStore | None
) -> Options:
    template = _ask(
        "template",
        "Starter policy: coding (recommended), coding-strict (asks more often), mcp-gateway (no "
        "Claude Code hooks) or managed (coding plus managed-settings.json).",
        (*TEMPLATES, "managed"),
        "managed" if options.managed else options.template or DEFAULT_TEMPLATE,
    )
    managed = template == "managed"
    if managed:
        template, scope = options.template or DEFAULT_TEMPLATE, "project"
    else:
        scope = _ask(
            "scope",
            "project: this repository only. global: one policy for all your projects.",
            SCOPES,
            options.scope or "project",
        )
    url = _ask_url(options.daemon_url or DAEMON_URL)
    critic = _ask_critic(state, keystore, options.critic or "none")
    signed = _ask(
        "signed",
        "Sign every audit log line, so tampering can be detected?",
        ("yes", "no"),
        "no" if options.signed is False else "yes",
    )
    telemetry = _ask_telemetry(state)
    skills = _ask_skills(state)
    mode = "none"
    policy = _new_policy(options, scope)
    blocker = daemon_blocker(state, policy, url)
    if blocker is None:
        mode = _ask(
            "mode",
            "shadow: only record what would be blocked. enforce: block. none: do not start.",
            ("shadow", "enforce", "none"),
            options.mode or "shadow",
        )
    else:
        _say(f"\nThe daemon will not be started: {blocker}.")
    return Options(
        policy=options.policy,
        template=template,
        managed=managed,
        scope=None if managed else scope,
        daemon_url=url,
        signed=signed == "yes",
        telemetry=telemetry,
        skills=skills,
        mode=mode,
        **critic,
    )


def _new_policy(options: Options, scope: str) -> Path:
    explicit = options.policy or os.environ.get("GATE_CONFIG")
    if explicit:
        return Path(explicit).absolute()
    return ((config_dir() if scope == "global" else Path.cwd()) / "gate.yaml").absolute()


# --------------------------------------------------------------------------- interactive mode


@dataclass
class _Session:
    """What an interactive run needs at every step."""

    args: argparse.Namespace
    keystore: KeyStore | None
    options: Options

    def inspect(self) -> dict[str, Any]:
        """Take a fresh snapshot."""
        return inspect_setup(
            policy=self.options.policy, keystore=self.keystore, spawner=self.args.spawner
        )

    def apply(self, options: Options, state: Mapping[str, Any]) -> None:
        """Plan, preview, ask and apply one change set, then print its command."""
        plan = build_plan(options, state, self.keystore)
        _say("\nPlan:")
        for line in _preview_lines(plan, diffs=True):
            _say(line)
        if plan.empty:
            return
        if not _confirm():
            _say("Nothing was changed.")
            return
        try:
            _apply(plan, self.args, self.keystore)
        except KeyboardInterrupt:
            raise _FatalError("interrupted while applying; see `gate setup --inspect`") from None
        except SetupError as exc:
            raise _FatalError(str(exc)) from None


class _FatalError(Exception):
    """An apply failed part-way or on a stale preview: stop instead of offering the menu again."""


def _apply(plan: Plan, args: argparse.Namespace, keystore: KeyStore | None) -> None:
    apply_plan(plan, args, keystore, _say)
    _say("Done. To repeat this setup:")
    print(quote_command(command_argv(plan.options)), flush=True)


def _restore(session: _Session, state: Mapping[str, Any]) -> None:
    policy = Path(state["policy"]["path"])
    if state["lock"]["status"] == "ok":
        _say(f"\n{policy} already matches its lock.")
        return
    try:
        digest = expected_digest(policy)
    except RestoreError as exc:
        raise SetupError(str(exc)) from None
    _say(f"\nPlan:\n  replace {policy} with its locked snapshot (sha256 {digest})")
    if not _confirm():
        _say("Nothing was changed.")
        return
    namespace = argparse.Namespace(**{**vars(session.args), "policy": str(policy), "wait": 15.0})
    with contextlib.redirect_stdout(sys.stderr):
        code = cli_service.cmd_restore(namespace)
        daemon = state["daemon"]
        if code == EXIT_OK and daemon["running"] and daemon["policy"] == str(policy):
            code = cli_service.cmd_reload(namespace)
    if code != EXIT_OK:
        raise _FatalError("restoring the policy failed")
    argv = ["gate", "restore"]
    if session.options.policy:
        argv += ["--policy", session.options.policy]
    print(quote_command(argv), flush=True)


def _run_check(session: _Session, state: Mapping[str, Any], check: Check) -> None:
    hooks = state["hooks"]
    used = hooks["global"] if hooks["project"]["status"] == "missing" else hooks["project"]
    namespace = argparse.Namespace(
        config=state["policy"]["path"], hooks=used["path"], spawner=session.args.spawner
    )
    _say()
    with contextlib.redirect_stdout(sys.stderr):
        check(namespace, session.keystore)


def _menu_action(session: _Session, action: str, state: Mapping[str, Any], check: Check) -> None:
    base = Options(policy=session.options.policy)
    fields: dict[str, Any]
    if action == "restore":
        _restore(session, state)
        return
    if action == "check":
        _run_check(session, state, check)
        return
    if action == "mode":
        current = "shadow" if state["daemon"]["shadow"] else "enforce"
        about = "shadow: only record what would be blocked. enforce: block."
        default = current if state["daemon"]["running"] else "shadow"
        fields = {"mode": _ask("mode", about, ("shadow", "enforce"), default)}
    elif action == "critic":
        critic = state["critic"]
        default = critic["provider"] if critic["enabled"] and critic["provider"] else "none"
        fields = _ask_critic(state, session.keystore, default)
    elif action == "signed":
        fields = {"signed": True}
    elif action == "telemetry":
        fields = {"telemetry": _ask_telemetry(state)}
    elif action == "skill":
        fields = {"skills": _ask_skills(state)}
        if not fields["skills"]:
            _say("\nNo skill was selected (or no agent directory was found).")
            return
    else:
        hooks = state["hooks"]
        default = (
            "global"
            if hooks["project"]["status"] == "missing" != hooks["global"]["status"]
            else "project"
        )
        scope = _ask("scope", "project: this repository. global: all projects.", SCOPES, default)
        url = hooks[scope]["daemon_url"] or state["daemon"]["url"] or DAEMON_URL
        fields = {"scope": scope, "daemon_url": _ask_url(url)}
    session.apply(Options(policy=base.policy, **fields), state)


def _interactive(session: _Session, check: Check) -> int:
    state = session.inspect()
    _say("gate-daemon setup (Enter accepts the default in [brackets], Ctrl-C leaves)\n")
    for line in _state_lines(state):
        _say(line)
    if not state["configured"]:
        session.apply(_first_questions(session.options, state, session.keystore), state)
        return EXIT_OK
    code = EXIT_OK
    while True:
        labels = {name: f"{name:<10} {text}" for name, text in MENU.items()}
        action = _ask("action", "What do you want to change?", tuple(MENU), "exit", labels)
        if action == "exit":
            return code
        try:
            _menu_action(session, action, state, check)
            code = EXIT_OK
        except SetupError as exc:
            _err(f"{exc}. Nothing was changed")
            code = EXIT_ERROR
        state = session.inspect()


# --------------------------------------------------------------------------- entry point


def _dry_run(args: argparse.Namespace, options: Options, keystore: KeyStore | None) -> int:
    state = inspect_setup(policy=options.policy, keystore=keystore, spawner=args.spawner)
    plan: Plan | None = None
    blocked: str | None = None
    try:
        plan = build_plan(options, state, keystore)
    except SetupError as exc:
        blocked = str(exc)
    if args.json:
        print(json.dumps(_plan_document(options, plan, blocked, state), indent=2))
        for note in [] if plan is None else plan.notes:
            _say(f"note: {note}")
    elif plan is None:
        print(f"Blocked: {blocked}")
    else:
        print("Plan (nothing was written):")
        print("\n".join(_preview_lines(plan, diffs=False)))
        print(f"To apply it:\n  {quote_command(command_argv(plan.options))}")
    return EXIT_OK if blocked is None else EXIT_ERROR


def run(args: argparse.Namespace, keystore: KeyStore | None, check: Check) -> int:
    """Run ``gate setup``.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments with the ``spawner`` and ``http_client`` seams.
    keystore : KeyStore or None
        Keyring override.
    check : Callable[[argparse.Namespace, KeyStore or None], int]
        The ``gate check`` command, for the menu.

    Returns
    -------
    int
        ``0`` done, nothing to do or declined; ``1`` refused or failed; ``2`` if a human is needed.
    """
    options = _options(args)
    if args.inspect:
        state = inspect_setup(policy=options.policy, keystore=keystore, spawner=args.spawner)
        print(json.dumps(state, indent=2) if args.json else "\n".join(_state_lines(state)))
        return EXIT_OK
    if args.dry_run:
        return _dry_run(args, options, keystore)
    reason = _refusal(interactive=not args.yes)
    if reason is not None:
        _print_refusal(reason, options)
        return EXIT_USAGE
    try:
        if not args.yes:
            return _interactive(_Session(args, keystore, options), check)
        state = inspect_setup(policy=options.policy, keystore=keystore, spawner=args.spawner)
        plan = build_plan(options, state, keystore)
        for line in _preview_lines(plan, diffs=False):
            _say(line)
        if not plan.empty:
            _apply(plan, args, keystore)
        return EXIT_OK
    except (SetupError, _FatalError) as exc:
        _err(str(exc))
    except (EOFError, KeyboardInterrupt):
        _err("setup was interrupted")
    return EXIT_ERROR
