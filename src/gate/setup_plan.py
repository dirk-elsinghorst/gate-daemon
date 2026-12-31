"""The planner behind ``gate setup`` (``SPEC.md`` §28.4, §28.6).

``build_plan`` turns options and an inspected state into a complete, validated ``Plan`` and writes
nothing. ``--dry-run`` prints it; ``--yes`` and the interactive mode pass the same object to
``apply_plan``. The hooks fail closed, so they are written last, once a daemon answers.
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shlex
import stat
import subprocess  # noqa: S404  # list2cmdline only quotes; nothing is executed
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import yaml

from gate import audit, cli_telemetry, credentials, providers
from gate.cli_init import (
    InitError,
    ensure_hmac_key,
    managed_settings,
    merged_settings,
    starter_policy_text,
    write_keypair,
)
from gate.cli_service import policy_problem, run_daemon
from gate.cli_types import DAEMON_URL, LOOPBACK_HOSTS
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.fsutil import atomic_write
from gate.main import (
    LOCKFILE_NAME,
    POLICY_DIGEST_ENV,
    lockfile_payload,
    parse_config,
    policy_digest,
)
from gate.policy_edit import edit_policy
from gate.policy_files import config_dir, snapshot_path, write_snapshot
from gate.setup_state import host_port, is_read_only
from gate.skill_pack import SkillError, SkillTarget, install_skill, skill_files, skill_targets
from gate.telemetry_config import (
    DEFAULT_OTLP_ENDPOINT,
    TelemetryTarget,
    default_instance,
    load_target,
    target_text,
    telemetry_path,
)
from gate.templates import DEFAULT_TEMPLATE, writes_hooks
from gate.units.policy import SecurityPolicy
from gate.units.security import CRITIC_ENABLED_ENV

__all__ = [
    "Change",
    "Options",
    "Plan",
    "SetupError",
    "apply_plan",
    "build_plan",
    "command_argv",
    "daemon_blocker",
    "quote_command",
]

READ_ONLY: Final = 0o444
DAEMON_WAIT_S: Final = 15.0
Action = Literal["create", "update"]
DaemonAction = Literal["start", "restart", "none"]


class SetupError(Exception):
    """The setup cannot be planned or applied; the message is meant for the user."""


@dataclass(frozen=True)
class Options:
    """What was asked for; ``None`` means "not mentioned".

    Attributes
    ----------
    policy : str or None
        ``--policy``.
    template, scope, daemon_url, critic, critic_model, critic_api_url, telemetry, mode : str or None
        The options of the same name.
    managed : bool
        ``--managed``.
    signed : bool or None
        ``--signed`` / ``--no-signed``.
    skills : tuple[str, ...]
        ``--skill`` values.
    critic_key : str or None
        API key typed at the hidden prompt. Never printed, planned output or part of the command.
    """

    policy: str | None = None
    template: str | None = None
    managed: bool = False
    scope: str | None = None
    daemon_url: str | None = None
    critic: str | None = None
    critic_model: str | None = None
    critic_api_url: str | None = None
    signed: bool | None = None
    telemetry: str | None = None
    skills: tuple[str, ...] = ()
    mode: str | None = None
    critic_key: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class Change:
    """One file that setup creates or updates.

    Attributes
    ----------
    path : Path
        Destination.
    summary : str
        One plain-English line without any secret.
    before : bytes or None
        Contents the plan was built on (``None``: the file did not exist).
    after : bytes or None
        New contents; ``None`` for key material that is only created when the plan is applied.
    write : Callable[[], object]
        Performs the write.
    """

    path: Path
    summary: str
    before: bytes | None = field(repr=False)
    after: bytes | None = field(repr=False)
    write: Callable[[], object] = field(repr=False)

    @property
    def action(self) -> Action:
        """Return ``create`` or ``update``.

        Returns
        -------
        str
            The action.
        """
        return "create" if self.before is None else "update"

    def diff(self) -> str | None:
        """Return a unified diff without context lines, for an updated file only.

        Returns
        -------
        str or None
            The diff.
        """
        if self.before is None or self.after is None:
            return None
        old, new = (data.decode("utf-8", "replace") for data in (self.before, self.after))
        lines = difflib.unified_diff(
            old.splitlines(), new.splitlines(), str(self.path), str(self.path), n=0, lineterm=""
        )
        return "\n".join(lines) + "\n"


@dataclass
class Plan:
    """Everything one setup run will do.

    Attributes
    ----------
    options : Options
        The options with every choice resolved.
    policy : Path
        The policy.
    changes : list[Change]
        Files written before the daemon starts, in order.
    hooks : list[Change]
        Files written once the daemon is ready.
    daemon : str
        ``start``, ``restart`` or ``none``.
    host, port, shadow
        Settings of the daemon to start.
    signing : bool
        Whether an audit HMAC key is needed.
    notes : list[str]
        Warnings and next steps for the user.
    """

    options: Options
    policy: Path
    changes: list[Change] = field(default_factory=list)
    hooks: list[Change] = field(default_factory=list)
    daemon: DaemonAction = "none"
    host: str = "127.0.0.1"
    port: int = 8000
    shadow: bool = False
    signing: bool = False
    notes: list[str] = field(default_factory=list)

    @property
    def empty(self) -> bool:
        """Return whether there is nothing to do.

        Returns
        -------
        bool
            ``True`` if no file, secret or process would change.
        """
        return not (self.changes or self.hooks or self.options.critic_key or self.daemon != "none")


# --------------------------------------------------------------------------- repeatable command


def command_argv(options: Options) -> list[str]:
    """Return the ``gate setup --yes`` command that repeats ``options``; it holds no secret.

    Parameters
    ----------
    options : Options
        Resolved or requested options.

    Returns
    -------
    list[str]
        Arguments, starting with ``gate``.
    """
    argv = ["gate", "setup", "--yes"]

    def add(flag: str, value: str | None) -> None:
        if value is not None:
            argv.extend((flag, value))

    add("--policy", options.policy)
    add("--template", options.template)
    if options.managed:
        argv.append("--managed")
    else:
        add("--scope", options.scope)
    add("--daemon-url", options.daemon_url)
    add("--critic", options.critic)
    add("--critic-model", options.critic_model)
    add("--critic-api-url", options.critic_api_url)
    if options.signed is not None:
        argv.append("--signed" if options.signed else "--no-signed")
    add("--telemetry", options.telemetry)
    for agent in options.skills:
        add("--skill", agent)
    add("--mode", options.mode)
    return argv


def quote_command(argv: Sequence[str]) -> str:
    """Quote ``argv`` for the shell of the current OS.

    Parameters
    ----------
    argv : Sequence[str]
        Arguments.

    Returns
    -------
    str
        One command line.
    """
    return subprocess.list2cmdline(argv) if sys.platform == "win32" else shlex.join(argv)


# --------------------------------------------------------------------------- planning


def _read(path: Path) -> bytes | None:
    try:
        return path.read_bytes()
    except FileNotFoundError:
        return None


def _file(path: Path, data: str | bytes, summary: str, mode: int = 0o644) -> list[Change]:
    """Plan one write; an existing file keeps its mode, a file that matches is left out."""
    after = data.encode("utf-8") if isinstance(data, str) else data
    before = _read(path)
    if before == after:
        return []
    if before is not None:
        mode = stat.S_IMODE(path.stat().st_mode)
    return [Change(path, summary, before, after, lambda: atomic_write(path, after, mode))]


def _bind(url: str) -> tuple[str, int] | None:
    """Return the host and port to start a daemon for ``url`` on; ``None`` if it is not local."""
    parts = urlsplit(url)
    if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS:
        return None
    _, port = host_port(url)
    return ("127.0.0.1" if parts.hostname == "localhost" else str(parts.hostname)), port


def daemon_blocker(state: Mapping[str, Any], policy: Path, url: str) -> str | None:
    """Return why setup cannot run the daemon for ``policy`` at ``url``, if so.

    Parameters
    ----------
    state : Mapping[str, Any]
        Snapshot of ``inspect_setup``.
    policy : Path
        Policy the daemon would serve.
    url : str
        Daemon base URL.

    Returns
    -------
    str or None
        The reason.
    """
    daemon = state["daemon"]
    if _bind(url) is None:
        return f"{url} is not an http:// address on this machine, so setup cannot start a daemon"
    if daemon["service_installed"]:
        return (
            "gate-daemon is installed as an OS service, which setup never modifies; use "
            "`gate up --install-service` (with or without --shadow) to change it"
        )
    if daemon["running"] and daemon["policy"] != str(policy):
        return (
            f"the background daemon already serves {daemon['policy']}; run `gate down` first, "
            "or share one policy with --scope global"
        )
    return None


class _Planner:
    """Builds one ``Plan``; every method may raise ``SetupError`` and none writes."""

    def __init__(
        self, options: Options, state: Mapping[str, Any], keystore: KeyStore | None
    ) -> None:
        self.state = state
        self.keystore = keystore
        self.plan = Plan(options, Path(state["policy"]["path"]))
        self.reload = False
        self.edits: dict[tuple[str, ...], object] = {}

    @property
    def options(self) -> Options:
        return self.plan.options

    def note(self, text: str) -> None:
        self.plan.notes.append(text)

    def resolve(self, **values: Any) -> None:
        self.plan.options = replace(self.plan.options, **values)

    # ------------------------------------------------------------------ first setup

    def first_time(self) -> None:
        """Fill in the defaults of §28.5 and plan a new policy."""
        asked = self.options
        explicit = asked.policy is not None or bool(os.environ.get("GATE_CONFIG"))
        template = asked.template or DEFAULT_TEMPLATE
        scope = asked.scope or "project"
        if explicit:
            policy = self.plan.policy
            self.resolve(policy=str(policy))
        else:
            policy = (config_dir() if scope == "global" else Path.cwd()) / "gate.yaml"
            policy = policy.absolute()
        self.plan.policy = policy
        url = asked.daemon_url or DAEMON_URL
        mode = asked.mode
        if mode is None:
            mode = "none" if daemon_blocker(self.state, policy, url) else "shadow"
        self.resolve(
            template=template,
            scope=None if asked.managed else scope,
            daemon_url=url,
            critic=asked.critic or "none",
            signed=True if asked.signed is None else asked.signed,
            telemetry=asked.telemetry or self._default_telemetry(),
            mode=mode,
        )
        lockfile = policy.parent / LOCKFILE_NAME
        if policy.exists():
            raise SetupError(f"{policy} already exists")
        if lockfile.exists():
            raise SetupError(
                f"{lockfile} exists but its policy is gone; run `gate restore`, or delete the "
                "lockfile yourself to start over"
            )
        self._refuse_pinned_digest()
        scan = None if scope == "global" else policy.parent
        starter = starter_policy_text(template, scan, policy).encode("utf-8")
        self._critic()
        if self.options.signed:
            self._sign()
        raw = self._edited(starter)
        self.plan.changes += _file(policy, raw, f"starter policy ({template})", READ_ONLY)
        self._lock(raw)
        if asked.managed:
            text = json.dumps(managed_settings(url), indent=2) + "\n"
            target = policy.parent / "managed-settings.json"
            changes = _file(target, text, "Claude Code managed settings for this daemon")
            if changes and changes[0].before is not None:
                raise SetupError(f"{target} already exists with other contents")
            self.plan.hooks += changes
            self.note(
                "Deploy managed-settings.json to the OS-wide Claude Code managed-settings location."
            )
        elif writes_hooks(template):
            self._hooks(scope, url)
        else:
            self.note(f"Point your gateway at {url}/ext-authz or {url}/access/v1/evaluation.")
            self.note(
                "If it sends bare tool names (send_email), activate the allowlist in gate.yaml."
            )

    def _default_telemetry(self) -> str | None:
        """Return ``none``, or leave a target alone that is already in use on this machine."""
        return None if self.state["telemetry"]["state"] == "enabled" else "none"

    # ------------------------------------------------------------------ existing policy

    def update(self) -> None:
        """Plan only what was asked for on a configured machine."""
        asked = self.options
        if asked.template is not None or asked.managed:
            raise SetupError(
                f"{self.plan.policy} already exists; --template and --managed only apply to a new "
                "policy (`gate init --force` replaces one)"
            )
        self._critic()
        if asked.signed is False and self.state["audit"]["signed"]:
            raise SetupError("audit signing is on, and setup never turns it off")
        if asked.signed and not (
            self.state["audit"]["signed"] and self.state["audit"]["key_present"]
        ):
            self._sign()
        if self.edits:
            self._edit_policy()
        if asked.scope is not None or asked.daemon_url is not None:
            scope = asked.scope or self._hook_scope()
            url = asked.daemon_url or self._current_url(scope)
            self.resolve(scope=scope, daemon_url=url)
            self._hooks(scope, url)

    def _hook_scope(self) -> str:
        hooks = self.state["hooks"]
        if hooks["project"]["status"] != "missing":
            return "project"
        is_global = self.plan.policy == (config_dir() / "gate.yaml").absolute()
        return "global" if is_global or hooks["global"]["status"] != "missing" else "project"

    def _current_url(self, scope: str | None = None) -> str:
        hooks = self.state["hooks"]
        found = [hooks[name]["daemon_url"] for name in (scope, "project", "global") if name]
        return next((url for url in (*found, self.state["daemon"]["url"]) if url), DAEMON_URL)

    def _refuse_pinned_digest(self) -> None:
        if os.environ.get(POLICY_DIGEST_ENV) is not None:
            raise SetupError(
                f"{POLICY_DIGEST_ENV} pins the policy's digest, so setup will not write it; "
                "change the policy where that variable is managed"
            )

    def _edit_policy(self) -> None:
        policy = self.plan.policy
        self._refuse_pinned_digest()
        status = self.state["lock"]["status"]
        if status in ("mismatch", "malformed"):
            raise SetupError(
                f"the Policy Lock of {policy} is {status}, and editing the policy would approve a "
                "change setup did not make; run `gate restore`, or review the policy and run "
                "`gate lock`"
            )
        before = policy.read_bytes()
        raw = self._edited(before)
        if raw == before:
            return
        names = ", ".join(".".join(path) for path in self.edits)
        self.plan.changes += _file(policy, raw, f"set {names}")
        self._lock(raw)
        self.reload = True
        if status == "unlocked":
            self.note(
                f"{policy} is not locked yet. Locking approves all of its current content, not "
                "only these lines."
            )

    def _edited(self, raw: bytes) -> bytes:
        """Return ``raw`` with the collected edits, fully validated."""
        policy = str(self.plan.policy)
        SecurityPolicy.from_config(parse_config(raw, policy)["security_unit"])
        edited = edit_policy(raw, self.edits) if self.edits else raw
        SecurityPolicy.from_config(parse_config(edited, policy)["security_unit"])
        return edited

    def _lock(self, raw: bytes) -> None:
        policy = self.plan.policy
        lockfile = policy.parent / LOCKFILE_NAME
        self.plan.changes += _file(
            lockfile, lockfile_payload(raw, policy.name), "Policy Lock for this policy", READ_ONLY
        )
        snapshot = snapshot_path(policy_digest(raw))
        before = _read(snapshot)
        if before != raw:
            self.plan.changes.append(
                Change(
                    snapshot,
                    "read-only copy for `gate restore`",
                    before,
                    raw,
                    lambda: write_snapshot(raw),
                )
            )

    # ------------------------------------------------------------------ parts

    def _critic(self) -> None:
        asked = self.options
        if asked.critic is None:
            return
        policy_on = self.state["critic"]["enabled_by"] == "policy"
        if asked.critic == "none":
            if policy_on:
                self.edits["security_unit", "critic_enabled"] = False
            if os.environ.get(CRITIC_ENABLED_ENV):
                self.note(f"{CRITIC_ENABLED_ENV} is set and can turn the critic on by itself.")
            return
        preset = providers.PROVIDERS[asked.critic]
        saved = providers.load_user_config(os.environ)
        if saved.get("provider") != asked.critic:
            saved = {}
        model = asked.critic_model or saved.get("model") or preset.default_model
        url = asked.critic_api_url or saved.get("api_url")
        if model is None and not os.environ.get("GATE_CRITIC_MODEL"):
            raise SetupError(f"the critic provider '{asked.critic}' needs --critic-model")
        self.resolve(
            critic_model=None if model == preset.default_model else model, critic_api_url=url
        )
        self._critic_key(preset)
        data = {"provider": asked.critic}
        if model:
            data["model"] = model
        if url:
            data["api_url"] = url
        path = config_dir() / providers.CONFIG_FILE
        changes = _file(
            path,
            json.dumps(data, indent=2, sort_keys=True) + "\n",
            f"shared LLM provider {asked.critic} (no key in this file)",
            0o600,
        )
        self.plan.changes += changes
        self.reload |= bool(changes) or asked.critic_key is not None
        if not policy_on:
            self.edits["security_unit", "critic_enabled"] = True
        override = os.environ.get("GATE_CRITIC_PROVIDER")
        if override and override != asked.critic:
            self.note("GATE_CRITIC_PROVIDER is set and overrides the provider chosen here.")

    def _critic_key(self, preset: providers.ProviderPreset) -> None:
        in_env = bool(os.environ.get("GATE_CRITIC_API_KEY"))
        stored = None
        try:
            store = self.keystore if self.keystore is not None else credentials.default_keystore()
            stored = store.get_password(credentials.KEYRING_SERVICE, preset.name)
        except KeyringUnavailableError:
            if self.options.critic_key is not None:
                raise SetupError(
                    "no usable OS keyring, so the API key cannot be stored; export "
                    "GATE_CRITIC_API_KEY in the daemon's environment instead"
                ) from None
        if self.options.critic_key is not None and in_env:
            self.note("GATE_CRITIC_API_KEY is set and overrides the key stored in the keyring.")
        if preset.requires_key and not (in_env or stored or self.options.critic_key):
            raise SetupError(
                f"no API key for {preset.name}; run `gate config set --provider {preset.name}` "
                "(hidden prompt) or export GATE_CRITIC_API_KEY first"
            )

    def _sign(self) -> None:
        keys = config_dir() / "keys"
        private, public = keys / audit.PRIVATE_KEY_FILE, keys / audit.PUBLIC_KEY_FILE
        present = [path.exists() for path in (private, public)]
        if any(present) and not all(present):
            missing = private if not present[0] else public
            raise SetupError(
                f"{missing} is missing but its pair exists; restore it or remove the other file"
            )
        if not any(present):
            self.plan.changes += [
                Change(
                    private,
                    "audit signing key (private)",
                    None,
                    None,
                    lambda: write_keypair(private, public),
                ),
                Change(public, "audit verification key (public)", None, None, lambda: None),
            ]
        self.edits["audit", "sign"] = True
        self.edits["audit", "key_file"] = str(private)
        self.plan.signing = True

    def telemetry(self) -> None:
        """Plan ``telemetry.json`` and, for Grafana, the stack beside it."""
        choice = self.options.telemetry
        if choice is None:
            return
        try:
            current = load_target()
        except ValueError:
            current = None  # malformed: the daemon ignores it, and a new target replaces it
        if choice == "none":
            if current is None or not current.enabled:
                return
            target = current.model_copy(update={"enabled": False})
            summary = "turn the telemetry target off"
        else:
            if current is not None and current.target == choice:
                target = current.model_copy(update={"enabled": True})
            else:
                target = TelemetryTarget.model_validate(
                    {
                        "enabled": True,
                        "target": choice,
                        "endpoint": DEFAULT_OTLP_ENDPOINT,
                        "instance": default_instance() if current is None else current.instance,
                    }
                )
            summary = f"send telemetry to {choice}"
            self._viewer(choice)
        changes = _file(telemetry_path(), target_text(target), summary, 0o600)
        self.plan.changes += changes
        self.reload |= bool(changes)

    def _viewer(self, choice: str) -> None:
        if choice != "grafana-lgtm":
            command, install = cli_telemetry.VIEWERS[choice]
            hint = f" (install it once with: {install})" if install else ""
            self.note(f"Start the telemetry viewer with: {command}{hint}")
            return
        directory = cli_telemetry.grafana_directory()
        files = cli_telemetry.grafana_files(directory)
        foreign = cli_telemetry.foreign_file(files)
        if foreign is not None:
            raise SetupError(
                f"{foreign} already exists with other contents; "
                "`gate telemetry init --target grafana-lgtm --force` replaces it"
            )
        for path, text in files.items():
            self.plan.changes += _file(path, text, "local Grafana stack")
        start = cli_telemetry.compose_command(directory, "up -d")
        self.note(f"Start the telemetry viewer with: {start}")

    def skills(self) -> None:
        """Plan the skill's files for every selected agent."""
        asked = self.options.skills
        if not asked:
            return
        targets = skill_targets()
        chosen = [t for t in targets if t.agent in asked or ("detected" in asked and t.detected)]
        self.resolve(skills=tuple(target.agent for target in chosen))
        if not chosen:
            self.note("No agent directory was found in your home directory; no skill is installed.")
        for target in chosen:
            if target.status == "linked" and target.agent not in asked:
                self.note(f"Skipped {target.path}: it is or contains a link.")
                continue
            if target.status == "linked":
                raise SetupError(f"{target.path} is or contains a link; update it where it points")
            if not target.detected:
                raise SetupError(
                    f"{target.path.parent.parent} does not exist; setup only installs skills for "
                    "agents you already use"
                )
            self._skill(target)

    def _skill(self, target: SkillTarget) -> None:
        for name, data in skill_files().items():
            path = target.path / name
            before = _read(path)
            if before != data:
                self.plan.changes.append(
                    Change(
                        path,
                        f"gate-daemon skill for {target.agent}",
                        before,
                        data,
                        lambda: install_skill(target),
                    )
                )

    def _hooks(self, scope: str, url: str) -> None:
        if scope == "global":
            path = Path.home() / ".claude" / "settings.json"
        else:
            path = Path(self.state["hooks"]["project"]["path"])
            if not self.state["configured"]:
                path = self.plan.policy.parent / ".claude" / "settings.json"
        text = merged_settings(path, url)
        before = _read(path)
        if before is not None and json.loads(before.decode("utf-8")) == json.loads(text):
            return
        self.plan.hooks += _file(path, text, f"Claude Code hooks for {url}; other settings kept")
        other = self.state["hooks"]["project" if scope == "global" else "global"]
        if other["status"] in ("ok", "fail_open"):
            self.note(f"{other['path']} has GATE hooks too, so each call will be checked twice.")

    # ------------------------------------------------------------------ daemon

    def daemon(self) -> None:
        """Decide whether to start or restart the daemon."""
        plan, daemon, mode = self.plan, self.state["daemon"], self.options.mode
        ours = daemon["running"] and daemon["policy"] == str(plan.policy)
        if mode in ("shadow", "enforce"):
            url = (
                self.options.daemon_url or (daemon["url"] if ours else None) or self._current_url()
            )
            blocker = daemon_blocker(self.state, plan.policy, url)
            bind = _bind(url)
            if blocker is not None or bind is None:
                raise SetupError(f"--mode {mode}: {blocker}")
            plan.host, plan.port = bind
            plan.shadow = mode == "shadow"
            moved = not ours or host_port(url) != host_port(daemon["url"])
            if ours and not moved and not self.reload and daemon["shadow"] == plan.shadow:
                return
            self._check_policy(required=True)
            plan.daemon = "restart" if ours else "start"
            return
        if ours and self.reload:
            if self._check_policy(required=False):
                plan.daemon = "restart"
                plan.shadow = daemon["shadow"]
                plan.host, plan.port = _bind(daemon["url"]) or (
                    str(urlsplit(daemon["url"]).hostname),
                    host_port(daemon["url"])[1],
                )
        elif self.reload and daemon["service_installed"]:
            self.note("Run `gate reload` to load these changes into the gate-daemon OS service.")
        if plan.hooks:
            self._warn_unreachable_hooks(ours)

    def _check_policy(self, *, required: bool) -> bool:
        """Return whether the daemon may run on the policy as it will be after the plan."""
        if any(change.path == self.plan.policy for change in self.plan.changes):
            return True  # validated and locked by this plan
        problem = policy_problem(self.plan.policy)
        if problem is None:
            return True
        if required:
            raise SetupError(problem)
        self.note(f"The running daemon is not restarted: {problem}")
        return False

    def _warn_unreachable_hooks(self, ours: bool) -> None:
        url = self.options.daemon_url or DAEMON_URL
        daemon = self.state["daemon"]
        if _bind(url) is None:
            self.note(f"The hooks block every tool call unless a daemon answers at {url}.")
        elif daemon["running"] and host_port(daemon["url"]) == host_port(url):
            if not ours:
                self.note(f"The daemon at {url} serves {daemon['policy']}, not this policy.")
        elif not daemon["service_installed"]:
            self.note(
                f"No daemon runs at {url}: the hooks block every tool call until you run `gate up`."
            )


def build_plan(options: Options, state: Mapping[str, Any], keystore: KeyStore | None) -> Plan:
    """Plan a setup run; writes nothing.

    Parameters
    ----------
    options : Options
        What was asked for.
    state : Mapping[str, Any]
        Snapshot of ``inspect_setup`` for the same ``--policy``.
    keystore : KeyStore or None
        Keyring override.

    Returns
    -------
    Plan
        The validated plan.

    Raises
    ------
    SetupError
        If anything asked for cannot or must not be done.
    """
    planner = _Planner(options, state, keystore)
    skills_only = replace(options, skills=(), policy=None) == Options() and bool(options.skills)
    try:
        if state["configured"]:
            planner.update()
        elif not skills_only:
            planner.first_time()
        planner.telemetry()
        planner.skills()
        planner.daemon()
    except (ValueError, TypeError, yaml.YAMLError, InitError) as exc:
        raise SetupError(str(exc)) from None
    except OSError as exc:
        raise SetupError(f"cannot read {exc.filename} ({type(exc).__name__})") from None
    return planner.plan


# --------------------------------------------------------------------------- applying


def _verify(changes: Sequence[Change]) -> None:
    for change in changes:
        if _read(change.path) != change.before:
            raise SetupError(
                f"{change.path} changed since the preview; it was left alone. Run setup again"
            )


def _write(changes: Sequence[Change], say: Callable[[str], None]) -> None:
    for change in changes:
        change.write()
        say(f"{'created' if change.before is None else 'updated'} {change.path}")


def _store_secrets(plan: Plan, keystore: KeyStore | None, say: Callable[[str], None]) -> None:
    key, provider = plan.options.critic_key, plan.options.critic
    if key is not None and provider is not None:
        try:
            store = keystore if keystore is not None else credentials.default_keystore()
            store.set_password(credentials.KEYRING_SERVICE, provider, key)
        except KeyringUnavailableError:
            raise SetupError(
                "the OS keyring refused the API key, so nothing was written; export "
                "GATE_CRITIC_API_KEY in the daemon's environment instead"
            ) from None
        say(f"stored the {provider} API key in the OS keyring")
    if plan.signing and ensure_hmac_key(keystore) is not None:  # never print the returned key
        if not os.environ.get(audit.HMAC_KEY_ENV):
            say(
                "warning: no usable OS keyring, so audit digests are keyed anew at every daemon "
                f"start; set {audit.HMAC_KEY_ENV} (`gate audit enable` generates one)"
            )


def apply_plan(
    plan: Plan, args: argparse.Namespace, keystore: KeyStore | None, say: Callable[[str], None]
) -> None:
    """Carry out ``plan`` in the order of §28.6.

    Parameters
    ----------
    plan : Plan
        A plan the user agreed to.
    args : argparse.Namespace
        Carries the ``spawner`` and ``http_client`` seams.
    keystore : KeyStore or None
        Keyring override.
    say : Callable[[str], None]
        Reports progress.

    Raises
    ------
    SetupError
        If a file changed since the plan was made, a write failed or the daemon did not start.
    """
    try:
        _verify([*plan.changes, *plan.hooks])
        _store_secrets(plan, keystore, say)
        _write(plan.changes, say)
        if plan.daemon != "none":
            started = run_daemon(
                args,
                policy=plan.policy,
                host=plan.host,
                port=plan.port,
                shadow=plan.shadow,
                wait_s=DAEMON_WAIT_S,
            )
            if started is None:
                skipped = "; the hooks were not installed, as they would block every tool call"
                raise SetupError(
                    f"the daemon did not start{skipped if plan.hooks else ''}. The files listed "
                    "above were written"
                )
            mode = "shadow" if plan.shadow else "enforce"
            say(f"daemon running at {started['url']} ({mode} mode)")
        _verify(plan.hooks)
        _write(plan.hooks, say)
    except (audit.AuditSigningError, SkillError) as exc:
        raise SetupError(str(exc)) from None
    except OSError as exc:
        raise SetupError(f"cannot write {exc.filename} ({type(exc).__name__})") from None
    lockfile = plan.policy.parent / LOCKFILE_NAME
    writable = [str(p) for p in (plan.policy, lockfile) if is_read_only(p) is False]
    if writable and any(change.path == plan.policy for change in plan.changes):
        say(f"note: still writable, make read-only: {', '.join(writable)}")
