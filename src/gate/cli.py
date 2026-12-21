"""``gate`` command-line interface (``SPEC.md`` §8.6).

Subcommands:

- ``gate config set`` / ``gate config show``: Blind Critic provider settings. Only
  non-secret metadata goes to ``config.json``; API keys go to the OS keyring.
- ``gate init``: starter ``gate.yaml`` from a template plus a non-destructive merge of GATE's
  Claude Code hooks; ``--managed``, ``--global``, ``--hooks-only`` and ``--signed``
  (``SPEC.md`` §18.3, §22.1-§22.3, see ``gate.cli_init``).
- ``gate lock``: write ``.gate.lock`` and a read-only snapshot, and print OS hardening
  instructions; ``gate restore`` puts a verified snapshot back (``SPEC.md`` §22.6).
- ``gate up`` / ``down`` / ``status`` / ``reload``: background daemon and OS service
  lifecycle (``SPEC.md`` §22.4-§22.5, see ``gate.cli_service``).
- ``gate audit enable``: one-command signed audit (``SPEC.md`` §22.3).
- ``gate check``: read-only security audit of a project.
- ``gate audit-keygen``: Ed25519 key pair for signed audit logs (``SPEC.md`` §19.3).
- ``gate verify-audit``: verify every DSSE-signed line of an ``audit.jsonl``.
- ``gate demo``: offline, zero-key walk through Wave 1 with verified signed receipts
  (``SPEC.md`` §23.1, see ``gate.demo``).
- ``gate explain``, ``gate policy show``, ``gate audit`` and ``gate trace``: operator tools
  for the explain -> shadow -> enforce path (``SPEC.md`` §21, see ``gate.cli_ops``).

API keys are never written to disk by this module and never printed.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import yaml

from gate import audit, cli_init, cli_ops, cli_service, credentials, providers
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.fsutil import atomic_write, readonly_hint
from gate.main import (
    LOCKFILE_NAME,
    POLICY_DIGEST_ENV,
    parse_config,
    policy_digest,
    read_lockfile_digest,
)
from gate.policy_files import lock_policy
from gate.templates import DEFAULT_TEMPLATE, TEMPLATES
from gate.units.policy import SecurityPolicy
from gate.units.security import _critic_enabled

Status = Literal["OK", "WARN", "FAIL"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
DAEMON_URL: Final = "http://127.0.0.1:8000"
NO_KEYRING_HELP: Final = (
    "no usable OS keyring backend is available, so the API key was not stored "
    "(nothing was written). Export GATE_CRITIC_API_KEY in the daemon's environment instead."
)


# --------------------------------------------------------------------------- helpers


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _keystore(injected: KeyStore | None) -> KeyStore:
    """Return the injected keystore or the OS keyring (may raise ``KeyringUnavailableError``)."""
    return injected if injected is not None else credentials.default_keystore()


def _keystore_or_none(injected: KeyStore | None) -> KeyStore | None:
    try:
        return _keystore(injected)
    except KeyringUnavailableError:
        return None


def _api_url(value: str) -> str:
    """Accept ``https://`` URLs, or ``http://`` to a loopback host only."""
    parts = urlsplit(value)
    if parts.scheme == "https" and parts.netloc:
        return value
    if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS:
        return value
    raise argparse.ArgumentTypeError(
        "must be https://..., or http:// to localhost/127.0.0.1/[::1] (keys are never sent "
        "over plaintext HTTP to remote hosts)"
    )


def _default_config_path() -> Path:
    return Path(os.environ.get("GATE_CONFIG") or "gate.yaml")


def _validate_policy(path: Path) -> tuple[bytes, SecurityPolicy]:
    """Read and fully validate a policy (raises ``ValueError`` / ``OSError``)."""
    raw = path.read_bytes()
    try:
        config = parse_config(raw, str(path))
    except yaml.YAMLError as exc:
        raise ValueError(f"{path} is not valid YAML ({type(exc).__name__})") from None
    return raw, SecurityPolicy.from_config(config["security_unit"])


# --------------------------------------------------------------------------- config


def _cmd_config_set(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    provider: str = args.provider
    preset = providers.PROVIDERS[provider]
    model = args.model or preset.default_model

    key: str | None = args.api_key
    if key is None and provider != "ollama":
        key = getpass.getpass(f"API key for {provider} (input hidden): ")
    if not key:
        key = None
        if preset.requires_key:
            _err(f"an API key is required for provider '{provider}'; nothing was written")
            return EXIT_ERROR

    if key is not None:
        try:
            _keystore(keystore).set_password(credentials.KEYRING_SERVICE, provider, key)
        except KeyringUnavailableError:
            _err(NO_KEYRING_HELP)
            return EXIT_ERROR

    data: dict[str, str] = {"provider": provider}
    if model:
        data["model"] = model
    if args.api_url:
        data["api_url"] = args.api_url
    directory = providers.config_dir(os.environ)
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = directory / providers.CONFIG_FILE
    atomic_write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=0o600)

    print(f"Saved critic provider '{provider}' to {path} (no secrets in this file).")
    if key is not None:
        print(
            f"API key stored in the OS keyring "
            f"(service '{credentials.KEYRING_SERVICE}', user '{provider}')."
        )
    return EXIT_OK


def _key_status(settings: providers.CriticSettings) -> str:
    if settings.key_source != "none":
        return f"set ({settings.key_source})"
    return "not set" if settings.preset.requires_key else "not required"


def _cmd_config_show(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    try:
        settings = providers.resolve_critic_settings(
            env=os.environ, keystore=_keystore_or_none(keystore)
        )
    except ValueError as exc:
        _err(str(exc))
        return EXIT_ERROR

    def value(text: str | None, source: str) -> str:
        return "not set" if text is None else f"{text} ({source})"

    print(f"provider: {settings.provider} ({settings.provider_source})")
    print(f"api_url: {value(settings.api_url, settings.url_source)}")
    print(f"model: {value(settings.model, settings.model_source)}")
    print(f"api_key: {_key_status(settings)}")
    return EXIT_OK


# --------------------------------------------------------------------------- init


def _daemon_url(value: str) -> str:
    """Validate ``--daemon-url``: ``http(s)://host[:port]`` with no path, query or fragment."""
    try:
        parts = urlsplit(value)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        raise argparse.ArgumentTypeError("--daemon-url is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host:
        raise argparse.ArgumentTypeError("--daemon-url must be an http:// or https:// URL")
    if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
        raise argparse.ArgumentTypeError("--daemon-url must not have a path, query or credentials")
    return f"{parts.scheme}://{parts.netloc}"


# --------------------------------------------------------------------------- lock


def _cmd_lock(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    policy_path = Path(args.config) if args.config else _default_config_path()
    try:
        raw, _ = _validate_policy(policy_path)
    except (OSError, ValueError) as exc:
        _err(f"refusing to lock an invalid policy: {exc}")
        return EXIT_ERROR
    lockfile = policy_path.parent / LOCKFILE_NAME
    try:
        digest, lockfile, snapshot = lock_policy(policy_path, raw)
    except OSError as exc:
        _err(f"could not write {lockfile} or its snapshot ({type(exc).__name__})")
        return EXIT_ERROR
    print(f"Wrote {lockfile} (sha256 {digest}).")
    print(f"Snapshot (read-only, for `gate restore`): {snapshot}")
    print("Harden the policy at the OS level:")
    for line in readonly_hint([policy_path, lockfile]):
        print(f"  {line}")
    print(f"  export {POLICY_DIGEST_ENV}={digest}   # takes precedence over {LOCKFILE_NAME}")
    return EXIT_OK


# --------------------------------------------------------------------------- check


@dataclass(frozen=True, slots=True)
class _Result:
    status: Status
    message: str


def _check_lockfile(raw: bytes | None, lockfile: Path) -> _Result:
    expected = os.environ.get(POLICY_DIGEST_ENV)
    if raw is None:
        return _Result("FAIL", "policy file is unreadable")
    actual = policy_digest(raw)
    if expected is not None:
        if expected.strip().lower() == actual:
            return _Result("OK", f"{POLICY_DIGEST_ENV} matches the policy")
        return _Result("FAIL", f"{POLICY_DIGEST_ENV} does not match the policy (lockdown)")
    if not lockfile.exists():
        return _Result("WARN", f"no {LOCKFILE_NAME} and no {POLICY_DIGEST_ENV}; run `gate lock`")
    try:
        locked = read_lockfile_digest(lockfile)
    except ValueError:
        return _Result("FAIL", f"{lockfile} is malformed (lockdown)")
    if locked != actual:
        return _Result("FAIL", f"{lockfile} does not match the policy (lockdown)")
    return _Result("OK", f"{lockfile} matches the policy")


def _hook_list(data: Mapping[str, Any], event: str) -> list[Mapping[str, Any]]:
    hooks: list[Mapping[str, Any]] = []
    for entry in data.get(event, []) or []:
        for hook in entry.get("hooks", []) if isinstance(entry, Mapping) else []:
            if not isinstance(hook, Mapping):
                raise ValueError("malformed hook entry")
            hooks.append(hook)
    return hooks


def _check_hooks(path: Path) -> _Result:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        hooks = data["hooks"]
        if not isinstance(hooks, Mapping):
            raise ValueError("hooks must be an object")
        pre = _hook_list(hooks, "PreToolUse")
        post = _hook_list(hooks, "PostToolUse")
    except FileNotFoundError:
        return _Result("FAIL", f"{path} not found; run `gate init`")
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
        return _Result("FAIL", f"{path} is not a valid hooks file ({type(exc).__name__})")
    if not pre:
        return _Result("FAIL", f"{path} registers no PreToolUse hook")
    open_hooks = [h for h in pre + post if h.get("onFailure") != "block"]
    if open_hooks:
        return _Result(
            "FAIL", f'{len(open_hooks)} hook(s) in {path} lack "onFailure": "block" (fail open)'
        )
    return _Result("OK", f"{path}: all PreToolUse/PostToolUse hooks fail closed")


def _check_writable(paths: Sequence[Path]) -> _Result:
    writable = [str(p) for p in paths if p.exists() and p.stat().st_mode & 0o222]
    if writable:
        command = "attrib +R" if sys.platform == "win32" else "chmod 444"
        return _Result("WARN", f"writable: {', '.join(writable)}; run `{command}` on them")
    return _Result("OK", "policy and lockfile are read-only")


def _check_critic(keystore: KeyStore | None, policy: SecurityPolicy | None) -> _Result:
    if policy is not None and not _critic_enabled(policy):
        return _Result("OK", "Blind Critic disabled (zero-key Wave 1 mode)")
    try:
        store = _keystore(keystore)
    except KeyringUnavailableError:
        store = None
    try:
        settings = providers.resolve_critic_settings(env=os.environ, keystore=store)
    except ValueError as exc:
        return _Result("FAIL", str(exc))
    if os.environ.get("GATE_CRITIC_MOCK"):
        return _Result("WARN", "GATE_CRITIC_MOCK is set: the Blind Critic is bypassed")
    if settings.preset.requires_key and settings.key_source == "none":
        hint = "" if store is not None else " (no usable OS keyring)"
        return _Result(
            "WARN",
            f"no API key for provider '{settings.provider}'{hint}; "
            "run `gate config set` or export GATE_CRITIC_API_KEY",
        )
    return _Result("OK", f"provider '{settings.provider}', API key {_key_status(settings)}")


def _cmd_check(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    policy_path = Path(args.config) if args.config else _default_config_path()
    hooks_path = Path(args.hooks) if args.hooks else policy_path.parent / ".claude/settings.json"
    lockfile = policy_path.parent / LOCKFILE_NAME

    raw: bytes | None = None
    policy: SecurityPolicy | None = None
    try:
        raw = policy_path.read_bytes()
        raw, policy = _validate_policy(policy_path)
        policy_result = _Result("OK", f"{policy_path} is valid")
    except (OSError, ValueError) as exc:
        policy_result = _Result("FAIL", f"{policy_path}: {exc}")

    if policy is None:
        self_protect = _Result("FAIL", "cannot verify self_protect: the policy is invalid")
    elif policy.self_protect:
        self_protect = _Result("OK", "self_protect is enabled")
    else:
        self_protect = _Result("FAIL", "self_protect is disabled")

    results: list[tuple[str, _Result]] = [
        ("policy", policy_result),
        ("lockfile", _check_lockfile(raw, lockfile)),
        ("self_protect", self_protect),
        ("hooks", _check_hooks(hooks_path)),
        ("writable", _check_writable([policy_path, lockfile])),
        ("critic", _check_critic(keystore, policy)),
    ]
    for check_id, result in results:
        print(f"{result.status} {check_id}: {result.message}")
    return EXIT_OK if all(r.status == "OK" for _, r in results) else EXIT_ERROR


# --------------------------------------------------------------------------- audit signing


def _cmd_audit_keygen(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    directory = Path(args.out_dir)
    private_path = directory / audit.PRIVATE_KEY_FILE
    public_path = directory / audit.PUBLIC_KEY_FILE
    existing = [path for path in (private_path, public_path) if path.exists()]
    if existing and not args.force:
        _err(f"{existing[0]} already exists (use --force to overwrite)")
        return EXIT_ERROR
    try:
        private_pem, public_pem = audit.generate_keypair()
        directory.mkdir(parents=True, exist_ok=True)
        private_path.unlink(missing_ok=True)
        descriptor = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(private_pem)
        public_path.write_bytes(public_pem)
    except (audit.AuditSigningError, OSError) as exc:
        _err(str(exc) if isinstance(exc, audit.AuditSigningError) else type(exc).__name__)
        return EXIT_ERROR
    print(f"wrote {private_path} (private, mode 0600) and {public_path} (public)")
    print(
        "Set audit.sign: true and audit.key_file in gate.yaml; verify with "
        f"'gate verify-audit audit.jsonl --public-key {public_path}'."
    )
    return EXIT_OK


def _cmd_verify_audit(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    try:
        public_pem = Path(args.public_key).read_bytes()
        verified, failures = audit.verify_audit_file(Path(args.audit_log), public_pem)
    except audit.AuditSigningError as exc:
        _err(str(exc))
        return EXIT_ERROR
    except (OSError, UnicodeDecodeError) as exc:
        _err(f"cannot read input ({type(exc).__name__})")
        return EXIT_ERROR
    for failure in failures:
        print(failure, file=sys.stderr)
    if failures:
        _err(f"FAIL: {len(failures)} line(s) failed verification, {verified} verified")
        return EXIT_ERROR
    print(f"OK: {verified} line(s) verified")
    return EXIT_OK


# --------------------------------------------------------------------------- entry point

_Handler = Callable[[argparse.Namespace, KeyStore | None], int]

#: ``gate --help`` groups (``SPEC.md`` §25.4); every top-level command appears exactly once.
HELP_GROUPS: Final = (
    ("Start", ("demo", "init", "config")),
    ("Daemon", ("up", "down", "status", "reload")),
    ("Policy & Audit", ("lock", "restore", "policy", "audit", "audit-keygen", "verify-audit")),
    ("Inspect", ("check", "explain", "trace")),
)
HELP_FOOTER: Final = (
    "Quickstart: gate demo                       # offline, zero-key tour",
    "            gate init && gate up --shadow   # observe, then `gate lock` and enforce",
)


class _GroupedHelpParser(argparse.ArgumentParser):
    """Root ``gate`` parser whose ``--help`` lists commands in groups (``SPEC.md`` §25.4)."""

    def format_help(self) -> str:
        """Return the usage line, the grouped command list and the quickstart footer."""
        helps: dict[str, str] = {}
        for action in self._actions:
            if isinstance(action, argparse._SubParsersAction):
                for choice in action._choices_actions:
                    helps[choice.dest] = choice.help or ""
        width = max(len(name) for name in helps) + 2
        lines = [self.format_usage().rstrip(), "", str(self.description), ""]
        for heading, names in HELP_GROUPS:
            lines.append(f"{heading}:")
            lines.extend(f"  {name.ljust(width)}{helps[name]}".rstrip() for name in names)
            lines.append("")
        lines.append("Run `gate <command> --help` for a command's options.")
        lines.append("")
        lines.extend(HELP_FOOTER)
        return "\n".join(lines) + "\n"


def _parser() -> argparse.ArgumentParser:
    parser = _GroupedHelpParser(prog="gate", description="gate-daemon command-line tools")
    commands = parser.add_subparsers(
        dest="command", required=True, metavar="<command>", parser_class=argparse.ArgumentParser
    )

    config = commands.add_parser("config", help="Blind Critic provider settings")
    config_commands = config.add_subparsers(dest="config_command", required=True)
    set_cmd = config_commands.add_parser("set", help="choose a provider and store its API key")
    set_cmd.add_argument("--provider", required=True, choices=sorted(providers.PROVIDERS))
    set_cmd.add_argument("--model")
    set_cmd.add_argument("--api-url", type=_api_url)
    set_cmd.add_argument("--api-key", help="prefer the hidden prompt (shell history)")
    set_cmd.set_defaults(handler=_cmd_config_set)
    show_cmd = config_commands.add_parser("show", help="show the effective critic settings")
    show_cmd.set_defaults(handler=_cmd_config_show)

    init = commands.add_parser("init", help="generate gate.yaml and merge GATE's hooks")
    init.add_argument("--dir")
    init.add_argument(
        "--global",
        dest="global_scope",
        action="store_true",
        help="write <config_dir>/gate.yaml and merge ~/.claude/settings.json",
    )
    init.add_argument("--template", choices=TEMPLATES, default=DEFAULT_TEMPLATE)
    init.add_argument("--force", action="store_true", help="overwrite an existing gate.yaml")
    init.add_argument(
        "--hooks-only", action="store_true", help="only merge hooks; leave gate.yaml untouched"
    )
    init.add_argument(
        "--managed",
        action="store_true",
        help="write an enterprise managed-settings.json instead of .claude/settings.json",
    )
    init.add_argument("--signed", action="store_true", help="also run `gate audit enable`")
    init.add_argument("--daemon-url", type=_daemon_url, default=DAEMON_URL)
    init.set_defaults(handler=_cmd_init)

    lock = commands.add_parser("lock", help="write .gate.lock for the policy")
    lock.add_argument("--config")
    lock.set_defaults(handler=_cmd_lock)

    check = commands.add_parser("check", help="read-only security audit")
    check.add_argument("--config")
    check.add_argument("--hooks")
    check.set_defaults(handler=_cmd_check)

    keygen = commands.add_parser(
        "audit-keygen", help="create an Ed25519 key pair for signed audit logs"
    )
    keygen.add_argument("--out-dir", required=True)
    keygen.add_argument("--force", action="store_true")
    keygen.set_defaults(handler=_cmd_audit_keygen)

    verify = commands.add_parser("verify-audit", help="verify a DSSE-signed audit.jsonl")
    verify.add_argument("audit_log")
    verify.add_argument("--public-key", required=True)
    verify.set_defaults(handler=_cmd_verify_audit)

    explain = commands.add_parser("explain", help="offline dry run of a call or scenario")
    explain.add_argument("--policy")
    source = explain.add_mutually_exclusive_group(required=True)
    source.add_argument("--tool")
    source.add_argument("--events", metavar="FILE.jsonl")
    explain.add_argument("--payload", help="tool arguments as a JSON object (--tool only)")
    explain.add_argument("--prompt")
    explain.add_argument("--labels", help="comma-separated declared session labels")
    explain.add_argument("--untrusted-read", action="append", metavar="TEXT")
    explain.add_argument("--json", action="store_true")
    explain.set_defaults(handler=_cmd_explain)

    policy = commands.add_parser("policy", help="inspect the effective policy")
    policy_commands = policy.add_subparsers(dest="policy_command", required=True)
    show_policy = policy_commands.add_parser("show", help="print the effective merged policy")
    show_policy.add_argument("--policy")
    show_policy.add_argument("--format", choices=("yaml", "json"), default="yaml")
    show_policy.set_defaults(handler=_cmd_policy_show)

    audit_cmd = commands.add_parser(
        "audit", help="summarize an audit.jsonl offline; also `audit enable`, `audit pubkey`"
    )
    audit_cmd.add_argument("audit_log")
    audit_cmd.add_argument("--shadow-report", action="store_true")
    audit_cmd.add_argument("--json", action="store_true")
    audit_cmd.set_defaults(handler=_cmd_audit)

    trace = commands.add_parser("trace", help="show the daemon's live decision trace")
    trace.add_argument("--daemon-url", type=_daemon_url, default=DAEMON_URL)
    trace.add_argument("--once", action="store_true")
    trace.add_argument("--limit", type=_trace_limit, default=50)
    trace.add_argument("--json", action="store_true")
    trace.set_defaults(handler=_cmd_trace)

    up = commands.add_parser("up", help="start gate-daemon in the background")
    up.add_argument("--shadow", action="store_true")
    up.add_argument("--host", default="127.0.0.1")
    up.add_argument("--port", type=_port, default=8000)
    up.add_argument("--policy")
    up.add_argument("--wait", type=_seconds, default=15.0, metavar="SECONDS")
    up.add_argument("--install-service", action="store_true")
    up.add_argument("--platform", choices=("linux", "darwin", "windows"))
    up.add_argument("--dry-run", action="store_true")
    up.set_defaults(handler=_cmd_up)

    down = commands.add_parser("down", help="stop the background gate-daemon")
    down.add_argument("--uninstall-service", action="store_true")
    down.add_argument("--platform", choices=("linux", "darwin", "windows"))
    down.add_argument("--dry-run", action="store_true")
    down.set_defaults(handler=_cmd_down)

    status = commands.add_parser("status", help="show whether gate-daemon is running")
    status.add_argument("--json", action="store_true")
    status.add_argument("--policy")
    status.set_defaults(handler=_cmd_status)

    reload = commands.add_parser("reload", help="validate the policy, then restart the daemon")
    reload.add_argument("--wait", type=_seconds, default=15.0, metavar="SECONDS")
    reload.set_defaults(handler=_cmd_reload)

    restore = commands.add_parser("restore", help="restore gate.yaml from its locked snapshot")
    restore.add_argument("--policy")
    restore.set_defaults(handler=_cmd_restore)

    demo = commands.add_parser(
        "demo", help="offline, zero-key walk through Wave 1 with signed receipts"
    )
    demo.add_argument("--json", action="store_true", help="print one JSON object")
    demo.set_defaults(handler=_cmd_demo)
    return parser


def _audit_enable_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gate audit enable", description="one-command signed audit (SPEC.md §22.3)"
    )
    parser.add_argument("--policy")
    return parser


def _audit_pubkey_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="gate audit pubkey",
        description="print the Ed25519 audit verification key (SPEC.md §25.5)",
    )
    parser.add_argument("--policy")
    parser.add_argument("--key-file", help="private key file; overrides the policy")
    return parser


def _port(value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("--port must be an integer") from None
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("--port must be between 1 and 65535")
    return port


def _seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError("must be a number of seconds") from None
    if not 0 < seconds <= 600:
        raise argparse.ArgumentTypeError("must be between 0 and 600 seconds")
    return seconds


def _cmd_init(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_init.cmd_init(args, keystore)


def _cmd_up(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_service.cmd_up(args)


def _cmd_down(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_service.cmd_down(args)


def _cmd_status(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_service.cmd_status(args)


def _cmd_reload(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_service.cmd_reload(args)


def _cmd_restore(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_service.cmd_restore(args)


def _cmd_demo(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    from gate import demo  # imported lazily: the demo builds its own scheduler

    return demo.main(as_json=args.json)


def _trace_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("--limit must be an integer") from None
    if not 1 <= limit <= 200:
        raise argparse.ArgumentTypeError("--limit must be between 1 and 200")
    return limit


def _cmd_explain(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_ops.cmd_explain(args)


def _cmd_policy_show(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_ops.cmd_policy_show(args)


def _cmd_audit(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_ops.cmd_audit(args)


def _cmd_trace(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    return cli_ops.cmd_trace(args, getattr(args, "http_client", None))


def main(
    argv: Sequence[str] | None = None,
    *,
    keystore: KeyStore | None = None,
    http_client: Any = None,
    spawner: Any = None,
    runner: Any = None,
) -> int:
    """Run the ``gate`` CLI.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).
    http_client : Any
        Client for ``gate trace`` and the ``gate up`` / ``reload`` readiness probe
        (duck-typed on ``get``; default ``httpx.Client``).
    spawner : Any
        ``gate.service.Spawner`` for the background daemon (default: detached ``Popen``).
    runner : Any
        ``gate.service.Runner`` for ``systemctl`` / ``launchctl`` (default:
        ``subprocess.run``).

    Returns
    -------
    int
        Exit code: 0 on success, 1 on errors or failed checks, 3 from ``gate status`` when
        stopped. Usage errors raise ``SystemExit(2)`` via ``argparse``.
    """
    arguments = list(argv) if argv is not None else sys.argv[1:]
    if arguments[:2] == ["audit", "enable"]:  # reserved word (SPEC.md §22.3)
        enable = _audit_enable_parser().parse_args(arguments[2:])
        return cli_init.cmd_audit_enable(enable.policy, keystore)
    if arguments[:2] == ["audit", "pubkey"]:  # reserved word (SPEC.md §25.5)
        pubkey = _audit_pubkey_parser().parse_args(arguments[2:])
        return cli_init.cmd_audit_pubkey(pubkey.policy, pubkey.key_file, keystore)
    parser = _parser()
    args = parser.parse_args(arguments)
    if args.command == "config" and args.config_command == "set":
        if args.provider == "custom" and not args.api_url:
            parser.error("--api-url is required for provider 'custom'")
    if args.command == "explain" and args.events is not None and args.payload is not None:
        parser.error("--payload is only valid with --tool")
    if args.command == "init":
        _check_init_combination(parser, args)
    args.http_client = http_client
    args.spawner = spawner
    args.runner = runner
    handler: _Handler = args.handler
    return handler(args, keystore)


def _check_init_combination(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    if args.global_scope and (args.dir or args.managed):
        parser.error("--global cannot be combined with --dir or --managed")
    if args.hooks_only and (args.force or args.signed):
        parser.error("--hooks-only cannot be combined with --force or --signed")
    if args.template == "mcp-gateway" and (args.managed or args.hooks_only):
        parser.error("--template mcp-gateway writes no Claude Code hooks")


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
