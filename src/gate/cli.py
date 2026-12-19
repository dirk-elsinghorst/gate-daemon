"""``gate`` command-line interface (``SPEC.md`` §8.6).

Subcommands:

- ``gate config set`` / ``gate config show``: Blind Critic provider settings. Only
  non-secret metadata goes to ``config.json``; API keys go to the OS keyring.
- ``gate init``: starter ``gate.yaml`` (extends ``gate:default``) plus fail-closed
  Claude Code hooks; ``--managed`` writes an enterprise ``managed-settings.json`` instead of
  project hooks (``SPEC.md`` §18.3).
- ``gate lock``: write ``.gate.lock`` and print OS hardening instructions.
- ``gate check``: read-only security audit of a project.
- ``gate audit-keygen``: Ed25519 key pair for signed audit logs (``SPEC.md`` §19.3).
- ``gate verify-audit``: verify every DSSE-signed line of an ``audit.jsonl``.

API keys are never written to disk by this module and never printed.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal
from urllib.parse import urlsplit

import yaml

from gate import audit, credentials, providers
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.main import (
    LOCKFILE_NAME,
    POLICY_DIGEST_ENV,
    lockfile_payload,
    parse_config,
    policy_digest,
    read_lockfile_digest,
)
from gate.units.policy import SecurityPolicy

Status = Literal["OK", "WARN", "FAIL"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
BUILD_DIRS: Final = ("build", "dist", "node_modules", "out", "target")
DAEMON_URL: Final = "http://127.0.0.1:8000"
POLICY_VERSION: Final = "0.3.0"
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


def _atomic_write(path: Path, text: str, mode: int = 0o644) -> None:
    """Write ``text`` to ``path`` atomically (replacing read-only targets too)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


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
    _atomic_write(path, json.dumps(data, indent=2, sort_keys=True) + "\n", mode=0o600)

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


def _starter_policy(directory: Path) -> dict[str, Any]:
    excludes = [f"{name}/**" for name in BUILD_DIRS if (directory / name).is_dir()]
    rules: list[dict[str, Any]] = [
        {
            "id": "rm-needs-approval",
            "decision": "ASK",
            "exclude_target_glob": [*excludes, "/tmp/**"],
            "match": [{"tool": "Bash", "cmd_regex": r"\brm\b"}],
        }
    ]
    if (directory / "migrations").is_dir():
        rules.append(
            {
                "id": "rm-migrations",
                "decision": "DENY",
                "reason": "Migrations are append-only.",
                "match": [
                    {"tool": "Bash", "cmd_regex": r"\brm\b", "target_glob": ["migrations/**"]}
                ],
            }
        )
    return {
        "policy_version": POLICY_VERSION,
        "allow_mode": "passthrough",
        "extends": ["gate:default"],
        "loop_breaker": {"max_denials": 3},
        "security_unit": {"context_mode": "BLIND", "labels": {}, "taggers": [], "rules": rules},
    }


def _hook(path: str) -> dict[str, Any]:
    return {
        "matcher": "*",
        "hooks": [
            {"type": "http", "url": f"{DAEMON_URL}{path}", "timeout": 10, "onFailure": "block"}
        ],
    }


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


def _managed_hook(url: str, timeout: int) -> dict[str, Any]:
    return {
        "matcher": "*",
        "hooks": [{"type": "http", "url": url, "timeout": timeout, "onFailure": "block"}],
    }


def _managed_settings(daemon_url: str) -> dict[str, Any]:
    base = f"{daemon_url}/hook/claude"
    return {
        "allowManagedHooksOnly": True,
        "allowedHttpHookUrls": [f"{base}/*"],
        "env": {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"},
        "hooks": {
            "PreToolUse": [_managed_hook(f"{base}/pre-tool", 10)],
            "PostToolUse": [_managed_hook(f"{base}/post-tool", 5)],
        },
    }


def _starter_hooks() -> dict[str, Any]:
    return {
        "hooks": {
            "PreToolUse": [_hook("/hook/claude/pre-tool")],
            "PostToolUse": [_hook("/hook/claude/post-tool")],
        }
    }


def _cmd_init(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    directory = Path(args.dir) if args.dir else Path.cwd()
    if not directory.is_dir():
        _err(f"{directory} is not a directory")
        return EXIT_ERROR
    policy_path = directory / "gate.yaml"
    hooks_path = directory / (
        "managed-settings.json" if args.managed else str(Path(".claude") / "settings.json")
    )
    existing = [p for p in (policy_path, hooks_path) if p.exists()]
    if existing and not args.force:
        names = ", ".join(str(p) for p in existing)
        _err(f"refusing to overwrite {names} (use --force); nothing was written")
        return EXIT_ERROR

    header = (
        "# gate-daemon policy generated by `gate init` (see SPEC.md §8).\n"
        "# Local rules add to gate:default; they can never weaken it.\n"
    )
    policy_text = header + yaml.safe_dump(
        _starter_policy(directory), sort_keys=False, default_flow_style=False
    )
    parse_config(policy_text.encode("utf-8"), str(policy_path))  # never emit an invalid policy
    _atomic_write(policy_path, policy_text)
    hooks = _managed_settings(args.daemon_url) if args.managed else _starter_hooks()
    _atomic_write(hooks_path, json.dumps(hooks, indent=2) + "\n")
    print(f"Wrote {policy_path} and {hooks_path} (hooks fail closed: onFailure=block).")
    if args.managed:
        print(
            "Deploy managed-settings.json to the OS-wide Claude Code managed-settings location "
            "(it allows only managed hooks, pinned to the daemon URL)."
        )
    print("Next: review gate.yaml, then run `gate lock` and `gate check`.")
    return EXIT_OK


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
        _atomic_write(lockfile, lockfile_payload(raw, policy_path.name))
    except OSError as exc:
        _err(f"could not write {lockfile} ({type(exc).__name__})")
        return EXIT_ERROR
    digest = policy_digest(raw)
    print(f"Wrote {lockfile} (sha256 {digest}).")
    print("Harden the policy at the OS level:")
    print(f"  chmod 444 {policy_path} {lockfile}")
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
        return _Result("WARN", f"writable: {', '.join(writable)}; run `chmod 444` on them")
    return _Result("OK", "policy and lockfile are read-only")


def _check_critic(keystore: KeyStore | None) -> _Result:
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
        ("critic", _check_critic(keystore)),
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


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="gate", description="gate-daemon command-line tools")
    commands = parser.add_subparsers(dest="command", required=True)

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

    init = commands.add_parser("init", help="generate gate.yaml and fail-closed hooks")
    init.add_argument("--dir")
    init.add_argument("--force", action="store_true")
    init.add_argument(
        "--managed",
        action="store_true",
        help="write an enterprise managed-settings.json instead of .claude/settings.json",
    )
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
    return parser


def main(argv: Sequence[str] | None = None, *, keystore: KeyStore | None = None) -> int:
    """Run the ``gate`` CLI.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).

    Returns
    -------
    int
        Exit code: 0 on success, 1 on errors or failed checks. Usage errors raise
        ``SystemExit(2)`` via ``argparse``.
    """
    parser = _parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    if args.command == "config" and args.config_command == "set":
        if args.provider == "custom" and not args.api_url:
            parser.error("--api-url is required for provider 'custom'")
    handler: _Handler = args.handler
    return handler(args, keystore)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
