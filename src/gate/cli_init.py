"""``gate init``, ``gate audit enable`` and ``gate audit pubkey`` (``SPEC.md`` §22.1-§22.3, §25.5).

``gate init`` writes a starter policy from a template and merges GATE's Claude Code hooks
into ``.claude/settings.json`` without touching anything else in it. ``gate audit enable``
sets up signed, keyed audit logs in one step, and ``gate audit pubkey`` prints the matching
verification key. The only secret this module ever prints is the documented headless
``export GATE_AUDIT_HMAC_KEY=...`` fallback.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import stat
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import yaml

from gate import audit, credentials
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.fsutil import atomic_write
from gate.main import AUDIT_SIGN_ENV, POLICY_DIGEST_ENV, parse_config
from gate.policy_files import config_dir, lock_policy, resolve_policy
from gate.templates import HEADERS, starter_policy, writes_hooks
from gate.units.policy import SecurityPolicy

__all__ = [
    "cmd_audit_enable",
    "cmd_audit_pubkey",
    "cmd_init",
    "gate_hooks",
    "managed_settings",
    "merge_hooks",
]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
HOOK_PATHS: Final = {
    "UserPromptSubmit": "/hook/claude/user-prompt",
    "PreToolUse": "/hook/claude/pre-tool",
    "PostToolUse": "/hook/claude/post-tool",
}
PROMPT_TIMEOUT_S: Final = 5
TOOL_TIMEOUT_S: Final = 10
MANAGED_POST_TIMEOUT_S: Final = 5


class InitError(Exception):
    """A ``gate init`` / ``gate audit enable`` failure; nothing (more) was written."""


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _prompt_entry(url: str) -> dict[str, Any]:
    hook = {"type": "http", "url": f"{url}{HOOK_PATHS['UserPromptSubmit']}"}
    return {"hooks": [{**hook, "timeout": PROMPT_TIMEOUT_S}]}


def _blocking_entry(url: str, event: str, timeout: int) -> dict[str, Any]:
    hook = {"type": "http", "url": f"{url}{HOOK_PATHS[event]}", "timeout": timeout}
    return {"matcher": "*", "hooks": [{**hook, "onFailure": "block"}]}


def gate_hooks(url: str) -> dict[str, list[dict[str, Any]]]:
    """Return the hook entries GATE owns (fail-open prompt hook, fail-closed tool hooks).

    Parameters
    ----------
    url : str
        Daemon base URL.

    Returns
    -------
    dict[str, list[dict[str, Any]]]
        One entry each for ``UserPromptSubmit``, ``PreToolUse`` and ``PostToolUse``.
    """
    return {
        "UserPromptSubmit": [_prompt_entry(url)],
        "PreToolUse": [_blocking_entry(url, "PreToolUse", TOOL_TIMEOUT_S)],
        "PostToolUse": [_blocking_entry(url, "PostToolUse", TOOL_TIMEOUT_S)],
    }


def managed_settings(url: str) -> dict[str, Any]:
    """Return the enterprise ``managed-settings.json`` template (``SPEC.md`` §18.3, §22.1).

    Parameters
    ----------
    url : str
        Daemon base URL.

    Returns
    -------
    dict[str, Any]
        Managed settings allowing only GATE's hooks.
    """
    return {
        "allowManagedHooksOnly": True,
        "allowedHttpHookUrls": [f"{url}/hook/claude/*"],
        "env": {"CLAUDE_CODE_DISABLE_FILE_MENTIONS": "1"},
        "hooks": {
            "UserPromptSubmit": [_prompt_entry(url)],
            "PreToolUse": [_blocking_entry(url, "PreToolUse", TOOL_TIMEOUT_S)],
            "PostToolUse": [_blocking_entry(url, "PostToolUse", MANAGED_POST_TIMEOUT_S)],
        },
    }


def _is_gate_hook(hook: Any) -> bool:
    if not isinstance(hook, Mapping) or hook.get("type") != "http":
        return False
    url = hook.get("url")
    if not isinstance(url, str):
        return False
    try:
        path = urlsplit(url).path
    except ValueError:
        return False
    return path in HOOK_PATHS.values()


def merge_hooks(settings: Mapping[str, Any], url: str) -> dict[str, Any]:
    """Merge GATE's hooks into Claude Code settings, keeping everything else (§22.1).

    Parameters
    ----------
    settings : Mapping[str, Any]
        Existing settings object.
    url : str
        Daemon base URL.

    Returns
    -------
    dict[str, Any]
        New settings: GATE-owned hooks removed wherever they were, one fresh GATE entry
        appended per event, all other keys and entries unchanged and in order.

    Raises
    ------
    InitError
        If ``hooks`` or an event's entry list has the wrong type.
    """
    merged = dict(settings)
    existing = settings.get("hooks", {})
    if not isinstance(existing, Mapping):
        raise InitError("'hooks' in the settings file must be a JSON object")
    hooks: dict[str, Any] = {}
    for event, entries in existing.items():
        if not isinstance(entries, list):
            raise InitError(f"'hooks.{event}' in the settings file must be a JSON array")
        kept: list[Any] = []
        for entry in entries:
            inner = entry.get("hooks") if isinstance(entry, Mapping) else None
            if not isinstance(inner, list):
                kept.append(entry)
                continue
            foreign = [hook for hook in inner if not _is_gate_hook(hook)]
            if len(foreign) == len(inner):
                kept.append(entry)
            elif foreign:
                kept.append({**entry, "hooks": foreign})
        hooks[event] = kept
    for event, entries in gate_hooks(url).items():
        hooks[event] = [*hooks.get(event, []), *entries]
    merged["hooks"] = hooks
    return merged


def _settings_text(path: Path, url: str) -> str:
    settings: Any = {}
    if path.exists():
        try:
            settings = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, UnicodeDecodeError, ValueError) as exc:
            raise InitError(
                f"{path} is not valid JSON ({type(exc).__name__}); nothing was written"
            ) from None
        if not isinstance(settings, dict):
            raise InitError(f"{path} must contain a JSON object; nothing was written")
    return json.dumps(merge_hooks(settings, url), indent=2) + "\n"


def _policy_text(template: str, scan: Path | None, path: Path) -> str:
    text = HEADERS[template] + yaml.safe_dump(
        starter_policy(template, scan), sort_keys=False, default_flow_style=False
    )
    parse_config(text.encode("utf-8"), str(path))  # never emit an invalid policy
    return text


def cmd_init(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    """Run ``gate init`` (``SPEC.md`` §22.1).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments (combinations are validated by the parser).
    keystore : KeyStore or None
        Keyring override for ``--signed``.

    Returns
    -------
    int
        ``0`` on success, ``1`` if nothing could be written.
    """
    template: str = args.template
    if args.global_scope:
        policy_path = config_dir() / "gate.yaml"
        settings_path = Path.home() / ".claude" / "settings.json"
        scan: Path | None = None
    else:
        directory = Path(args.dir) if args.dir else Path.cwd()
        if not directory.is_dir():
            _err(f"{directory} is not a directory")
            return EXIT_ERROR
        policy_path = directory / "gate.yaml"
        name = "managed-settings.json" if args.managed else str(Path(".claude") / "settings.json")
        settings_path = directory / name
        scan = directory

    write_policy = not args.hooks_only
    blocked = [policy_path] if write_policy and policy_path.exists() else []
    if args.managed and settings_path.exists():
        blocked.append(settings_path)
    if blocked and not args.force:
        names = ", ".join(str(p) for p in blocked)
        _err(f"refusing to overwrite {names} (use --force); nothing was written")
        return EXIT_ERROR

    try:
        settings_text: str | None = None
        if args.managed:
            settings_text = json.dumps(managed_settings(args.daemon_url), indent=2) + "\n"
        elif writes_hooks(template):
            settings_text = _settings_text(settings_path, args.daemon_url)
        policy_text = _policy_text(template, scan, policy_path) if write_policy else None
    except InitError as exc:
        _err(str(exc))
        return EXIT_ERROR

    written: list[str] = []
    if policy_text is not None:
        atomic_write(policy_path, policy_text)
        written.append(str(policy_path))
    if settings_text is not None:
        atomic_write(settings_path, settings_text)
        written.append(str(settings_path))
    print(f"Wrote {' and '.join(written)}.")
    if settings_text is not None:
        print("Hooks: UserPromptSubmit fails open; PreToolUse/PostToolUse fail closed.")
    if args.managed:
        print(
            "Deploy managed-settings.json to the OS-wide Claude Code managed-settings location "
            "(it allows only managed hooks, pinned to the daemon URL)."
        )
    if not writes_hooks(template):
        print("No Claude Code hooks written. Point your gateway at:")
        print(f"  POST {args.daemon_url}/ext-authz")
        print(f"  POST {args.daemon_url}/access/v1/evaluation")
    if args.signed:
        code = cmd_audit_enable(str(policy_path), keystore)
        if code != EXIT_OK:
            return code
    elif args.global_scope:
        print(f"Next: review {policy_path}, then run `gate lock --config {policy_path}`")
        print(f"      and start the daemon with GATE_CONFIG={policy_path} (or `gate up`).")
    elif write_policy:
        print("Next: review gate.yaml, then run `gate lock` and `gate check`.")
    return EXIT_OK


# --------------------------------------------------------------------------- audit enable


def _leading_comments(text: str) -> str:
    lines: list[str] = []
    for line in text.splitlines(keepends=True):
        if not line.startswith("#"):
            break
        lines.append(line)
    return "".join(lines)


def _signed_policy_text(raw: bytes, path: Path, key_file: Path) -> str:
    text = raw.decode("utf-8")
    document = yaml.safe_load(text)
    if not isinstance(document, dict):
        raise InitError(f"{path} must contain a YAML mapping")
    block = document.get("audit")
    audit_block = dict(block) if isinstance(block, Mapping) else {}
    audit_block.update({"sign": True, "key_file": str(key_file)})
    document["audit"] = audit_block
    updated = _leading_comments(text) + yaml.safe_dump(
        document, sort_keys=False, default_flow_style=False
    )
    parse_config(updated.encode("utf-8"), str(path))
    return updated


def _write_keypair(private: Path, public: Path) -> None:
    private_pem, public_pem = audit.generate_keypair()
    private.parent.mkdir(parents=True, exist_ok=True)
    descriptor = os.open(private, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(private_pem)
    public.write_bytes(public_pem)


def _ensure_hmac_key(keystore: KeyStore | None) -> str | None:
    """Store a fresh HMAC key unless one exists; return it only if no keyring is usable."""
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        if store.get_password(credentials.KEYRING_SERVICE, audit.HMAC_KEYRING_USER):
            return None
        store.set_password(
            credentials.KEYRING_SERVICE, audit.HMAC_KEYRING_USER, secrets.token_hex(32)
        )
        return None
    except KeyringUnavailableError:
        return secrets.token_hex(32)


def cmd_audit_enable(policy_arg: str | None, keystore: KeyStore | None) -> int:
    """Run ``gate audit enable`` (``SPEC.md`` §22.3).

    Parameters
    ----------
    policy_arg : str or None
        ``--policy`` (resolved as in §22.4).
    keystore : KeyStore or None
        Keyring override.

    Returns
    -------
    int
        ``0`` on success; ``1`` before anything is written on an invalid policy or a
        half-present key pair.
    """
    policy = resolve_policy(policy_arg)
    keys = config_dir() / "keys"
    private, public = keys / audit.PRIVATE_KEY_FILE, keys / audit.PUBLIC_KEY_FILE
    try:
        raw = policy.read_bytes()
        SecurityPolicy.from_config(parse_config(raw, str(policy))["security_unit"])
        updated = _signed_policy_text(raw, policy, private)
    except OSError as exc:
        _err(f"cannot read {policy} ({type(exc).__name__}); nothing was written")
        return EXIT_ERROR
    except (ValueError, TypeError, yaml.YAMLError, InitError) as exc:
        _err(f"refusing to enable signing for an invalid policy: {exc}")
        return EXIT_ERROR
    present = [path.exists() for path in (private, public)]
    if any(present) and not all(present):
        missing = private if not present[0] else public
        _err(f"{missing} is missing but its pair exists; restore it or remove the other file")
        return EXIT_ERROR

    try:
        if not all(present):
            _write_keypair(private, public)
            print(f"wrote {private} (private, mode 0600) and {public} (public)")
        else:
            print(f"reusing the existing key pair in {keys}")
    except (audit.AuditSigningError, OSError) as exc:
        _err(str(exc) if isinstance(exc, audit.AuditSigningError) else type(exc).__name__)
        return EXIT_ERROR

    fallback = _ensure_hmac_key(keystore)
    if fallback is None:
        print(f"audit HMAC key: keyring {credentials.KEYRING_SERVICE}/{audit.HMAC_KEYRING_USER}")
    else:
        _err(
            "no usable OS keyring: export this audit HMAC key in the daemon's environment "
            "(it is shown once and stored nowhere)"
        )
        print(f"export {audit.HMAC_KEY_ENV}={fallback}")

    mode = stat.S_IMODE(policy.stat().st_mode)
    atomic_write(policy, updated, mode)
    digest, lockfile, snapshot = lock_policy(policy, updated.encode("utf-8"))
    print(f"signed audit enabled in {policy}; wrote {lockfile} (sha256 {digest})")
    print(f"snapshot: {snapshot}")
    print(f"verify with: gate verify-audit audit.jsonl --public-key {public}")
    if os.environ.get(POLICY_DIGEST_ENV) is not None:
        print(f"export {POLICY_DIGEST_ENV}={digest}")
    return EXIT_OK


# --------------------------------------------------------------------------- audit pubkey

_TRUE_VALUES: Final = frozenset({"1", "true", "yes", "on"})


def _effective_audit_config(policy: Path) -> audit.AuditConfig:
    """Return ``policy``'s audit block as the daemon applies it (``GATE_AUDIT_SIGN`` on top)."""
    raw = policy.read_bytes()
    try:
        document = parse_config(raw, str(policy))
    except yaml.YAMLError as exc:
        raise ValueError(f"{policy} is not valid YAML ({type(exc).__name__})") from None
    SecurityPolicy.from_config(document["security_unit"])
    config = audit.AuditConfig.from_config(document.get("audit"))
    if os.environ.get(AUDIT_SIGN_ENV, "").strip().lower() in _TRUE_VALUES:
        config = config.model_copy(update={"sign": True})
    return config


def cmd_audit_pubkey(
    policy_arg: str | None, key_file: str | None, keystore: KeyStore | None
) -> int:
    """Run ``gate audit pubkey`` (``SPEC.md`` §25.5); prints no secret.

    Parameters
    ----------
    policy_arg : str or None
        ``--policy`` (resolved as in §22.4); not read when ``key_file`` is given.
    key_file : str or None
        ``--key-file``: an explicit PEM Ed25519 private key file.
    keystore : KeyStore or None
        Keyring override.

    Returns
    -------
    int
        ``0`` once the public key is on ``stdout``; ``1`` (nothing on ``stdout``) if the policy
        is unreadable or invalid, signing is disabled, or no valid key can be loaded.
    """
    if key_file is not None:
        config = audit.AuditConfig()
    else:
        policy = resolve_policy(policy_arg)
        try:
            config = _effective_audit_config(policy)
        except OSError as exc:
            _err(f"cannot read {policy} ({type(exc).__name__})")
            return EXIT_ERROR
        except (ValueError, TypeError) as exc:
            _err(f"invalid policy {policy}: {exc}")
            return EXIT_ERROR
    try:
        public_pem, warning = audit.resolve_public_key(
            config,
            key_file=None if key_file is None else Path(key_file),
            keystore=keystore,
        )
    except audit.AuditSigningError as exc:
        _err(str(exc))
        return EXIT_ERROR
    if warning is not None:
        _err(f"warning: {warning}")
    sys.stdout.write(public_pem.decode("ascii"))
    return EXIT_OK
