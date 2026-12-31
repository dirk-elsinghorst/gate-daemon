"""Read-only snapshot of a gate-daemon installation (``SPEC.md`` §28.3).

``gate setup --inspect --json`` prints it for people and coding agents, and the wizard starts from
it. It writes nothing, opens no socket and holds no secret value: only names, paths, states and
URLs without credentials.
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final
from urllib.parse import urlsplit

import yaml

from gate import audit, credentials, providers
from gate.cli_init import is_gate_hook
from gate.cli_service import live_state, service_file
from gate.cli_types import LOOPBACK_HOSTS, display_url
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.main import AUDIT_SIGN_ENV, LOCKFILE_NAME, POLICY_DIGEST_ENV, parse_config
from gate.models import SystemMetadata
from gate.policy_files import config_dir, lock_status, resolve_policy
from gate.service import PopenSpawner, Spawner
from gate.skill_pack import skill_targets
from gate.telemetry_config import load_target
from gate.templates import TEMPLATES
from gate.units.policy import SecurityPolicy
from gate.units.security import CRITIC_ENABLED_ENV

__all__ = ["env_flag", "host_port", "inspect_setup", "is_read_only"]

_TEMPLATE: Final = re.compile(r"\(template: ([a-z-]+)")
_TRUE_VALUES: Final = frozenset({"1", "true", "yes", "on"})
_BLOCKING_EVENTS: Final = ("PreToolUse", "PostToolUse")
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}


def env_flag(name: str) -> bool:
    """Return whether a boolean ``GATE_*`` variable is on.

    Parameters
    ----------
    name : str
        Variable name.

    Returns
    -------
    bool
        ``True`` for ``1``, ``true``, ``yes`` and ``on``.
    """
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def is_read_only(path: Path) -> bool | None:
    """Return whether nobody may write ``path``; ``None`` if it does not exist.

    Parameters
    ----------
    path : Path
        File to look at.

    Returns
    -------
    bool or None
        On Windows this is the read-only attribute.
    """
    try:
        return not path.stat().st_mode & 0o222
    except OSError:
        return None


def host_port(url: str) -> tuple[str, int]:
    """Return a URL's host and port; every loopback name maps to ``127.0.0.1``.

    Parameters
    ----------
    url : str
        A daemon base URL.

    Returns
    -------
    tuple[str, int]
        Comparable host and port.
    """
    parts = urlsplit(url)
    host = parts.hostname or ""
    port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 0)
    return ("127.0.0.1" if host in LOOPBACK_HOSTS else host), port


def _platform() -> str:
    if sys.platform == "win32":
        return "windows"
    return "darwin" if sys.platform == "darwin" else "linux"


def _turns_self_protect_off(path: Path) -> bool:
    """Return whether an invalid policy asks for ``self_protect: false``.

    Presets reject that setting, so it is a likely reason why the policy is invalid.
    """
    try:
        unit = yaml.safe_load(path.read_bytes())["security_unit"]
        return unit.get("self_protect") is False
    except (OSError, ValueError, TypeError, KeyError, AttributeError, yaml.YAMLError):
        return False


def _load_policy(path: Path) -> tuple[dict[str, Any], dict[str, Any], SecurityPolicy | None]:
    """Return the policy's section of the snapshot, its document and its security unit."""
    section: dict[str, Any] = {
        "path": str(path),
        "exists": path.exists(),
        "valid": None,
        "error": None,
        "read_only": is_read_only(path),
        "template": None,
        "self_protect": None,
        "system": None,
    }
    if not section["exists"]:
        return section, {}, None
    try:
        raw = path.read_bytes()
        config = parse_config(raw, str(path))
        policy = SecurityPolicy.from_config(config["security_unit"])
        system = SystemMetadata.from_config(config.get("system"))
    except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
        # Validation messages may quote the file, so only the kind of failure is reported.
        section.update(valid=False, error=f"{type(exc).__name__}; run `gate check` for details")
        if _turns_self_protect_off(path):
            section["self_protect"] = False
        return section, {}, None
    header = []
    for line in raw.decode("utf-8", "replace").removeprefix("\ufeff").splitlines():
        if not line.startswith("#"):
            break
        header.append(line)
    match = _TEMPLATE.search("\n".join(header))
    section.update(
        valid=True,
        template=match[1] if match is not None and match[1] in TEMPLATES else None,
        self_protect=policy.self_protect,
        system=None if system is None else system.model_dump(exclude_none=True),
    )
    return section, config, policy


def _critic(policy: SecurityPolicy | None, keystore: KeyStore | None) -> dict[str, Any]:
    enabled_by = None
    if policy is not None and policy.critic_enabled:
        enabled_by = "policy"
    elif env_flag(CRITIC_ENABLED_ENV):
        enabled_by = "env"
    section: dict[str, Any] = {
        "enabled": enabled_by is not None,
        "enabled_by": enabled_by,
        "provider": None,
        "model": None,
        "key_source": "none",
        "keyring_available": False,
        "keyring_has_key": False,
        "env_overrides_keyring": False,
    }
    store: KeyStore | None = None
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        store.get_password(credentials.KEYRING_SERVICE, providers.DEFAULT_PROVIDER)
        section["keyring_available"] = True
    except KeyringUnavailableError:
        store = None
    try:
        settings = providers.resolve_critic_settings(
            env=os.environ,
            keystore=store,
            policy_model=None if policy is None else policy.critic_model,
        )
    except ValueError:
        return section
    has_key = False
    if store is not None:
        try:
            has_key = bool(store.get_password(credentials.KEYRING_SERVICE, settings.provider))
        except KeyringUnavailableError:
            section["keyring_available"] = False
    section.update(
        provider=settings.provider,
        model=settings.model,
        key_source=settings.key_source,
        keyring_has_key=has_key,
        env_overrides_keyring=has_key and settings.key_source == "env",
    )
    return section


def _audit(config: Mapping[str, Any], keystore: KeyStore | None) -> dict[str, Any]:
    try:
        block = audit.AuditConfig.from_config(config.get("audit"))
    except ValueError:
        block = audit.AuditConfig()
    signed = block.sign or env_flag(AUDIT_SIGN_ENV)
    present = False
    try:
        effective = block.model_copy(update={"sign": True})
        audit.resolve_public_key(effective, keystore=keystore)
        present = True
    except (audit.AuditSigningError, KeyringUnavailableError, OSError):
        pass
    return {"signed": signed, "key_file": block.key_file, "key_present": present}


def _hooks(path: Path) -> dict[str, Any]:
    section: dict[str, Any] = {"path": str(path), "status": "missing", "daemon_url": None}
    try:
        settings = json.loads(path.read_text(encoding="utf-8"))
        hooks = settings.get("hooks") or {}
        owned = {
            event: [
                hook
                for entry in hooks.get(event) or []
                for hook in entry.get("hooks") or []
                if is_gate_hook(hook)
            ]
            for event in _BLOCKING_EVENTS
        }
    except FileNotFoundError:
        return section
    except (OSError, ValueError, AttributeError, TypeError):
        section["status"] = "invalid"
        return section
    if owned["PreToolUse"]:
        url = display_url(owned["PreToolUse"][0]["url"])
        section["daemon_url"] = url.removesuffix("/hook/claude/pre-tool")
    if all(owned.values()):
        blocking = all(h.get("onFailure") == "block" for hs in owned.values() for h in hs)
        section["status"] = "ok" if blocking else "fail_open"
    return section


def _telemetry() -> dict[str, Any]:
    endpoint = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    section: dict[str, Any] = {
        "state": "not_configured",
        "target": None,
        "endpoint": display_url(endpoint) if endpoint else None,
    }
    try:
        target = load_target()
    except ValueError:
        section["state"] = "invalid"
        return section
    if target is not None:
        section["state"] = "enabled" if target.enabled else "disabled"
        section["target"] = target.target
        section["endpoint"] = section["endpoint"] or target.endpoint
    return section


def _daemon(spawner: Spawner, platform: str) -> dict[str, Any]:
    state = live_state(spawner)
    service = service_file(platform)
    return {
        "running": state is not None,
        "pid": None if state is None else state["pid"],
        "url": None if state is None else state.get("url"),
        "shadow": None if state is None else bool(state.get("shadow")),
        "policy": None if state is None else state.get("policy"),
        "service_installed": service is not None and service.exists(),
    }


def _policy_issues(state: Mapping[str, Any]) -> list[tuple[str, str]]:
    policy, lock = state["policy"], state["lock"]
    if not policy["exists"]:
        return [("policy_missing", f"There is no policy at {policy['path']} yet.")]
    issues = []
    if policy["valid"] is False:
        issues.append(("policy_invalid", f"{policy['path']} is not valid: {policy['error']}."))
    if policy["self_protect"] is False:
        issues.append(("self_protect_off", "self_protect is off: agents may edit the policy."))
    if policy["read_only"] is False:
        issues.append(("policy_writable", f"{policy['path']} is writable; make it read-only."))
    if lock["env_digest"]:
        issues.append(
            (
                "policy_digest_env",
                f"{POLICY_DIGEST_ENV} is set and overrides {LOCKFILE_NAME}; setup will not edit "
                "this policy.",
            )
        )
    advice = "run `gate restore`, or review the policy and run `gate lock`"
    messages = {
        "unlocked": ("lock_missing", "The policy is not locked."),
        "mismatch": ("lock_mismatch", f"The policy does not match its lock; {advice}."),
        "malformed": ("lock_malformed", f"{lock['path']} is malformed; {advice}."),
    }
    if lock["status"] in messages:
        issues.append(messages[lock["status"]])
    return issues


def _critic_issues(state: Mapping[str, Any]) -> list[tuple[str, str]]:
    critic = state["critic"]
    issues = []
    if critic["provider"] is None:
        issues.append(
            ("critic_config_invalid", "The Blind Critic settings are invalid; see `gate check`.")
        )
    elif critic["enabled"] and critic["key_source"] == "none":
        if providers.PROVIDERS[critic["provider"]].requires_key:
            issues.append(
                ("critic_no_key", f"The Blind Critic is on but {critic['provider']} has no key.")
            )
    if critic["env_overrides_keyring"]:
        issues.append(
            ("critic_env_override", "GATE_CRITIC_API_KEY overrides the key in the OS keyring.")
        )
    return issues


def _hook_issues(state: Mapping[str, Any]) -> list[tuple[str, str]]:
    issues = []
    sections = list(state["hooks"].values())
    installed = [s for s in sections if s["status"] in ("ok", "fail_open")]
    for section in sections:
        if section["status"] == "invalid":
            issues.append(("hooks_invalid", f"{section['path']} is not a valid settings file."))
        elif section["status"] == "fail_open":
            issues.append(
                ("hooks_fail_open", f"Hooks in {section['path']} allow calls when GATE is down.")
            )
    managed = Path(state["policy"]["path"]).parent / "managed-settings.json"
    if not installed and state["policy"]["exists"]:
        if state["policy"]["template"] != "mcp-gateway" and not managed.exists():
            issues.append(("hooks_missing", "No Claude Code hooks point at GATE."))
    if len(installed) > 1:
        issues.append(
            ("hooks_duplicate", "Project and global hooks are both installed: calls run twice.")
        )
    daemon = state["daemon"]
    urls = [s["daemon_url"] for s in installed if s["daemon_url"]]
    if daemon["running"] and daemon["url"]:
        if any(host_port(url) != host_port(daemon["url"]) for url in urls):
            issues.append(
                ("hooks_url_mismatch", f"Hooks do not point at the daemon at {daemon['url']}.")
            )
    elif not daemon["service_installed"]:
        if any(host_port(url)[0] == "127.0.0.1" for url in urls):
            issues.append(
                ("daemon_stopped", "Hooks are installed but no daemon runs: calls are blocked.")
            )
    return issues


def _issues(state: Mapping[str, Any]) -> list[dict[str, str]]:
    issues = [*_policy_issues(state), *_critic_issues(state), *_hook_issues(state)]
    daemon = state["daemon"]
    if daemon["running"] and daemon["policy"] != state["policy"]["path"]:
        issues.append(
            ("daemon_other_policy", f"The running daemon serves {daemon['policy']} instead.")
        )
    if state["audit"]["signed"] and not state["audit"]["key_present"]:
        issues.append(("audit_key_missing", "Audit signing is on but no usable key was found."))
    if state["telemetry"]["state"] == "invalid":
        issues.append(("telemetry_invalid", "telemetry.json is malformed and is ignored."))
    issues += [
        ("skill_different", f"The skill in {skill['path']} is not this version's.")
        for skill in state["skills"]
        if skill["status"] == "different"
    ]
    return [{"code": code, "message": message} for code, message in issues]


def inspect_setup(
    *,
    policy: str | None = None,
    keystore: KeyStore | None = None,
    spawner: Spawner | None = None,
) -> dict[str, Any]:
    """Describe the current installation; writes nothing and uses no network.

    Parameters
    ----------
    policy : str or None
        A ``--policy`` argument (resolved as in ``SPEC.md`` §22.4).
    keystore : KeyStore or None
        Keyring override.
    spawner : Spawner or None
        Process seam (only ``alive`` is used).

    Returns
    -------
    dict[str, Any]
        The JSON-serializable snapshot of ``SPEC.md`` §28.3, without any secret value.
    """
    path = resolve_policy(policy)
    platform = _platform()
    section, config, security = _load_policy(path)
    lockfile = path.parent / LOCKFILE_NAME
    # A global policy has no project of its own: the project is the current directory.
    is_global = path == (config_dir() / "gate.yaml").absolute()
    project = Path.cwd() if is_global else path.parent
    state: dict[str, Any] = {
        "version": 1,
        "configured": section["exists"],
        "platform": platform,
        "policy": section,
        "lock": {
            "path": str(lockfile),
            "status": lock_status(path),
            "read_only": is_read_only(lockfile),
            "env_digest": os.environ.get(POLICY_DIGEST_ENV) is not None,
        },
        "critic": _critic(security, keystore),
        "audit": _audit(config, keystore),
        "hooks": {
            "project": _hooks(project / ".claude" / "settings.json"),
            "global": _hooks(Path.home() / ".claude" / "settings.json"),
        },
        "telemetry": _telemetry(),
        "daemon": _daemon(spawner if spawner is not None else PopenSpawner(), platform),
        "skills": [
            {
                "agent": target.agent,
                "path": str(target.path),
                "detected": target.detected,
                "status": target.status,
            }
            for target in skill_targets()
        ],
    }
    state["issues"] = _issues(state)
    return state
