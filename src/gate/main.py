"""FastAPI application factory and CLI entry point for ``gate-daemon``.

Run with ``python -m gate.main`` or
``uvicorn --factory gate.main:create_app --host 127.0.0.1 --port 8000``.
``GATE_CONFIG`` and ``GATE_AUDIT_PATH`` override the default file locations.
``GATE_POLICY_SHA256`` enables the Policy Lock: if it does not match the
SHA-256 of the policy file, the daemon starts in lockdown and denies every
action (``SPEC.md`` §7.9). Without the variable, a sibling ``.gate.lock`` written
by ``gate lock`` is checked instead (``SPEC.md`` §8.3). The optional ``audit:`` and
``telemetry:`` blocks enable signed audit lines and decision spans (``SPEC.md`` §19); the
optional ``ask_resolver:`` block enables the opt-in two-view ``ASK`` resolver (``SPEC.md`` §26.1);
``GATE_AUDIT_HMAC_KEY`` keys the audit digests and the live trace's session hashes.
``GATE_SHADOW_MODE=1`` (or ``create_app(shadow=True)``) enables operator-only shadow mode
(``SPEC.md`` §21.1); it can never be set from ``gate.yaml``.
In lockdown the policy file is never parsed; only ``GATE_AUDIT_SIGN=1`` and
``GATE_OTEL_ENABLED=1`` (trusted process environment) can then enable signing or spans.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Final

import httpx
import yaml
from fastapi import FastAPI

from gate import __version__
from gate.adapters.authzen import create_authzen_router
from gate.adapters.claude import ALLOW_MODES, AllowMode, create_claude_router
from gate.adapters.ext_authz import create_ext_authz_router
from gate.adapters.gemini import create_gemini_router
from gate.adapters.trace import create_trace_router
from gate.architect import ArchitectConfig
from gate.ask_resolver import AskResolver, AskResolverConfig
from gate.audit import AuditConfig, load_signer, resolve_hmac_key
from gate.presets import resolve_extends
from gate.sanitizer import OutputSanitizer, OutputSanitizerConfig, build_output_sanitizer
from gate.scheduler import AuditSink, Scheduler
from gate.telemetry import TelemetryConfig, build_telemetry
from gate.trace import TraceBuffer
from gate.unit import GateUnit
from gate.units.lockdown import PolicyLockUnit
from gate.units.security import SecurityGateUnit, SecurityPolicy

POLICY_DIGEST_ENV: Final = "GATE_POLICY_SHA256"
AUDIT_SIGN_ENV: Final = "GATE_AUDIT_SIGN"
OTEL_ENABLED_ENV: Final = "GATE_OTEL_ENABLED"
SHADOW_MODE_ENV: Final = "GATE_SHADOW_MODE"
_FORBIDDEN_KEYS: Final = ("shadow", "shadow_mode")
_TRUE_VALUES: Final = frozenset({"1", "true"})
LOCKFILE_NAME: Final = ".gate.lock"
LOCKFILE_VERSION: Final = 1
_DIGEST_RE: Final = re.compile(r"[0-9a-f]{64}")


def load_config(path: Path) -> dict[str, Any]:
    """Load and minimally validate a ``gate.yaml`` policy file.

    Parameters
    ----------
    path : Path
        Policy file location.

    Returns
    -------
    dict[str, Any]
        Parsed policy document.

    Raises
    ------
    ValueError
        If the document or its required sections are malformed.
    """
    return parse_config(path.read_bytes(), str(path))


def parse_config(raw: bytes, source: str = "gate.yaml") -> dict[str, Any]:
    """Parse and minimally validate raw ``gate.yaml`` bytes.

    Parameters
    ----------
    raw : bytes
        File contents (the exact bytes covered by the Policy Lock).
    source : str
        Name used in error messages.

    Returns
    -------
    dict[str, Any]
        Parsed policy document with ``extends`` resolved (``SPEC.md`` §8.2).

    Raises
    ------
    ValueError
        If the document or its required sections are malformed, or it sets ``shadow`` /
        ``shadow_mode`` (shadow mode is operator-only, ``SPEC.md`` §21.1).
    """
    data = yaml.safe_load(raw.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError(f"{source} must contain a YAML mapping")
    for key in _FORBIDDEN_KEYS:
        if key in data:
            raise ValueError(
                f"{source}: '{key}' is not a policy setting; shadow mode is operator-only "
                f"(create_app(shadow=True) or {SHADOW_MODE_ENV}=1)"
            )
    data = resolve_extends(data)
    if not isinstance(data.get("policy_version"), str):
        raise ValueError("policy_version must be a string")
    if not isinstance(data.get("security_unit"), Mapping):
        raise ValueError("security_unit section is required")
    loop_breaker = data.get("loop_breaker", {})
    if not isinstance(loop_breaker, Mapping):
        raise ValueError("loop_breaker must be a mapping")
    max_denials = loop_breaker.get("max_denials", 3)
    if not isinstance(max_denials, int) or isinstance(max_denials, bool) or max_denials < 1:
        raise ValueError("loop_breaker.max_denials must be a positive integer")
    repeated = loop_breaker.get("max_repeated_denials")
    if repeated is not None and (
        not isinstance(repeated, int) or isinstance(repeated, bool) or repeated < 1
    ):
        raise ValueError("loop_breaker.max_repeated_denials must be null or a positive integer")
    if data.get("allow_mode", "passthrough") not in ALLOW_MODES:
        raise ValueError(f"allow_mode must be one of {list(ALLOW_MODES)}")
    ArchitectConfig.from_config(data.get("architect"))
    AskResolverConfig.from_config(data.get("ask_resolver"))
    OutputSanitizerConfig.from_config(data.get("output_sanitizer"))
    AuditConfig.from_config(data.get("audit"))
    TelemetryConfig.from_config(data.get("telemetry"))
    return data


def policy_digest(raw: bytes) -> str:
    """Return the SHA-256 hex digest of the raw policy bytes.

    Parameters
    ----------
    raw : bytes
        Exact policy file contents.

    Returns
    -------
    str
        Lower-case hex digest.
    """
    return hashlib.sha256(raw).hexdigest()


def read_lockfile_digest(path: Path) -> str:
    """Read and validate a ``.gate.lock`` file.

    Parameters
    ----------
    path : Path
        Lockfile location.

    Returns
    -------
    str
        The normalized (stripped, lower-case) 64-hex-digit digest.

    Raises
    ------
    ValueError
        If the file is unreadable, not a JSON object, has the wrong ``version``, or a
        missing/malformed ``sha256``.
    """
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path} is unreadable or not JSON ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    version = data.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version != LOCKFILE_VERSION:
        raise ValueError(f"{path}: unsupported lockfile version")
    digest = data.get("sha256")
    if not isinstance(digest, str) or not _DIGEST_RE.fullmatch(digest.strip().lower()):
        raise ValueError(f"{path}: sha256 must be a 64-hex-digit string")
    return digest.strip().lower()


def lockfile_payload(raw: bytes, policy_name: str) -> str:
    """Render the ``.gate.lock`` contents for a policy.

    Parameters
    ----------
    raw : bytes
        Exact policy file contents.
    policy_name : str
        Policy file name (informational).

    Returns
    -------
    str
        JSON text (``sort_keys``, ``indent=2``, trailing newline).
    """
    data = {"policy": policy_name, "sha256": policy_digest(raw), "version": LOCKFILE_VERSION}
    return json.dumps(data, sort_keys=True, indent=2) + "\n"


def policy_lock_violation(raw: bytes, lockfile: Path | None = None) -> str | None:
    """Check the policy bytes against ``GATE_POLICY_SHA256``, else ``lockfile``.

    Parameters
    ----------
    raw : bytes
        Exact policy file contents.
    lockfile : Path or None
        Sibling ``.gate.lock``; consulted only when the variable is unset and the
        file exists.

    Returns
    -------
    str or None
        A lockdown reason on a mismatch or malformed digest/lockfile, else ``None``.
    """
    actual = policy_digest(raw)
    expected = os.environ.get(POLICY_DIGEST_ENV)
    if expected is not None:
        if expected.strip().lower() == actual:
            return None
        return (
            "GATE Policy Lock: policy file does not match GATE_POLICY_SHA256; "
            "all actions denied until the policy is restored or re-locked."
        )
    if lockfile is None or not lockfile.exists():
        return None
    try:
        locked = read_lockfile_digest(lockfile)
    except ValueError:
        return (
            f"GATE Policy Lock: {LOCKFILE_NAME} is malformed; "
            "all actions denied until it is restored or re-locked."
        )
    if locked == actual:
        return None
    return (
        f"GATE Policy Lock: policy file does not match {LOCKFILE_NAME}; "
        "all actions denied until the policy is restored or re-locked."
    )


def _env_flag(name: str) -> bool:
    return os.environ.get(name, "").strip().lower() in _TRUE_VALUES


def _with_env_overrides(
    audit_config: AuditConfig, telemetry_config: TelemetryConfig
) -> tuple[AuditConfig, TelemetryConfig]:
    """Apply ``GATE_AUDIT_SIGN`` / ``GATE_OTEL_ENABLED``; they only ever turn a feature on."""
    if _env_flag(AUDIT_SIGN_ENV) and not audit_config.sign:
        audit_config = audit_config.model_copy(update={"sign": True})
    if _env_flag(OTEL_ENABLED_ENV) and not telemetry_config.otel_enabled:
        telemetry_config = telemetry_config.model_copy(update={"otel_enabled": True})
    return audit_config, telemetry_config


def create_app(
    *,
    config_path: Path | None = None,
    audit_path: Path | None = None,
    http_client: httpx.AsyncClient | None = None,
    tracer_provider: Any = None,
    shadow: bool = False,
) -> FastAPI:
    """Create the ``gate-daemon`` FastAPI application.

    Parameters
    ----------
    config_path : Path or None
        ``gate.yaml`` location (default: ``$GATE_CONFIG`` or ``./gate.yaml``).
    audit_path : Path or None
        ``audit.jsonl`` location (default: ``$GATE_AUDIT_PATH`` or ``./audit.jsonl``).
    http_client : httpx.AsyncClient or None
        Optional client for Blind Critic calls.
    tracer_provider : Any
        Optional OpenTelemetry tracer provider for decision spans (``SPEC.md`` §19.4);
        used only when ``telemetry.otel_enabled`` is true.
    shadow : bool
        Shadow mode (``SPEC.md`` §21.1); effective as ``shadow or $GATE_SHADOW_MODE``.

    Returns
    -------
    FastAPI
        Application with the Claude Code, AuthZEN, ``extAuthz`` and Gemini CLI adapters
        and the read-only ``/trace`` routes mounted (``app.state.trace``).

    Raises
    ------
    ValueError
        If the policy file is invalid (validated eagerly at startup), or
        ``audit.sign`` is true but signing cannot be set up (``AuditSigningError``,
        fail closed). A Policy Lock mismatch does not raise: the app starts in
        lockdown instead.
    """
    config_path = config_path or Path(os.environ.get("GATE_CONFIG", "gate.yaml"))
    audit_path = audit_path or Path(os.environ.get("GATE_AUDIT_PATH", "audit.jsonl"))
    raw = config_path.read_bytes()

    allow_mode: AllowMode = "passthrough"
    units: list[GateUnit]
    unit_configs: dict[str, Mapping[str, Any]]
    audit_config, telemetry_config = AuditConfig(), TelemetryConfig()
    ask_resolver: AskResolver | None = None
    output_sanitizer: OutputSanitizer | None = None
    max_repeated_denials: int | None = None
    lockdown_reason = policy_lock_violation(raw, config_path.parent / LOCKFILE_NAME)
    if lockdown_reason is not None:
        # The bytes failed the Policy Lock: never parse them, not even for audit/telemetry.
        # Only the trusted process environment can enable signing or spans (SPEC.md §19.5).
        lock = PolicyLockUnit(lockdown_reason)
        units, unit_configs = [lock], {lock.name: {}}
        policy_version, max_denials = lock.policy_version, 3
    else:
        config = parse_config(raw, str(config_path))
        policy_version = config["policy_version"]
        security_config: Mapping[str, Any] = config["security_unit"]
        SecurityPolicy.from_config(security_config)  # fail fast on an invalid policy
        if config.get("allow_mode") == "auto_approve":
            allow_mode = "auto_approve"
        unit = SecurityGateUnit(policy_version=policy_version, http_client=http_client)
        units, unit_configs = [unit], {unit.name: security_config}
        max_denials = config.get("loop_breaker", {}).get("max_denials", 3)
        max_repeated_denials = config.get("loop_breaker", {}).get("max_repeated_denials")
        audit_config = AuditConfig.from_config(config.get("audit"))
        telemetry_config = TelemetryConfig.from_config(config.get("telemetry"))
        resolver_config = AskResolverConfig.from_config(config.get("ask_resolver"))
        if resolver_config.enabled:  # opt-in only, from the locked policy (SPEC.md §26.1)
            ask_resolver = AskResolver(resolver_config, http_client=http_client)
        sanitizer_config = OutputSanitizerConfig.from_config(config.get("output_sanitizer"))
        if sanitizer_config.enabled:  # opt-in only, from the locked policy (SPEC.md §26.7)
            output_sanitizer = build_output_sanitizer(sanitizer_config, http_client=http_client)

    audit_config, telemetry_config = _with_env_overrides(audit_config, telemetry_config)
    signer = load_signer(audit_config)  # raises AuditSigningError: fail closed
    hmac_key = resolve_hmac_key()
    trace = TraceBuffer(hmac_key=hmac_key)
    telemetry = build_telemetry(
        telemetry_config, hmac_key=hmac_key, tracer_provider=tracer_provider
    )
    scheduler = Scheduler(
        units=units,
        unit_configs=unit_configs,
        max_denials=max_denials,
        policy_version=policy_version,
        audit_sink=AuditSink(audit_path, hmac_key=hmac_key, signer=signer),
        telemetry=telemetry,
        shadow=shadow or _env_flag(SHADOW_MODE_ENV),
        trace=trace,
        ask_resolver=ask_resolver,
        max_repeated_denials=max_repeated_denials,
        output_sanitizer=output_sanitizer,
    )

    app = FastAPI(title="gate-daemon", version=__version__)
    app.state.scheduler = scheduler
    app.state.trace = trace
    app.include_router(create_trace_router(trace))
    app.include_router(create_claude_router(scheduler, allow_mode=allow_mode))
    app.include_router(create_authzen_router(scheduler, telemetry=telemetry))
    app.include_router(create_ext_authz_router(scheduler, telemetry=telemetry))
    app.include_router(create_gemini_router(scheduler))
    return app


def main() -> None:
    """Serve ``gate-daemon`` with uvicorn (``GATE_HOST`` / ``GATE_PORT`` override)."""
    import uvicorn

    uvicorn.run(
        "gate.main:create_app",
        factory=True,
        host=os.environ.get("GATE_HOST", "127.0.0.1"),
        port=int(os.environ.get("GATE_PORT", "8000")),
    )


if __name__ == "__main__":
    main()
