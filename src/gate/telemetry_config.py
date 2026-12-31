"""Operator telemetry target outside the locked policy (``SPEC.md`` §27.1, §27.2).

``<config_dir>/telemetry.json`` says where OpenTelemetry signals go. It is not part of
``gate.yaml`` or ``.gate.lock``, so an operator can repoint telemetry without breaking the Policy
Lock. Standard ``OTEL_*`` variables take precedence. The file only ever names an auth header; its
value comes from ``GATE_TELEMETRY_HEADER_SECRET`` or a keyring entry bound to the endpoint's
origin, and is never written, printed or logged here. This module imports no OpenTelemetry.
"""

from __future__ import annotations

import json
import logging
import os
import re
import socket
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Annotated, Final, Literal, get_args
from urllib.parse import urlsplit

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, ValidationError

from gate import credentials, providers
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.fsutil import atomic_write
from gate.models import Label

__all__ = [
    "DEFAULT_OTLP_ENDPOINT",
    "HEADER_SECRET_ENV",
    "OTLP_PROTOCOL",
    "SIGNALS",
    "TELEMETRY_FILE",
    "ExportRoute",
    "Signal",
    "TelemetryTarget",
    "check_endpoint",
    "check_header_name",
    "default_instance",
    "export_routes",
    "header_keyring_user",
    "is_loopback",
    "load_target",
    "save_target",
    "sdk_disabled",
    "signal_disabled",
    "signal_endpoint",
    "stored_header_secret",
    "target_text",
    "telemetry_path",
]

TELEMETRY_FILE: Final = "telemetry.json"
DEFAULT_OTLP_ENDPOINT: Final = "http://127.0.0.1:4318"
OTLP_PROTOCOL: Final = "http/protobuf"
HEADER_SECRET_ENV: Final = "GATE_TELEMETRY_HEADER_SECRET"  # noqa: S105  # a variable name
Signal = Literal["traces", "metrics", "logs"]
SIGNALS: Final[tuple[Signal, ...]] = get_args(Signal)
_BASE_ENDPOINT_ENV: Final = "OTEL_EXPORTER_OTLP_ENDPOINT"
_BASE_HEADERS_ENV: Final = "OTEL_EXPORTER_OTLP_HEADERS"
_PROTOCOL_ENV: Final = "OTEL_EXPORTER_OTLP_PROTOCOL"
_SDK_DISABLED_ENV: Final = "OTEL_SDK_DISABLED"
_HEADER_NAME: Final = re.compile(r"[A-Za-z][A-Za-z0-9-]{0,63}")
_DEFAULT_PORTS: Final = {"http": 80, "https": 443}
_LOOPBACK: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_LOG: Final = logging.getLogger(__name__)


def check_endpoint(value: str) -> str:
    """Return ``value`` if it is a plain ``http(s)`` base URL without credentials.

    Parameters
    ----------
    value : str
        Candidate endpoint.

    Returns
    -------
    str
        ``value``, unchanged.

    Raises
    ------
    ValueError
        Otherwise; the message never contains ``value``.
    """
    try:
        parts = urlsplit(value)
        host, _ = parts.hostname, parts.port
    except ValueError:
        raise ValueError("the endpoint is not a valid URL") from None
    if parts.scheme not in _DEFAULT_PORTS or not host:
        raise ValueError("the endpoint must be an http:// or https:// URL")
    if "@" in parts.netloc or "?" in value or "#" in value:
        raise ValueError("the endpoint must not contain credentials, a query or a fragment")
    if not value.isprintable() or any(char.isspace() for char in value):
        raise ValueError("the endpoint must not contain whitespace or control characters")
    return value


def check_header_name(value: str) -> str:
    """Return ``value`` if it can be an HTTP header name (letters, digits, ``-``).

    Parameters
    ----------
    value : str
        Candidate header name.

    Returns
    -------
    str
        ``value``, unchanged.

    Raises
    ------
    ValueError
        Otherwise; the message never contains ``value`` (it may be a pasted secret).
    """
    if not _HEADER_NAME.fullmatch(value):
        raise ValueError("expected a header name such as Authorization, never its value")
    return value


class TelemetryTarget(BaseModel):
    """Contents of ``telemetry.json``; it never holds a secret (``SPEC.md`` §27.2).

    Attributes
    ----------
    version : int
        Schema version (``1``).
    enabled : bool
        Whether the daemon exports to this target.
    target : str
        Viewer the endpoint was configured for.
    endpoint : str
        OTLP/HTTP base URL; ``/v1/<signal>`` is appended.
    protocol : str
        ``http/protobuf``.
    instance : str
        ``service.instance.id`` of this daemon.
    header_secret : str or None
        Name of the auth header whose value is read from the environment or the keyring.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True, hide_input_in_errors=True)

    version: Literal[1] = 1
    enabled: bool
    target: Literal["grafana-lgtm", "aspire", "otel-tui", "otel-desktop-viewer", "otlp"]
    endpoint: Annotated[str, Field(max_length=2048), AfterValidator(check_endpoint)]
    protocol: Literal["http/protobuf"] = OTLP_PROTOCOL
    instance: Label
    header_secret: Annotated[str, AfterValidator(check_header_name)] | None = None


def telemetry_path() -> Path:
    """Return ``<config_dir>/telemetry.json``.

    Returns
    -------
    Path
        The location (it may not exist).
    """
    return providers.config_dir(os.environ) / TELEMETRY_FILE


def default_instance() -> str:
    """Return the default ``service.instance.id``: the host name.

    Returns
    -------
    str
        A printable, non-empty name of at most 128 characters.
    """
    name = "".join(char for char in socket.gethostname() if char.isprintable()).strip()
    return name[:128] or "gate-daemon"


def load_target(path: Path | None = None) -> TelemetryTarget | None:
    """Read and validate ``telemetry.json``.

    Parameters
    ----------
    path : Path or None
        File to read (default: ``telemetry_path()``).

    Returns
    -------
    TelemetryTarget or None
        The target, or ``None`` if the file does not exist.

    Raises
    ------
    ValueError
        If the file is unreadable or malformed; the message never echoes a value.
    """
    source = telemetry_path() if path is None else path
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, ValueError) as exc:  # includes JSON and UTF-8 decoding errors
        raise ValueError(f"{source} is unreadable or not JSON ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{source} must contain a JSON object")
    try:
        return TelemetryTarget.model_validate(data)
    except ValidationError as exc:
        known = {str(error["loc"][0]) for error in exc.errors() if error["loc"]}
        fields = ", ".join(sorted(known & TelemetryTarget.model_fields.keys())) or "unknown keys"
        raise ValueError(f"{source} is malformed (check: {fields})") from None


def target_text(target: TelemetryTarget) -> str:
    """Render ``telemetry.json``.

    Parameters
    ----------
    target : TelemetryTarget
        Settings to store.

    Returns
    -------
    str
        The file contents.
    """
    return json.dumps(target.model_dump(mode="json"), indent=2, ensure_ascii=False) + "\n"


def save_target(target: TelemetryTarget, path: Path | None = None) -> Path:
    r"""Write ``telemetry.json`` atomically as UTF-8 with ``\n`` line endings.

    Parameters
    ----------
    target : TelemetryTarget
        Settings to store.
    path : Path or None
        Destination (default: ``telemetry_path()``).

    Returns
    -------
    Path
        The written file.
    """
    destination = telemetry_path() if path is None else path
    atomic_write(destination, target_text(target), mode=0o600)
    return destination


# --------------------------------------------------------------------------- OTEL_* resolution


def _value(environ: Mapping[str, str], name: str) -> str:
    return environ.get(name, "").strip()


def sdk_disabled(environ: Mapping[str, str]) -> bool:
    """Return whether ``OTEL_SDK_DISABLED=true`` turns every signal off.

    Parameters
    ----------
    environ : Mapping[str, str]
        Environment.

    Returns
    -------
    bool
        ``True`` if telemetry must stay off.
    """
    return _value(environ, _SDK_DISABLED_ENV).lower() == "true"


def signal_disabled(signal: Signal, environ: Mapping[str, str]) -> bool:
    """Return whether ``OTEL_<SIGNAL>_EXPORTER=none`` turns one signal's export off.

    Parameters
    ----------
    signal : Signal
        ``traces``, ``metrics`` or ``logs``.
    environ : Mapping[str, str]
        Environment.

    Returns
    -------
    bool
        ``True`` if the daemon must not export this signal.
    """
    return _value(environ, f"OTEL_{signal.upper()}_EXPORTER").lower() == "none"


def _env_endpoint(signal: Signal, environ: Mapping[str, str]) -> str | None:
    exact = _value(environ, f"OTEL_EXPORTER_OTLP_{signal.upper()}_ENDPOINT")
    if exact:
        return exact
    base = _value(environ, _BASE_ENDPOINT_ENV)
    return f"{base.rstrip('/')}/v1/{signal}" if base else None


def signal_endpoint(
    signal: Signal, target: TelemetryTarget | None, environ: Mapping[str, str]
) -> str | None:
    """Return the complete OTLP/HTTP URL of one signal (``SPEC.md`` §27.1).

    Parameters
    ----------
    signal : Signal
        ``traces``, ``metrics`` or ``logs``.
    target : TelemetryTarget or None
        Configured target; ignored unless enabled.
    environ : Mapping[str, str]
        Environment; its ``OTEL_EXPORTER_OTLP_*ENDPOINT`` variables win.

    Returns
    -------
    str or None
        The URL, or ``None`` if the signal has nowhere to go.
    """
    from_env = _env_endpoint(signal, environ)
    if from_env is not None:
        return from_env
    if target is None or not target.enabled:
        return None
    return f"{target.endpoint.rstrip('/')}/v1/{signal}"


# --------------------------------------------------------------------------- header secret


def is_loopback(endpoint: str) -> bool:
    """Return whether ``endpoint`` names this machine.

    Parameters
    ----------
    endpoint : str
        A URL accepted by ``check_endpoint``.

    Returns
    -------
    bool
        ``True`` for ``localhost``, ``127.0.0.1`` and ``::1``.
    """
    return urlsplit(endpoint).hostname in _LOOPBACK


def header_keyring_user(name: str, endpoint: str) -> str:
    """Return the keyring user of a header secret, bound to the endpoint's origin.

    Because the origin is part of the entry's name, editing ``endpoint`` in the unlocked
    ``telemetry.json`` cannot send a stored secret elsewhere.

    Parameters
    ----------
    name : str
        Header name.
    endpoint : str
        OTLP base URL.

    Returns
    -------
    str
        ``telemetry-header:<name>@<scheme>://<host>:<port>``.
    """
    parts = urlsplit(endpoint)
    host = parts.hostname or ""
    if ":" in host:
        host = f"[{host}]"
    port = parts.port or _DEFAULT_PORTS.get(parts.scheme, 0)
    return f"telemetry-header:{name.lower()}@{parts.scheme}://{host}:{port}"


def stored_header_secret(
    target: TelemetryTarget, environ: Mapping[str, str], keystore: KeyStore | None = None
) -> tuple[str | None, Literal["env", "keyring", "none"]]:
    """Look up the target's header value: environment, then the origin-bound keyring entry.

    Parameters
    ----------
    target : TelemetryTarget
        Target whose ``header_secret`` names the header.
    environ : Mapping[str, str]
        Environment.
    keystore : KeyStore or None
        Keyring override (default: ``gate.credentials.default_keystore()``).

    Returns
    -------
    tuple[str or None, str]
        The value (never log it) and where it came from.
    """
    if target.header_secret is None:
        return None, "none"
    from_env = _value(environ, HEADER_SECRET_ENV)
    if from_env:
        return from_env, "env"
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        value = store.get_password(
            credentials.KEYRING_SERVICE, header_keyring_user(target.header_secret, target.endpoint)
        )
    except KeyringUnavailableError:
        return None, "none"
    except Exception as exc:  # a broken backend must not take the daemon down
        _LOG.warning("telemetry: keyring lookup failed (%s)", type(exc).__name__)
        return None, "none"
    return (value.strip(), "keyring") if value and value.strip() else (None, "none")


# --------------------------------------------------------------------------- export plan


@dataclass(frozen=True)
class ExportRoute:
    """Where one signal is exported.

    Attributes
    ----------
    endpoint : str
        Complete URL, signal path included.
    headers : dict[str, str] or None
        Explicit headers (secret; excluded from ``repr``), or ``None`` to let the exporter read
        ``OTEL_EXPORTER_OTLP_*HEADERS`` itself.
    """

    endpoint: str
    headers: dict[str, str] | None = None

    def __repr__(self) -> str:
        """Describe the route without its headers."""
        return f"ExportRoute(headers={'set' if self.headers else 'none'})"

    def exporter_kwargs(self) -> dict[str, object]:
        """Return the keyword arguments of an OTLP exporter.

        Returns
        -------
        dict[str, object]
            ``endpoint`` and, when set, ``headers``.
        """
        kwargs: dict[str, object] = {"endpoint": self.endpoint}
        if self.headers:
            kwargs["headers"] = dict(self.headers)
        return kwargs


def export_routes(
    target: TelemetryTarget | None,
    environ: Mapping[str, str],
    keystore: KeyStore | None = None,
) -> dict[Signal, ExportRoute]:
    """Resolve every exported signal's URL and headers (``SPEC.md`` §27.1, §27.2).

    Parameters
    ----------
    target : TelemetryTarget or None
        Configured target.
    environ : Mapping[str, str]
        Environment.
    keystore : KeyStore or None
        Keyring override.

    Returns
    -------
    dict[Signal, ExportRoute]
        One route per signal to export. The header secret is attached only to URLs that come
        from ``target``, never to one from an ``OTEL_*`` variable.
    """
    if sdk_disabled(environ):
        return {}
    routes: dict[Signal, ExportRoute] = {}
    secret: tuple[str | None, str] | None = None
    for signal in SIGNALS:
        endpoint = signal_endpoint(signal, target, environ)
        if endpoint is None or signal_disabled(signal, environ):
            continue
        env_headers = _value(environ, _BASE_HEADERS_ENV) or _value(
            environ, f"OTEL_EXPORTER_OTLP_{signal.upper()}_HEADERS"
        )
        if (
            target is None
            or target.header_secret is None
            or env_headers
            or _env_endpoint(signal, environ) is not None
        ):
            routes[signal] = ExportRoute(endpoint)
            continue
        if secret is None:
            secret = stored_header_secret(target, environ, keystore)
            if secret[0] is None:
                _LOG.warning(
                    "telemetry: %s names a header secret, but neither %s nor the keyring entry "
                    "for its endpoint is set; nothing is exported there",
                    TELEMETRY_FILE,
                    HEADER_SECRET_ENV,
                )
        if secret[0] is not None:
            routes[signal] = ExportRoute(endpoint, {target.header_secret: secret[0]})
    protocol = _value(environ, _PROTOCOL_ENV)
    if routes and protocol and protocol != OTLP_PROTOCOL:
        _LOG.warning(
            "telemetry: %s is not supported; exporting with %s", _PROTOCOL_ENV, OTLP_PROTOCOL
        )
    return routes
