"""The only place that touches OpenTelemetry's logs modules (``SPEC.md`` §27.5).

The logs API moved from underscore modules (``opentelemetry._logs``) to public ones
(``opentelemetry.logs``) in ``opentelemetry-python`` 1.46.0, and its record class and
``get_logger`` signature changed along the way. This adapter loads one whole module family, public
first, and hides those differences. Any failure, at start or while emitting, logs one warning and
turns the emitter into a no-op, so an SDK change can never break startup, enforcement or the local
``audit.jsonl``.
"""

from __future__ import annotations

import importlib
import logging
import time
from collections.abc import Callable, Mapping
from typing import Any, Final

__all__ = ["LOG_BODY", "LOGGER_NAME", "SECURITY_BODY", "LogEmitter", "build_log_emitter"]

LOGGER_NAME: Final = "gate-daemon"
LOG_BODY: Final = "gate.decision"
#: Body of control-plane records: human stops and rejected admin requests (``SPEC.md`` §29.6).
SECURITY_BODY: Final = "gate.security"
_LOG: Final = logging.getLogger(__name__)
#: ``(API, SDK, SDK export)`` modules; never mixed across families.
_FAMILIES: Final = (
    ("opentelemetry.logs", "opentelemetry.sdk.logs", "opentelemetry.sdk.logs.export"),
    ("opentelemetry._logs", "opentelemetry.sdk._logs", "opentelemetry.sdk._logs.export"),
)
_OTLP_EXPORTERS: Final = (
    "opentelemetry.exporter.otlp.proto.http.log_exporter",
    "opentelemetry.exporter.otlp.proto.http._log_exporter",
)
_SEVERITY: Final = {"ALLOW": "INFO", "ASK": "WARN", "DENY": "WARN", "ESCALATE": "ERROR"}

Importer = Callable[[str], Any]
_Emit = Callable[[Mapping[str, Any], str, str], Any]


def _load(importer: Importer, name: str) -> Any:
    """Return module ``name`` or ``None``."""
    try:
        return importer(name)
    except ImportError:
        return None


def _load_family(importer: Importer) -> tuple[Any, Any, Any]:
    for names in _FAMILIES:
        modules = []
        for name in names:
            module = _load(importer, name)
            if module is None:
                break
            modules.append(module)
        else:
            return modules[0], modules[1], modules[2]
    raise ImportError("no OpenTelemetry logs modules")


class LogEmitter:
    """Emits decision log records, or nothing once disabled; it never raises.

    Parameters
    ----------
    emit : Callable or None
        ``emit(attributes, severity, body)``; ``None`` for a no-op emitter.
    shutdown : Callable or None
        Flushes and stops a daemon-built provider.
    """

    def __init__(
        self, emit: _Emit | None = None, shutdown: Callable[[], Any] | None = None
    ) -> None:
        self._emit = emit
        self._shutdown = shutdown

    @property
    def enabled(self) -> bool:
        """Whether records are still emitted."""
        return self._emit is not None

    def emit(self, attributes: Mapping[str, Any], *, decision: str) -> None:
        """Emit one metadata-only record; the first failure disables the emitter.

        Parameters
        ----------
        attributes : Mapping[str, Any]
            Record attributes (metadata only; the caller's responsibility).
        decision : str
            Final decision, which sets the severity.
        """
        self._send(attributes, _SEVERITY.get(decision, "WARN"), LOG_BODY)

    def emit_security(self, attributes: Mapping[str, Any], *, severity: str) -> None:
        """Emit one metadata-only control-plane record (``SPEC.md`` §29.6).

        Parameters
        ----------
        attributes : Mapping[str, Any]
            Record attributes (metadata only; the caller's responsibility).
        severity : str
            ``WARN`` or ``ERROR``.
        """
        self._send(attributes, severity, SECURITY_BODY)

    def _send(self, attributes: Mapping[str, Any], severity: str, body: str) -> None:
        emit = self._emit
        if emit is None:
            return
        try:
            emit(attributes, severity, body)
        except Exception as exc:  # an SDK change must never affect a decision
            self._emit = None
            _LOG.warning("telemetry: decision logs disabled (%s)", type(exc).__name__)

    def close(self) -> None:
        """Flush and stop a daemon-built provider; injected providers are left alone."""
        shutdown, self._shutdown = self._shutdown, None
        if shutdown is None:
            return
        self._emit = None
        try:
            shutdown()
        except Exception as exc:
            _LOG.warning("telemetry: log shutdown failed (%s)", type(exc).__name__)


def _record_factory(api: Any, sdk: Any, resource: Any, importer: Importer) -> _Emit:
    """Return ``build(attributes, severity, body) -> record`` for this SDK's record class.

    SDKs that ship their own ``LogRecord`` need it, with a resource and trace ids: up to at
    least 1.35 the API's class is accepted and then fails inside the OTLP exporter's thread.
    """
    severities = api.SeverityNumber
    numbers = {name: getattr(severities, name) for name in ("INFO", "WARN", "ERROR")}
    own = getattr(sdk, "LogRecord", None)
    record_class = own if own is not None else api.LogRecord
    extra: dict[str, Any] = {}
    if own is not None:
        flags = importer("opentelemetry.trace").TraceFlags(0)
        extra = {"resource": resource, "trace_id": 0, "span_id": 0, "trace_flags": flags}

    def build(attributes: Mapping[str, Any], severity: str, body: str) -> Any:
        now = time.time_ns()
        return record_class(
            timestamp=now,
            observed_timestamp=now,
            severity_text=severity,
            severity_number=numbers[severity],
            body=body,
            attributes=dict(attributes),
            **extra,
        )

    return build


def build_log_emitter(
    *,
    logger_provider: Any = None,
    resource_attributes: Mapping[str, Any] | None = None,
    endpoint: str | None = None,
    headers: Mapping[str, str] | None = None,
    importer: Importer | None = None,
) -> LogEmitter:
    """Build the decision log emitter; never raises.

    Parameters
    ----------
    logger_provider : Any
        Injected provider with ``get_logger(name)``; it is never shut down.
    resource_attributes : Mapping[str, Any] or None
        Resource of a daemon-built provider.
    endpoint : str or None
        Complete OTLP/HTTP logs URL; builds a private provider when none is injected.
    headers : Mapping[str, str] or None
        Explicit exporter headers.
    importer : Callable[[str], Any] or None
        ``name -> module``; may return ``None`` or raise ``ImportError`` (default: a lazy
        ``importlib`` import).

    Returns
    -------
    LogEmitter
        A silent no-op without a provider and an endpoint; a no-op after one warning when the
        installed SDK cannot be used.
    """
    if logger_provider is None and endpoint is None:
        return LogEmitter()
    load = importlib.import_module if importer is None else importer
    shutdown: Callable[[], Any] | None = None
    try:
        api, sdk, export = _load_family(load)
        provider = logger_provider
        resource = getattr(provider, "resource", None)
        if provider is None:
            otlp = next((m for m in (_load(load, n) for n in _OTLP_EXPORTERS) if m), None)
            if otlp is None:
                _LOG.warning(
                    "telemetry: the OTLP log exporter is not installed "
                    "(pip install 'gate-daemon[otel-otlp]'); decision logs are not exported"
                )
                return LogEmitter()
            kwargs: dict[str, Any] = {"endpoint": endpoint}
            if headers:
                kwargs["headers"] = dict(headers)
            resource = load("opentelemetry.sdk.resources").Resource(dict(resource_attributes or {}))
            provider = sdk.LoggerProvider(resource=resource, shutdown_on_exit=False)
            shutdown = provider.shutdown
            provider.add_log_record_processor(
                export.BatchLogRecordProcessor(otlp.OTLPLogExporter(**kwargs))
            )
        build = _record_factory(api, sdk, resource, load)
        # One positional argument: the only call shape every supported SDK accepts.
        logger = provider.get_logger(LOGGER_NAME)

        def emit(attributes: Mapping[str, Any], severity: str, body: str) -> None:
            logger.emit(build(attributes, severity, body))

        return LogEmitter(emit, shutdown)
    except Exception as exc:  # ImportError, AttributeError, TypeError ...: SDK drift
        _LOG.warning("telemetry: decision logs unavailable (%s)", type(exc).__name__)
        return LogEmitter(None, shutdown)
