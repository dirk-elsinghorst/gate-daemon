"""Metadata-only OpenTelemetry decision spans, metrics and logs (``SPEC.md`` §19.4, §27).

OpenTelemetry is optional (the ``otel`` extra) and imported lazily. By default, or when it is
not installed, telemetry is a no-op. When enabled, every scheduler decision produces one span
named ``gate.decision`` whose attributes are limited to the decision, rule id, stage, unit,
duration and a keyed hash of the session id. Spans never carry payload values, URLs, commands,
reasons, label descriptions, the raw session id or any key. A failing tracer never changes a
verdict. Gateway adapters wrap evaluation in ``trace_context`` so that a W3C ``traceparent``
makes the span a child of the caller's span (``SPEC.md`` §19.6).

v0.3.4 adds low-cardinality metrics (never a session id, rule id, action or payload value) and one
decision log record per ``audit.jsonl`` line, through ``gate.otel_logs``. Export is OTLP over
``http/protobuf``, to the endpoint of an ``OTEL_*`` variable or of ``telemetry.json``.
"""

from __future__ import annotations

import importlib
import importlib.util
import logging
import os
import threading
import time
from collections.abc import Callable, Iterator, Mapping, Sequence
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from types import MappingProxyType
from typing import Annotated, Any, Final, Protocol, cast
from urllib.parse import unquote

from pydantic import BaseModel, ConfigDict, Field

from gate.audit import hmac_hex
from gate.halt import HUMAN_STOP_RULE, ControlAction
from gate.models import GateEvent, GateVerdict, SystemMetadata
from gate.otel_logs import LogEmitter, build_log_emitter
from gate.scheduler import AuditReceipt, SessionCounts
from gate.telemetry_config import (
    ExportRoute,
    TelemetryTarget,
    default_instance,
    export_routes,
    sdk_disabled,
    signal_disabled,
)

SPAN_NAME: Final = "gate.decision"
TRACER_NAME: Final = "gate-daemon"
#: With SDK exit handling on top, an unreachable collector stays within the 5 s of §27.1.
CLOSE_TIMEOUT_S: Final = 2.0
METRIC_INTERVAL_ENV: Final = "OTEL_METRIC_EXPORT_INTERVAL"
METRIC_INTERVAL_MS: Final = 15_000
#: Wave 1 takes well under 1 ms and Wave 2 seconds; the SDK's default buckets start at 5 ms.
DURATION_BUCKETS_MS: Final = (
    *(0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0, 25.0, 50.0, 100.0, 250.0, 500.0),
    *(1000.0, 2500.0, 5000.0, 10000.0, 30000.0),
)
_LOG: Final = logging.getLogger(__name__)
_PARENT: Final[ContextVar[Any]] = ContextVar("gate_trace_parent", default=None)


class TelemetryConfig(BaseModel):
    """Optional ``telemetry:`` block of ``gate.yaml`` (``SPEC.md`` §19.2).

    Attributes
    ----------
    otel_enabled : bool
        Emit one OpenTelemetry span per decision.
    service_name : str
        ``service.name`` resource attribute of a daemon-created tracer provider.
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    otel_enabled: bool = False
    service_name: Annotated[str, Field(min_length=1)] = "gate-daemon"

    @classmethod
    def from_config(cls, block: Any) -> TelemetryConfig:
        """Validate the ``telemetry:`` block of a parsed ``gate.yaml``.

        Parameters
        ----------
        block : Any
            The block, or ``None`` when absent (all defaults).

        Returns
        -------
        TelemetryConfig
            The validated configuration.

        Raises
        ------
        ValueError
            If the block is not a mapping or has an unknown or mistyped key.
        """
        if block is None:
            return cls()
        if not isinstance(block, Mapping):
            raise ValueError("telemetry must be a mapping")
        return cls.model_validate(dict(block))


class _Span(Protocol):
    def end(self) -> None: ...


class _Tracer(Protocol):
    def start_span(self, name: str, context: Any = None, attributes: Any = None) -> Any: ...


class _TracerProvider(Protocol):
    def get_tracer(self, name: str, *args: Any, **kwargs: Any) -> Any: ...


class DecisionMetrics:
    """Low-cardinality decision and session metrics (``SPEC.md`` §27.4).

    Parameters
    ----------
    meter : Any
        OpenTelemetry ``Meter``.
    observation : Any
        ``opentelemetry.metrics.Observation``.
    """

    def __init__(self, meter: Any, observation: Any) -> None:
        self._observation = observation
        self._sessions: Callable[[], SessionCounts] | None = None
        self._failed = False
        self.up = 1
        self._decisions = meter.create_counter(
            "gate.decisions.total", description="Final decisions"
        )
        self._duration = _duration_histogram(meter)
        meter.create_observable_gauge(
            "gate.daemon.up",
            callbacks=[lambda options: [observation(self.up)]],
            description="1 while the daemon serves",
        )
        for name in ("active", "tainted", "frozen"):
            meter.create_observable_gauge(
                f"gate.sessions.{name}",
                callbacks=[self._session_callback(name)],
                description=f"Sessions currently {name}",
            )

    def _session_callback(self, name: str) -> Callable[[Any], list[Any]]:
        def observe(options: Any) -> list[Any]:
            source = self._sessions
            return [] if source is None else [self._observation(getattr(source(), name))]

        return observe

    def observe_sessions(self, source: Callable[[], SessionCounts]) -> None:
        """Read the session gauges from ``source`` at every collection.

        Parameters
        ----------
        source : Callable[[], SessionCounts]
            Thread-safe snapshot function (``Scheduler.session_counts``).
        """
        self._sessions = source

    def record(self, verdict: GateVerdict, duration_ms: float) -> None:
        """Count one decision; never raises.

        Parameters
        ----------
        verdict : GateVerdict
            Final verdict.
        duration_ms : float
            Wall time of the evaluation.
        """
        if self._failed:
            return
        try:
            common = {"decision": verdict.decision, "stage": verdict.stage}
            counted = {**common, "gate": verdict.gate_name}
            if verdict.ask_resolver is not None:
                counted["ask_resolver_outcome"] = verdict.ask_resolver.outcome
            self._decisions.add(1, counted)
            self._duration.record(float(duration_ms), common)
        except Exception as exc:  # telemetry must never affect a decision
            self._failed = True
            _LOG.warning("telemetry: decision metrics disabled (%s)", type(exc).__name__)


def _duration_histogram(meter: Any) -> Any:
    name, unit = "gate.decision.duration", "ms"
    description = "Wall time of one decision"
    try:
        return meter.create_histogram(
            name,
            unit=unit,
            description=description,
            explicit_bucket_boundaries_advisory=DURATION_BUCKETS_MS,
        )
    except TypeError:  # older API without bucket advice
        return meter.create_histogram(name, unit=unit, description=description)


class DecisionTelemetry:
    """Records metadata-only signals per decision, or nothing when disabled.

    Parameters
    ----------
    tracer : Any or None
        Object with ``start_span(name, attributes=...)``; ``None`` disables telemetry.
    hmac_key : bytes
        Key for ``gate.session_id_hash`` (the audit HMAC key).
    metrics : DecisionMetrics or None
        Decision and session metrics.
    logs : LogEmitter or None
        Decision log records.
    policy_sha256 : str
        Digest of the policy bytes on disk, for log records.
    resource_attributes : Mapping[str, Any] or None
        The daemon's OpenTelemetry resource attributes.
    shutdown : Sequence[Callable[[], Any]]
        Flush / shutdown steps of daemon-built providers, run by ``close``.
    abort : Sequence[Callable[[], Any]]
        Steps that make a stuck export give up, run only if ``close`` hits its deadline.
    """

    def __init__(
        self,
        tracer: _Tracer | None,
        hmac_key: bytes,
        *,
        metrics: DecisionMetrics | None = None,
        logs: LogEmitter | None = None,
        policy_sha256: str = "",
        resource_attributes: Mapping[str, Any] | None = None,
        shutdown: Sequence[Callable[[], Any]] = (),
        abort: Sequence[Callable[[], Any]] = (),
    ) -> None:
        self._tracer = tracer
        self._hmac_key = hmac_key
        self._metrics = metrics
        self._logs = logs if logs is not None else LogEmitter()
        self._policy_sha256 = policy_sha256
        self._resource = MappingProxyType(dict(resource_attributes or {}))
        self._shutdown = tuple(shutdown)
        self._abort = tuple(abort)

    def __repr__(self) -> str:
        """Describe the recorder without its key."""
        return f"DecisionTelemetry(enabled={self.enabled})"

    @property
    def enabled(self) -> bool:
        """Whether any signal is emitted."""
        return self._tracer is not None or self._metrics is not None or self._logs.enabled

    @property
    def resource_attributes(self) -> Mapping[str, Any]:
        """Resource attributes of daemon-built providers (read-only, ``SPEC.md`` §27.3)."""
        return self._resource

    def observe_sessions(self, source: Callable[[], SessionCounts]) -> None:
        """Feed the session gauges from ``source`` (``SPEC.md`` §27.4).

        Parameters
        ----------
        source : Callable[[], SessionCounts]
            Thread-safe snapshot function (``Scheduler.session_counts``).
        """
        if self._metrics is not None:
            self._metrics.observe_sessions(source)

    def start(self) -> None:
        """Report ``gate.daemon.up = 1`` (the app started serving)."""
        if self._metrics is not None:
            self._metrics.up = 1

    def close(self, timeout_s: float = CLOSE_TIMEOUT_S) -> None:
        """Report ``gate.daemon.up = 0``, then flush and stop daemon-built providers.

        Each step runs in its own daemon thread and all share one deadline, because an OTLP
        exporter may keep retrying an unreachable collector for longer than that.

        Parameters
        ----------
        timeout_s : float
            Total time to wait.
        """
        if self._metrics is not None:
            self._metrics.up = 0
        steps, self._shutdown = self._shutdown, ()
        threads = [
            threading.Thread(target=_quietly, args=(step,), name="gate-telemetry", daemon=True)
            for step in steps
        ]
        deadline = time.monotonic() + timeout_s
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(max(0.0, deadline - time.monotonic()))
        if any(thread.is_alive() for thread in threads):
            for step in self._abort:
                _quietly(step)

    def attributes(
        self, event: GateEvent, verdict: GateVerdict, duration_ms: float
    ) -> dict[str, str | float]:
        """Build the span attributes for a decision (metadata only).

        Parameters
        ----------
        event : GateEvent
            Evaluated event (only its session id is used, hashed).
        verdict : GateVerdict
            Final verdict.
        duration_ms : float
            Wall time of the evaluation.

        Returns
        -------
        dict[str, str | float]
            The pinned ``gate.*`` attributes; ``gate.rule_id`` is omitted when ``None``.
        """
        attributes: dict[str, str | float] = {
            "gate.decision": verdict.decision,
            "gate.stage": verdict.stage,
            "gate.unit": verdict.gate_name,
            "gate.duration_ms": float(duration_ms),
            "gate.session_id_hash": hmac_hex(self._hmac_key, event.session_id.encode("utf-8")),
        }
        if verdict.rule_id is not None:
            attributes["gate.rule_id"] = verdict.rule_id
        return attributes

    def record(self, event: GateEvent, verdict: GateVerdict | None, duration_ms: float) -> None:
        """Emit one ``gate.decision`` span and update the metrics; never raises.

        Parameters
        ----------
        event : GateEvent
            Evaluated event.
        verdict : GateVerdict or None
            Final verdict (nothing is recorded without one).
        duration_ms : float
            Wall time of the evaluation.
        """
        if verdict is None:
            return
        if self._metrics is not None:
            self._metrics.record(verdict, duration_ms)
        if self._tracer is None:
            return
        try:
            attributes = self.attributes(event, verdict, duration_ms)
            parent = _PARENT.get()
            if parent is None:
                span = self._tracer.start_span(SPAN_NAME, attributes=attributes)
            else:
                span = self._tracer.start_span(SPAN_NAME, context=parent, attributes=attributes)
            span.end()
        except Exception as exc:  # telemetry must never affect a decision
            _LOG.warning("telemetry: span export failed (%s)", type(exc).__name__)

    def record_receipt(self, event: GateEvent, verdict: GateVerdict, receipt: AuditReceipt) -> None:
        """Emit one metadata-only log record for a written audit line (``SPEC.md`` §27.5).

        Parameters
        ----------
        event : GateEvent
            Evaluated event (only its session id is used, hashed).
        verdict : GateVerdict
            Final verdict.
        receipt : AuditReceipt
            The audit line; only ``seq`` and ``entry_digest`` are used.
        """
        if not self._logs.enabled:
            return
        attributes: dict[str, str | int] = {
            "seq": receipt.seq,
            "entry_digest": receipt.entry_digest,
            "policy_sha256": self._policy_sha256,
            "decision": verdict.decision,
            "stage": verdict.stage,
            "session_id_hash": hmac_hex(self._hmac_key, event.session_id.encode("utf-8")),
        }
        if verdict.rule_id is not None:
            attributes["rule_id"] = verdict.rule_id
        self._logs.emit(attributes, decision=verdict.decision)

    def record_control(
        self, action: ControlAction, session_id: str | None, receipt: AuditReceipt
    ) -> None:
        """Emit one high-severity record for a human stop, resume or unfreeze (§29.6).

        Parameters
        ----------
        action : ControlAction
            What the operator did.
        session_id : str or None
            Affected session (exported hashed); ``None`` for all.
        receipt : AuditReceipt
            The audit line; the operator and the reason stay there.
        """
        attributes: dict[str, str | int] = {
            "event": action,
            "scope": "all" if session_id is None else "session",
            "rule_id": HUMAN_STOP_RULE,
            "policy_sha256": self._policy_sha256,
            "seq": receipt.seq,
            "entry_digest": receipt.entry_digest,
        }
        if session_id is not None:
            attributes["session_id_hash"] = hmac_hex(self._hmac_key, session_id.encode("utf-8"))
        self._logs.emit_security(attributes, severity="ERROR")

    def record_auth_failure(self, route: str) -> None:
        """Emit one record for a rejected admin request (``SPEC.md`` §29.6).

        Parameters
        ----------
        route : str
            Route template, never the requested path.
        """
        attributes = {"event": "admin_auth_failed", "route": route}
        self._logs.emit_security(attributes, severity="WARN")

    def trace_context(self, headers: Mapping[str, str]) -> AbstractContextManager[None]:
        """Parent this task's decision spans on an incoming W3C trace context.

        Parameters
        ----------
        headers : Mapping[str, str]
            Request headers; only ``traceparent`` / ``tracestate`` are read, by the
            OpenTelemetry propagator.

        Returns
        -------
        AbstractContextManager[None]
            A ``nullcontext`` when telemetry is disabled, OpenTelemetry is missing, or the
            headers carry no valid parent; otherwise a scope that sets the parent.
        """
        if self._tracer is None:
            return nullcontext()
        propagate = _import("opentelemetry.propagate")
        trace = _import("opentelemetry.trace")
        if propagate is None or trace is None:
            return nullcontext()
        try:
            carrier = {str(key).lower(): str(value) for key, value in headers.items()}
            context = propagate.extract(carrier)
            if not trace.get_current_span(context).get_span_context().is_valid:
                return nullcontext()
        except Exception as exc:  # a bad header must never affect a decision
            _LOG.warning("telemetry: trace context extraction failed (%s)", type(exc).__name__)
            return nullcontext()
        return _parent_scope(context)


def _quietly(step: Callable[[], Any]) -> None:
    try:
        step()
    except Exception as exc:  # shutting down anyway
        _LOG.warning("telemetry: shutdown failed (%s)", type(exc).__name__)


@contextmanager
def _parent_scope(context: Any) -> Iterator[None]:
    token = _PARENT.set(context)
    try:
        yield
    finally:
        _PARENT.reset(token)


def trace_context(
    telemetry: DecisionTelemetry | None, headers: Mapping[str, str]
) -> AbstractContextManager[None]:
    """Return ``telemetry.trace_context(headers)``, or a ``nullcontext`` without telemetry.

    Parameters
    ----------
    telemetry : DecisionTelemetry or None
        Decision recorder of the app, if any.
    headers : Mapping[str, str]
        Request headers.

    Returns
    -------
    AbstractContextManager[None]
        Scope to wrap around ``Scheduler.evaluate``.
    """
    if telemetry is None:
        return nullcontext()
    return telemetry.trace_context(headers)


def _import(name: str) -> Any:
    try:
        return importlib.import_module(name)
    except ImportError:
        return None


OTLP_ENDPOINT_ENVS: Final = ("OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT")


def otlp_span_processor(
    environ: Mapping[str, str] | None = None,
    *,
    importer: Callable[[str], Any] | None = None,
    endpoint: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> Any:
    """Return an OTLP/HTTP batch span processor when an endpoint is configured (§22.8).

    Parameters
    ----------
    environ : Mapping[str, str] or None
        Environment to read ``OTEL_EXPORTER_OTLP_ENDPOINT`` /
        ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`` from (default: ``os.environ``).
    importer : Callable[[str], Any] or None
        ``name -> module or None`` (default: a lazy ``importlib`` import).
    endpoint : str or None
        Complete traces URL, resolved by the caller (``SPEC.md`` §27.1); overrides ``environ``.
    headers : Mapping[str, str] or None
        Explicit exporter headers, used only with ``endpoint``.

    Returns
    -------
    Any
        ``BatchSpanProcessor(OTLPSpanExporter(...))``, or ``None`` when no endpoint is set or
        the ``otel-otlp`` extra is not installed (logged). The exporter reads the remaining
        standard ``OTEL_*`` variables itself.
    """
    env = os.environ if environ is None else environ
    if endpoint is None and not any(env.get(name, "").strip() for name in OTLP_ENDPOINT_ENVS):
        return None
    load = _import if importer is None else importer
    export = load("opentelemetry.sdk.trace.export")
    otlp = load("opentelemetry.exporter.otlp.proto.http.trace_exporter")
    if export is None or otlp is None:
        _LOG.warning(
            "telemetry: an OTLP endpoint is set but the exporter is not installed "
            "(pip install 'gate-daemon[otel-otlp]'); spans are not exported"
        )
        return None
    if endpoint is None:
        return export.BatchSpanProcessor(otlp.OTLPSpanExporter())
    kwargs = ExportRoute(endpoint, dict(headers) if headers else None).exporter_kwargs()
    return export.BatchSpanProcessor(otlp.OTLPSpanExporter(**kwargs))


def otlp_installed() -> bool:
    """Return whether the OTLP/HTTP exporter (``gate-daemon[otel-otlp]``) is importable.

    Returns
    -------
    bool
        ``True`` if the exporter package is installed.
    """
    try:
        return importlib.util.find_spec("opentelemetry.exporter.otlp.proto.http") is not None
    except (ImportError, ValueError):  # a missing parent package, or no spec
        return False


def build_resource_attributes(
    config: TelemetryConfig,
    *,
    target: TelemetryTarget | None,
    shadow: bool,
    lockdown: bool,
    policy_sha256: str,
    system: SystemMetadata | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, str | bool]:
    """Build the daemon's resource attributes (``SPEC.md`` §27.3).

    Parameters
    ----------
    config : TelemetryConfig
        Validated ``telemetry:`` block.
    target : TelemetryTarget or None
        Contents of ``telemetry.json``.
    shadow : bool
        Whether shadow mode is on.
    lockdown : bool
        Whether the Policy Lock put the daemon in lockdown.
    policy_sha256 : str
        Digest of the policy bytes on disk.
    system : SystemMetadata or None
        Validated ``system:`` block.
    environ : Mapping[str, str] or None
        Environment (default: ``os.environ``). It may set identity attributes, never ``gate.*``.

    Returns
    -------
    dict[str, str | bool]
        Resource attributes.
    """
    env = os.environ if environ is None else environ
    attributes: dict[str, str | bool] = {
        "service.name": config.service_name,
        "service.instance.id": default_instance() if target is None else target.instance,
    }
    for pair in env.get("OTEL_RESOURCE_ATTRIBUTES", "").split(","):
        key, separator, value = pair.partition("=")
        key, value = key.strip(), unquote(value.strip())
        if separator and key and value and not key.startswith("gate."):
            attributes[key] = value
    service_name = env.get("OTEL_SERVICE_NAME", "").strip()
    if service_name:
        attributes["service.name"] = service_name
    attributes["gate.mode"] = "shadow" if shadow else "enforce"
    attributes["gate.lockdown"] = lockdown
    attributes["gate.policy_sha256"] = policy_sha256
    if system is not None:
        for key, value in system.model_dump(exclude_none=True).items():
            attributes[f"gate.system.{key}"] = value
    return attributes


def _provider_resource(resources: Any, attributes: Mapping[str, Any]) -> dict[str, Any]:
    """Add the SDK's own ``telemetry.sdk.*`` attributes, dropping any ``gate.*`` it read."""
    base = resources.Resource.create({}).attributes
    kept = {key: value for key, value in base.items() if not key.startswith("gate.")}
    return {**kept, **attributes}


def _default_provider(
    config: TelemetryConfig,
    route: ExportRoute | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> tuple[_TracerProvider | None, Any]:
    """Return the global provider and the span exporter built for it, if any.

    An SDK provider is installed only when the process has none.
    """
    trace = _import("opentelemetry.trace")
    if trace is None:
        _LOG.warning(
            "telemetry: otel_enabled is true but OpenTelemetry is not installed "
            "(pip install 'gate-daemon[otel]'); spans are disabled"
        )
        return None, None
    provider: _TracerProvider = trace.get_tracer_provider()
    if not isinstance(provider, trace.ProxyTracerProvider | trace.NoOpTracerProvider):
        return provider, None
    sdk_trace = _import("opentelemetry.sdk.trace")
    resources = _import("opentelemetry.sdk.resources")
    if sdk_trace is None or resources is None:
        _LOG.warning("telemetry: opentelemetry-sdk is not installed; spans are disabled")
        return None, None
    named = {"service.name": config.service_name} if attributes is None else attributes
    sdk_provider = sdk_trace.TracerProvider(
        resource=resources.Resource(_provider_resource(resources, named))
    )
    exporter: Any = None
    if route is not None:
        processor = otlp_span_processor(endpoint=route.endpoint, headers=route.headers)
        if processor is not None:
            sdk_provider.add_span_processor(processor)
            exporter = getattr(processor, "span_exporter", None)
    trace.set_tracer_provider(sdk_provider)
    result: _TracerProvider = trace.get_tracer_provider()
    return result, exporter


def _meter_provider(route: ExportRoute, attributes: Mapping[str, Any]) -> Any:
    """Build a private meter provider exporting to ``route``, or ``None`` (logged)."""
    sdk = _import("opentelemetry.sdk.metrics")
    export = _import("opentelemetry.sdk.metrics.export")
    resources = _import("opentelemetry.sdk.resources")
    otlp = _import("opentelemetry.exporter.otlp.proto.http.metric_exporter")
    if sdk is None or export is None or resources is None or otlp is None:
        _LOG.warning(
            "telemetry: the OTLP metric exporter is not installed "
            "(pip install 'gate-daemon[otel-otlp]'); metrics are not exported"
        )
        return None
    interval = None if os.environ.get(METRIC_INTERVAL_ENV, "").strip() else METRIC_INTERVAL_MS
    reader = export.PeriodicExportingMetricReader(
        otlp.OTLPMetricExporter(**route.exporter_kwargs()), export_interval_millis=interval
    )
    return sdk.MeterProvider(
        metric_readers=[reader],
        resource=resources.Resource(_provider_resource(resources, attributes)),
        shutdown_on_exit=False,
    )


def _build_metrics(
    provider: Any, route: ExportRoute | None, attributes: Mapping[str, Any]
) -> tuple[DecisionMetrics | None, Callable[[], Any] | None]:
    """Return the metrics recorder and the shutdown of a daemon-built provider."""
    shutdown: Callable[[], Any] | None = None
    try:
        if provider is None:
            if route is None:
                return None, None
            provider = _meter_provider(route, attributes)
            if provider is None:
                return None, None
            shutdown = provider.shutdown
        api = _import("opentelemetry.metrics")
        return DecisionMetrics(provider.get_meter(TRACER_NAME), api.Observation), shutdown
    except Exception as exc:  # telemetry must never prevent startup
        _LOG.warning("telemetry: metrics unavailable (%s)", type(exc).__name__)
        return None, shutdown


def _build_logs(
    provider: Any, route: ExportRoute | None, attributes: Mapping[str, Any]
) -> LogEmitter:
    if provider is not None:
        return build_log_emitter(logger_provider=provider)
    if route is None:
        return LogEmitter()
    resources = _import("opentelemetry.sdk.resources")
    if resources is not None:
        attributes = _provider_resource(resources, attributes)
    return build_log_emitter(
        resource_attributes=attributes, endpoint=route.endpoint, headers=route.headers
    )


def _build_tracer(
    config: TelemetryConfig, route: ExportRoute | None, attributes: Mapping[str, Any] | None
) -> tuple[Any, list[Callable[[], Any]], list[Callable[[], Any]]]:
    """Return the process-global provider's tracer, with its flush and abort steps.

    The provider outlives the app, so it is only flushed. Its exporter is stopped if it is still
    retrying at the deadline; otherwise the SDK's exit hook would wait for those retries.
    """
    try:
        provider, exporter = _default_provider(config, route, attributes)
        if provider is None:
            return None, [], []
        tracer = provider.get_tracer(TRACER_NAME)
        if exporter is None:
            return tracer, [], []
        flush: Callable[[], Any] = cast(Any, provider).force_flush
        return tracer, [flush], [exporter.shutdown]
    except Exception as exc:  # telemetry must never prevent startup
        _LOG.warning("telemetry: spans unavailable (%s)", type(exc).__name__)
        return None, [], []


def build_telemetry(
    config: TelemetryConfig,
    *,
    hmac_key: bytes,
    tracer_provider: Any = None,
    meter_provider: Any = None,
    logger_provider: Any = None,
    target: TelemetryTarget | None = None,
    resource_attributes: Mapping[str, Any] | None = None,
    policy_sha256: str = "",
) -> DecisionTelemetry:
    """Build the decision recorder for ``config``.

    Parameters
    ----------
    config : TelemetryConfig
        Validated ``telemetry:`` block.
    hmac_key : bytes
        Audit HMAC key, used for ``gate.session_id_hash``.
    tracer_provider : Any
        Injected provider with ``get_tracer(name)`` (e.g. an SDK ``TracerProvider`` or a
        stub); by default the global OpenTelemetry provider is used.
    meter_provider : Any
        Injected provider with ``get_meter(name)``.
    logger_provider : Any
        Injected provider with ``get_logger(name)``. If any provider is injected, only the
        injected signals are emitted and nothing is built from the environment or ``target``.
    target : TelemetryTarget or None
        Contents of ``telemetry.json``; an enabled target also turns telemetry on.
    resource_attributes : Mapping[str, Any] or None
        Attributes from ``build_resource_attributes``.
    policy_sha256 : str
        Digest of the policy bytes on disk, for decision logs.

    Returns
    -------
    DecisionTelemetry
        Disabled when nothing turns telemetry on or OpenTelemetry is unavailable.
    """
    attributes = dict(resource_attributes or {})
    if not (config.otel_enabled or (target is not None and target.enabled)):
        return DecisionTelemetry(None, hmac_key, resource_attributes=attributes)
    tracer: Any = None
    routes: dict[Any, ExportRoute] = {}
    shutdown: list[Callable[[], Any]] = []
    abort: list[Callable[[], Any]] = []
    if any(p is not None for p in (tracer_provider, meter_provider, logger_provider)):
        if tracer_provider is not None:
            tracer = tracer_provider.get_tracer(TRACER_NAME)
    elif sdk_disabled(os.environ):
        return DecisionTelemetry(None, hmac_key, resource_attributes=attributes)
    else:
        routes = export_routes(target, os.environ)
        if not signal_disabled("traces", os.environ):
            tracer, shutdown, abort = _build_tracer(
                config, routes.get("traces"), attributes or None
            )
    metrics, stop_metrics = _build_metrics(meter_provider, routes.get("metrics"), attributes)
    if stop_metrics is not None:
        shutdown.append(stop_metrics)
    logs = _build_logs(logger_provider, routes.get("logs"), attributes)
    shutdown.append(logs.close)
    return DecisionTelemetry(
        tracer,
        hmac_key,
        metrics=metrics,
        logs=logs,
        policy_sha256=policy_sha256,
        resource_attributes=attributes,
        shutdown=shutdown,
        abort=abort,
    )
