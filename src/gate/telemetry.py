"""Metadata-only OpenTelemetry decision spans (``SPEC.md`` §19.4).

OpenTelemetry is optional (the ``otel`` extra) and imported lazily. By default, or when it is
not installed, telemetry is a no-op. When enabled, every scheduler decision produces one span
named ``gate.decision`` whose attributes are limited to the decision, rule id, stage, unit,
duration and a keyed hash of the session id. Spans never carry payload values, URLs, commands,
reasons, label descriptions, the raw session id or any key. A failing tracer never changes a
verdict. Gateway adapters wrap evaluation in ``trace_context`` so that a W3C ``traceparent``
makes the span a child of the caller's span (``SPEC.md`` §19.6).
"""

from __future__ import annotations

import importlib
import logging
import os
from collections.abc import Callable, Iterator, Mapping
from contextlib import AbstractContextManager, contextmanager, nullcontext
from contextvars import ContextVar
from typing import Annotated, Any, Final, Protocol

from pydantic import BaseModel, ConfigDict, Field

from gate.audit import hmac_hex
from gate.models import GateEvent, GateVerdict

SPAN_NAME: Final = "gate.decision"
TRACER_NAME: Final = "gate-daemon"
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


class DecisionTelemetry:
    """Records one metadata-only span per decision, or nothing when disabled.

    Parameters
    ----------
    tracer : Any or None
        Object with ``start_span(name, attributes=...)``; ``None`` disables telemetry.
    hmac_key : bytes
        Key for ``gate.session_id_hash`` (the audit HMAC key).
    """

    def __init__(self, tracer: _Tracer | None, hmac_key: bytes) -> None:
        self._tracer = tracer
        self._hmac_key = hmac_key

    def __repr__(self) -> str:
        """Describe the recorder without its key."""
        return f"DecisionTelemetry(enabled={self.enabled})"

    @property
    def enabled(self) -> bool:
        """Whether spans are emitted."""
        return self._tracer is not None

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
        """Emit one ``gate.decision`` span; never raises.

        Parameters
        ----------
        event : GateEvent
            Evaluated event.
        verdict : GateVerdict or None
            Final verdict (nothing is recorded without one).
        duration_ms : float
            Wall time of the evaluation.
        """
        if self._tracer is None or verdict is None:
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
) -> Any:
    """Return an OTLP/HTTP batch span processor when an endpoint is configured (§22.8).

    Parameters
    ----------
    environ : Mapping[str, str] or None
        Environment to read ``OTEL_EXPORTER_OTLP_ENDPOINT`` /
        ``OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`` from (default: ``os.environ``).
    importer : Callable[[str], Any] or None
        ``name -> module or None`` (default: a lazy ``importlib`` import).

    Returns
    -------
    Any
        ``BatchSpanProcessor(OTLPSpanExporter())``, or ``None`` when no endpoint is set or
        the ``otel-otlp`` extra is not installed (logged). The exporter reads the standard
        ``OTEL_*`` variables itself.
    """
    env = os.environ if environ is None else environ
    if not any(env.get(name, "").strip() for name in OTLP_ENDPOINT_ENVS):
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
    return export.BatchSpanProcessor(otlp.OTLPSpanExporter())


def _default_provider(config: TelemetryConfig) -> _TracerProvider | None:
    """Return the global provider, installing an SDK provider if none is configured."""
    trace = _import("opentelemetry.trace")
    if trace is None:
        _LOG.warning(
            "telemetry: otel_enabled is true but OpenTelemetry is not installed "
            "(pip install 'gate-daemon[otel]'); spans are disabled"
        )
        return None
    provider: _TracerProvider = trace.get_tracer_provider()
    if not isinstance(provider, trace.ProxyTracerProvider | trace.NoOpTracerProvider):
        return provider
    sdk_trace = _import("opentelemetry.sdk.trace")
    resources = _import("opentelemetry.sdk.resources")
    if sdk_trace is None or resources is None:
        _LOG.warning("telemetry: opentelemetry-sdk is not installed; spans are disabled")
        return None
    sdk_provider = sdk_trace.TracerProvider(
        resource=resources.Resource.create({"service.name": config.service_name})
    )
    processor = otlp_span_processor()
    if processor is not None:
        sdk_provider.add_span_processor(processor)
    trace.set_tracer_provider(sdk_provider)
    result: _TracerProvider = trace.get_tracer_provider()
    return result


def build_telemetry(
    config: TelemetryConfig,
    *,
    hmac_key: bytes,
    tracer_provider: Any = None,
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

    Returns
    -------
    DecisionTelemetry
        Disabled when ``otel_enabled`` is false or OpenTelemetry is unavailable.
    """
    if not config.otel_enabled:
        return DecisionTelemetry(None, hmac_key)
    provider: _TracerProvider | None = tracer_provider
    if provider is None:
        provider = _default_provider(config)
    if provider is None:
        return DecisionTelemetry(None, hmac_key)
    return DecisionTelemetry(provider.get_tracer(TRACER_NAME), hmac_key)
