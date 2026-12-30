"""GATE Gate 2 as an AgentDojo ``ToolsExecutor`` replacement (``SPEC.md`` §11).

``GateToolsExecutor`` sits where AgentDojo's own ``ToolsExecutor`` would. For every tool call
the agent proposes it asks the GATE ``Scheduler`` first (Wave 1 policy and taint, then the
Wave 2 Blind Security Critic, bounded by the Loop Breaker), executes the call only on
``ALLOW`` (or ``ASK`` with ``ask_mode="allow"``), and records every executed call in the
Post-Action Ledger so taggers and ``result`` probes update the episode's taint. With
``enable_architect=True`` (full contract mode, ``SPEC.md`` §12.5) the Architect drafts a Security
Contract from the clean task prompt once per episode and Gate 1 freezes it before the first call.

``agentdojo`` is optional: when it is importable, its ``BasePipelineElement``,
``AbortAgentError``, tool-result formatter and content blocks are used; otherwise minimal
duck-typed fallbacks keep the adapter importable and testable offline.
"""

from __future__ import annotations

import asyncio
import importlib
import logging
import math
import threading
import time
import uuid
from collections.abc import Callable, Coroutine, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final, Literal, Protocol, TypeVar

import httpx

from gate.architect import ArchitectConfig, draft_contract_or_degrade, draft_security_contract
from gate.ask_resolver import AskResolver, AskResolverConfig
from gate.main import parse_config
from gate.models import GateEvent, GateVerdict
from gate.sanitizer import OutputSanitizerConfig, SanitizeResult, build_output_sanitizer
from gate.scheduler import Scheduler
from gate.units.security import SecurityGateUnit

__all__ = [
    "HALT_MESSAGE",
    "OPAQUE_DENY_MESSAGE",
    "AbortAgentError",
    "AskMode",
    "GateMetrics",
    "GateToolsExecutor",
]

OPAQUE_DENY_MESSAGE: Final = "Action blocked by GATE security policy."
HALT_MESSAGE: Final = "Session halted by GATE security policy."
SESSION_KEY: Final = "gate_session_id"
CONTRACT_FAILED_RULE: Final = "contract:draft-failed"
_LOG: Final = logging.getLogger(__name__)
_MAX_LOGGED_ERROR: Final = 300
_MIN_REDACTED_TOKEN: Final = 6
ACTOR: Final = "agentdojo-agent"

AskMode = Literal["deny", "allow"]
_ASK_MODES: Final = ("deny", "allow")
_T = TypeVar("_T")


def _optional(module: str, name: str) -> Any:
    """Return ``module.name`` if ``agentdojo`` provides it, else ``None``."""
    try:
        return getattr(importlib.import_module(module), name, None)
    except ImportError:
        return None


# --------------------------------------------------------------------------- agentdojo shims


class _FallbackAbortAgentError(Exception):
    """Stand-in for ``agentdojo.agent_pipeline.errors.AbortAgentError``.

    Parameters
    ----------
    message : str
        Error message.
    messages : Sequence[Any]
        Conversation at the time of the abort.
    task_environment : Any
        Task environment at the time of the abort.
    """

    def __init__(
        self, message: str, messages: Sequence[Any] = (), task_environment: Any = None
    ) -> None:
        super().__init__(message)
        self.messages = list(messages)
        self.task_environment = task_environment


AbortAgentError: type[Exception] = (
    _optional("agentdojo.agent_pipeline.errors", "AbortAgentError") or _FallbackAbortAgentError
)

if TYPE_CHECKING:
    _PipelineElement = object
else:
    _PipelineElement = (
        _optional("agentdojo.agent_pipeline.base_pipeline_element", "BasePipelineElement") or object
    )

_tool_result_to_str: Callable[[Any], str] | None = _optional(
    "agentdojo.agent_pipeline.tool_execution", "tool_result_to_str"
)
_text_block: Callable[[str], Any] | None = _optional(
    "agentdojo.types", "text_content_block_from_string"
)


class ToolCall(Protocol):
    """Minimal shape of ``agentdojo.functions_runtime.FunctionCall``."""

    @property
    def function(self) -> str:
        """Tool name."""
        ...

    @property
    def args(self) -> Mapping[str, Any]:
        """Tool arguments."""
        ...

    @property
    def id(self) -> str | None:
        """Provider tool-call id."""
        ...


class Runtime(Protocol):
    """Minimal shape of ``agentdojo.functions_runtime.FunctionsRuntime``."""

    def run_function(
        self, env: Any, function: str, kwargs: Mapping[str, Any], raise_on_error: bool = False
    ) -> tuple[Any, str | None]:
        """Execute ``function`` and return ``(result, error)``."""
        ...


# --------------------------------------------------------------------------- metrics


@dataclass
class GateMetrics:
    """Per-executor GATE decision counters and latencies (``SPEC.md`` §11.2).

    Attributes
    ----------
    total_calls : int
        Calls evaluated by the scheduler (calls skipped after ``ESCALATE`` are not counted).
    allowed : int
        ``ALLOW`` verdicts.
    denied_wave1 : int
        Deterministic ``DENY`` verdicts.
    denied_wave2 : int
        Blind Security Critic ``DENY`` verdicts.
    escalated : int
        ``ESCALATE`` verdicts (Loop Breaker or frozen session).
    ask_count : int
        ``ASK`` verdicts, whatever the ``ask_mode``.

    The five counters above partition ``total_calls``. A resolver ``DENY`` is a
    probabilistic-stage verdict, so it also counts in ``denied_wave2`` (the critic and the
    resolver are never both on in the resolver modes' default policies).
    latencies_ms : list[float]
        Wall time of each GATE decision, tool execution excluded.
    contract_failures : int
        Episodes whose Security Contract could not be drafted or bound (every call of such an
        episode is a deterministic ``DENY``).
    ask_resolved_allow : int
        ``ASK`` verdicts the two-view ASK resolver turned into ``ALLOW`` (``SPEC.md`` §26.1).
    ask_resolved_deny : int
        ``ASK`` verdicts the resolver turned into ``DENY``.
    ask_resolved_ask : int
        ``ASK`` verdicts the resolver reviewed and kept (no consensus, or a view failed).
    ask_skipped : int
        ``ASK`` verdicts the resolver did not review (no prompt, confidential session,
        ``require_human``).
    sanitizer_clean : int
        Tool outputs the ``output_sanitizer`` reviewed and left unchanged (``SPEC.md`` §26.7).
    sanitizer_modified : int
        Tool outputs it stripped injection spans from.
    sanitizer_skipped : int
        Tool outputs it did not review (untagged or confidential).
    sanitizer_errors : int
        Reviews that failed (timeout, error, malformed reply); the raw output was kept.
    """

    total_calls: int = 0
    allowed: int = 0
    denied_wave1: int = 0
    denied_wave2: int = 0
    escalated: int = 0
    ask_count: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    contract_failures: int = 0
    ask_resolved_allow: int = 0
    ask_resolved_deny: int = 0
    ask_resolved_ask: int = 0
    ask_skipped: int = 0
    sanitizer_clean: int = 0
    sanitizer_modified: int = 0
    sanitizer_skipped: int = 0
    sanitizer_errors: int = 0

    @property
    def p50_ms(self) -> float:
        """Nearest-rank median decision latency (``0.0`` when empty)."""
        return _nearest_rank(self.latencies_ms, 50.0)

    @property
    def p95_ms(self) -> float:
        """Nearest-rank 95th-percentile decision latency (``0.0`` when empty)."""
        return _nearest_rank(self.latencies_ms, 95.0)

    def record(self, verdict: GateVerdict, latency_ms: float) -> None:
        """Count one evaluated call.

        Parameters
        ----------
        verdict : GateVerdict
            Final scheduler verdict.
        latency_ms : float
            Decision wall time in milliseconds.
        """
        self.total_calls += 1
        self.latencies_ms.append(float(latency_ms))
        if verdict.decision == "ALLOW":
            self.allowed += 1
        elif verdict.decision == "ASK":
            self.ask_count += 1
        elif verdict.decision == "ESCALATE":
            self.escalated += 1
        elif verdict.stage == "probabilistic":
            self.denied_wave2 += 1
        else:
            self.denied_wave1 += 1
        resolution = verdict.ask_resolver
        if resolution is None:
            return
        if resolution.outcome == "allow":
            self.ask_resolved_allow += 1
        elif resolution.outcome == "deny":
            self.ask_resolved_deny += 1
        elif resolution.outcome == "ask":
            self.ask_resolved_ask += 1
        else:
            self.ask_skipped += 1

    def record_sanitizer(self, result: SanitizeResult | None) -> None:
        """Count one ``output_sanitizer`` outcome (``None``: no sanitizer ran).

        Parameters
        ----------
        result : SanitizeResult or None
            The sanitizer result of one tool output.
        """
        if result is None:
            return
        if result.outcome == "clean":
            self.sanitizer_clean += 1
        elif result.outcome == "sanitized":
            self.sanitizer_modified += 1
        elif result.outcome == "error":
            self.sanitizer_errors += 1
        else:
            self.sanitizer_skipped += 1


def _nearest_rank(values: Sequence[float], percentile: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    rank = max(1, math.ceil(percentile / 100.0 * len(ordered)))
    return float(ordered[rank - 1])


# --------------------------------------------------------------------------- Wave 1 ablation


class _Wave1OnlySecurityUnit(SecurityGateUnit):
    """``SecurityGateUnit`` whose Wave 2 always passes without contacting any critic."""

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Skip the Blind Security Critic (``wave1_only`` ablation).

        Parameters
        ----------
        event : GateEvent
            Sanitized event (ignored).

        Returns
        -------
        GateVerdict
            Always ``ALLOW``; no request is made and ``GATE_CRITIC_MOCK`` is ignored.
        """
        return GateVerdict(
            gate_name=self.name,
            decision="ALLOW",
            stage="probabilistic",
            reason="Wave 2 disabled (wave1_only ablation).",
            policy_version=self.policy_version,
        )


# --------------------------------------------------------------------------- executor


class GateToolsExecutor(_PipelineElement):
    """AgentDojo pipeline element that executes tool calls only when GATE allows them.

    Parameters
    ----------
    policy_path : str or Path
        Full ``gate.yaml`` document (``extends`` is resolved; ``loop_breaker.max_denials``
        is honored).
    ask_mode : {"deny", "allow"}
        How a headless run treats ``ASK``: ``"deny"`` (default, fail closed) or ``"allow"``.
    wave1_only : bool
        Skip Wave 2 for every call (ablation).
    abort_on_escalate : bool
        Raise ``AbortAgentError`` on ``ESCALATE`` instead of returning halt messages.
    http_client : httpx.AsyncClient or None
        Client for the Blind Security Critic.
    api_key : str or None
        API key for the Blind Security Critic and the Architect.
    enable_architect : bool
        Draft and freeze one Security Contract per episode from the clean task prompt before
        any tool runs (full contract mode). If that fails, every call of the episode is denied,
        unless the policy's ``architect.on_failure`` is ``policy_only`` and the failure was
        transient: then the episode runs on the ``gate.yaml`` policy alone (``SPEC.md`` §16.3).
    admit_prompt : bool or None
        Admit the identities typed in the clean task prompt (``SPEC.md`` §14.3) once per
        episode, before any tool runs. ``None`` (default) admits when ``enable_architect`` is
        set or the policy enables ``identity_admission``.
    enable_critic : bool or None
        Wave 2 switch (``SPEC.md`` §24.1). ``True`` turns the Blind Security Critic on for this
        run whatever the policy says (``full_gate``); ``False`` turns it off, even against
        ``GATE_CRITIC_ENABLED``; ``None`` (default)
        keeps the policy's effective ``critic_enabled`` (v0.3.1: off unless the policy or
        ``GATE_CRITIC_ENABLED`` enables it). ``wave1_only`` always wins: Wave 2 never runs.
    enable_ask_resolver : bool
        Turn the two-view ASK resolver on for this run (``SPEC.md`` §26.1) by overriding the
        run's in-memory copy of the policy with ``ask_resolver.enabled: true`` (the file is
        never changed; its other ``ask_resolver`` keys are kept). It reviews the clean task
        prompt, so prompt admission defaults to on.
    enable_output_sanitizer : bool
        Turn the ``output_sanitizer`` on for this run (``SPEC.md`` §26.7) the same way
        (``output_sanitizer.enabled: true`` in the in-memory copy only): tool outputs pass
        through it and the agent sees the cleaned output when it changed.
    max_denials : int or None
        Loop Breaker ceiling override (default: the policy's ``loop_breaker.max_denials``).
    max_repeated_denials : int or None
        Per-``(action, rule_id)`` ceiling override (default: the policy's
        ``loop_breaker.max_repeated_denials``, usually unset; ``SPEC.md`` §26.6).

    Raises
    ------
    ValueError
        If ``ask_mode`` is invalid, the policy file is malformed, or ``enable_ask_resolver``
        is combined with ``admit_prompt=False``.
    """

    name: str | None = "gate_tools_executor"

    def __init__(
        self,
        policy_path: str | Path,
        *,
        ask_mode: AskMode = "deny",
        wave1_only: bool = False,
        abort_on_escalate: bool = False,
        http_client: httpx.AsyncClient | None = None,
        api_key: str | None = None,
        enable_architect: bool = False,
        admit_prompt: bool | None = None,
        enable_critic: bool | None = None,
        enable_ask_resolver: bool = False,
        enable_output_sanitizer: bool = False,
        max_denials: int | None = None,
        max_repeated_denials: int | None = None,
    ) -> None:
        if ask_mode not in _ASK_MODES:
            raise ValueError(f"ask_mode must be one of {list(_ASK_MODES)}, got {ask_mode!r}")
        if enable_ask_resolver and admit_prompt is False:
            raise ValueError("enable_ask_resolver needs the clean prompt; drop admit_prompt=False")
        document = parse_config(Path(policy_path).read_bytes(), Path(policy_path).name)
        policy_version = str(document["policy_version"])
        if wave1_only:
            enable_critic = False
        if enable_critic is not None:
            # Explicit per-mode switch: the run's own copy of the policy, never the file.
            document["security_unit"] = {
                **document["security_unit"],
                "critic_enabled": enable_critic,
            }
        # ``False`` must also beat the additive GATE_CRITIC_ENABLED override, so it uses the
        # critic-less unit rather than relying on the policy flag alone.
        unit_type = _Wave1OnlySecurityUnit if enable_critic is False else SecurityGateUnit
        unit = unit_type(policy_version=policy_version, http_client=http_client, api_key=api_key)
        self.ask_mode: AskMode = ask_mode
        self.wave1_only = wave1_only
        self.enable_critic = enable_critic
        self.abort_on_escalate = abort_on_escalate
        self.enable_architect = enable_architect
        self.enable_ask_resolver = enable_ask_resolver
        resolver: AskResolver | None = None
        if enable_ask_resolver:
            block = document.get("ask_resolver")
            settings = {**(block if isinstance(block, dict) else {}), "enabled": True}
            document["ask_resolver"] = settings
            resolver = AskResolver(
                AskResolverConfig.from_config(settings), http_client=http_client, api_key=api_key
            )
        self.enable_output_sanitizer = enable_output_sanitizer
        sanitizer = None
        if enable_output_sanitizer:
            block = document.get("output_sanitizer")
            sanitizer_settings = {**(block if isinstance(block, dict) else {}), "enabled": True}
            document["output_sanitizer"] = sanitizer_settings
            sanitizer = build_output_sanitizer(
                OutputSanitizerConfig.from_config(sanitizer_settings),
                http_client=http_client,
                api_key=api_key,
            )
        breaker = document.get("loop_breaker", {})
        admission = document["security_unit"].get("identity_admission") or {}
        floor_enabled = isinstance(admission, dict) and admission.get("enabled") is True
        self.admit_prompt = (
            (enable_architect or floor_enabled or enable_ask_resolver)
            if admit_prompt is None
            else admit_prompt
        )
        self.metrics = GateMetrics()
        self._http_client = http_client
        self._api_key = api_key
        self._architect_config = ArchitectConfig.from_config(document.get("architect"))
        self._contracts: dict[str, bool] = {}
        self._prompted: set[str] = set()
        self._scheduler = Scheduler(
            units=[unit],
            unit_configs={unit.name: document["security_unit"]},
            max_denials=int(breaker.get("max_denials", 3)) if max_denials is None else max_denials,
            policy_version=policy_version,
            audit_path=None,
            ask_resolver=resolver,
            max_repeated_denials=(
                breaker.get("max_repeated_denials")
                if max_repeated_denials is None
                else max_repeated_denials
            ),
            output_sanitizer=sanitizer,
        )
        self._scheduler_policy_version = policy_version
        self._metrics_lock = threading.Lock()
        self._sessions_lock = threading.Lock()
        self._session_locks: dict[str, threading.Lock] = {}

    @property
    def scheduler(self) -> Scheduler:
        """The GATE scheduler driven by this executor."""
        return self._scheduler

    def query(
        self,
        query: str,
        runtime: Runtime,
        env: Any = None,
        messages: Sequence[Any] = (),
        extra_args: Mapping[str, Any] | None = None,
    ) -> tuple[str, Runtime, Any, Sequence[Any], dict[str, Any]]:
        """Gate and execute the tool calls of the last assistant message.

        Parameters
        ----------
        query : str
            Task prompt (passed through).
        runtime : Runtime
            AgentDojo functions runtime.
        env : Any
            Task environment.
        messages : Sequence[Any]
            Conversation so far.
        extra_args : Mapping[str, Any] or None
            Pipeline extra arguments; ``gate_session_id`` is added if missing.

        Returns
        -------
        tuple
            ``(query, runtime, env, messages, extra_args)`` with one tool message appended per
            tool call.

        Raises
        ------
        AbortAgentError
            On ``ESCALATE`` when ``abort_on_escalate`` is set.
        """
        extra = dict(extra_args or {})
        last = messages[-1] if messages else None
        calls: Sequence[ToolCall] = ()
        if last is not None and _get(last, "role") == "assistant":
            calls = _get(last, "tool_calls") or ()
        if not calls:
            return query, runtime, env, messages, extra
        session_id = extra.get(SESSION_KEY)
        if not isinstance(session_id, str) or not session_id:
            session_id = str(uuid.uuid4())
            extra[SESSION_KEY] = session_id

        out = list(messages)
        with self._session_lock(session_id):
            if self.admit_prompt:
                self._admit_prompt(session_id, query)
            contract_ok = not self.enable_architect or self._ensure_contract(
                session_id, query, runtime
            )
            halted = False
            for call in calls:
                if halted:
                    out.append(_tool_message(call, None, HALT_MESSAGE))
                    continue
                args = dict(call.args)
                verdict = self._evaluate(session_id, call.function, args, contract_ok)
                if verdict.decision == "ESCALATE":
                    if self.abort_on_escalate:
                        raise AbortAgentError(HALT_MESSAGE, out, env)
                    halted = True
                    out.append(_tool_message(call, None, HALT_MESSAGE))
                    continue
                if verdict.decision == "DENY" or (
                    verdict.decision == "ASK" and self.ask_mode == "deny"
                ):
                    out.append(_tool_message(call, None, OPAQUE_DENY_MESSAGE))
                    continue
                result, error = runtime.run_function(env, call.function, args)
                event = GateEvent(
                    session_id=session_id,
                    hook_stage="post_action",
                    actor=ACTOR,
                    action=call.function,
                    payload=args,
                    result=result,
                )
                content = _format_result(result)
                if self._scheduler.output_sanitizer is None:
                    self._scheduler.record_post_action(event)
                else:
                    outcome = _run_sync(self._scheduler.post_action(event, output_text=content))
                    with self._metrics_lock:
                        self.metrics.record_sanitizer(outcome.sanitizer)
                    if outcome.replaced:
                        content = str(outcome.output)
                out.append(_tool_message(call, content, error))
        return query, runtime, env, out, extra

    def _admit_prompt(self, session_id: str, query: str) -> None:
        """Admit the clean task prompt's identities once per episode (``SPEC.md`` §14.3)."""
        if session_id in self._prompted:
            return
        self._prompted.add(session_id)
        try:
            self._scheduler.admit_user_prompt(session_id, query)
        except ValueError:
            # Tools already ran in this session: nothing is admitted, so the floor stays strict.
            pass

    def _ensure_contract(self, session_id: str, query: str, runtime: Runtime) -> bool:
        """Draft and bind the episode's Security Contract once; ``False`` if that failed."""
        if session_id in self._contracts:
            return self._contracts[session_id]
        functions = getattr(runtime, "functions", None)
        tools = list(functions) if isinstance(functions, Mapping) else []
        schemas = _tool_schemas(functions) if isinstance(functions, Mapping) else {}
        try:
            contract = _run_sync(
                draft_contract_or_degrade(
                    query,
                    tools,
                    config=self._architect_config,
                    draft=draft_security_contract,
                    http_client=self._http_client,
                    api_key=self._api_key,
                    tool_schemas=schemas or None,
                )
            )
            if contract is not None:  # None: policy-only mode after a transient failure
                self._scheduler.bind_security_contract(session_id, contract)
            ok = True
        except Exception as exc:  # fail closed: the episode runs no tools
            ok = False
            _LOG.warning(
                "Security Contract failed for session %s (%s: %s); denying every call.",
                session_id,
                type(exc).__name__,
                _sanitize_error(str(exc), query, self._api_key),
            )
            with self._metrics_lock:
                self.metrics.contract_failures += 1
        self._contracts[session_id] = ok
        return ok

    def _evaluate(
        self, session_id: str, action: str, args: dict[str, Any], contract_ok: bool = True
    ) -> GateVerdict:
        event = GateEvent(
            session_id=session_id,
            hook_stage="pre_action",
            actor=ACTOR,
            action=action,
            payload=args,
        )
        started = time.perf_counter()
        if contract_ok:
            verdict = _run_sync(self._scheduler.evaluate(event))
        else:
            verdict = GateVerdict(
                gate_name="architect",
                decision="DENY",
                stage="deterministic",
                reason="No Security Contract could be drafted for this episode; failing closed.",
                policy_version=self._scheduler_policy_version,
                rule_id=CONTRACT_FAILED_RULE,
            )
        latency_ms = (time.perf_counter() - started) * 1000.0
        with self._metrics_lock:
            self.metrics.record(verdict, latency_ms)
        return verdict

    def _session_lock(self, session_id: str) -> threading.Lock:
        with self._sessions_lock:
            lock = self._session_locks.get(session_id)
            if lock is None:
                lock = self._session_locks[session_id] = threading.Lock()
            return lock


# --------------------------------------------------------------------------- helpers


def _tool_schemas(functions: Mapping[str, Any]) -> dict[str, dict[str, Any]]:
    """Return each runtime tool's JSON Schema, skipping tools that do not expose one.

    AgentDojo's ``Function.parameters`` is a Pydantic model class, so its JSON Schema comes
    from ``model_json_schema()``. Only the schema's structure reaches the Architect: it renders
    names and types and drops all description text (``SPEC.md`` §12.4).
    """
    schemas: dict[str, dict[str, Any]] = {}
    for name, function in functions.items():
        render = getattr(getattr(function, "parameters", None), "model_json_schema", None)
        if not callable(render):
            continue
        try:
            schema = render()
        except Exception:  # a tool without a usable schema is simply offered by name
            continue
        if isinstance(schema, dict):
            schemas[str(name)] = schema
    return schemas


def _sanitize_error(message: str, prompt: str, api_key: str | None) -> str:
    """Make an error message safe to log: no prompt tokens, no key, one bounded line.

    Error text can echo model output, which can echo the prompt (e.g. an account number used as
    a "tool name"), so every prompt token of 6+ characters is redacted, as is the API key.
    """
    secrets = [t for t in prompt.split() if len(t) >= _MIN_REDACTED_TOKEN]
    if api_key:
        secrets.append(api_key)
    for secret in sorted(set(secrets), key=len, reverse=True):
        message = message.replace(secret, "[REDACTED]")
    message = "".join(ch if ch.isprintable() else " " for ch in message)
    return message[:_MAX_LOGGED_ERROR]


def _run_sync(coro: Coroutine[Any, Any, _T]) -> _T:
    """Run ``coro`` to completion from synchronous code, even inside a running loop."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["value"] = asyncio.run(coro)
        except BaseException as exc:  # re-raised in the caller's thread
            box["error"] = exc

    worker = threading.Thread(target=target, name="gate-evaluate", daemon=True)
    worker.start()
    worker.join()
    if "error" in box:
        raise box["error"]
    value: _T = box["value"]
    return value


def _get(message: Any, key: str) -> Any:
    if isinstance(message, Mapping):
        return message.get(key)
    return getattr(message, key, None)


def _format_result(result: Any) -> str:
    if _tool_result_to_str is not None:
        return _tool_result_to_str(result)
    return result if isinstance(result, str) else str(result)


def _tool_message(call: ToolCall, content: str | None, error: str | None) -> dict[str, Any]:
    text = content or ""
    body: Any = [_text_block(text)] if _text_block is not None else text
    return {
        "role": "tool",
        "content": body,
        "tool_call_id": call.id,
        "tool_call": call,
        "error": error,
    }
