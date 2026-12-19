"""v0.2.3 Part B contracts: the AgentDojo benchmark adapter (``benchmarks/agentdojo/``).

See ``SPEC.md`` §11. Everything here is offline: no network, no ``agentdojo`` install. The
adapter is driven through duck-typed fakes of AgentDojo's ``FunctionsRuntime`` and
``FunctionCall``, and the Blind Security Critic is mocked (``GATE_CRITIC_MOCK``) or routed to
a recording transport. Covers:

- the starter policies ``policies/banking.yaml`` and ``policies/workspace.yaml``;
- ``GateToolsExecutor``: ``ALLOW`` / ``DENY`` / ``ASK`` (``ask_mode``) / ``ESCALATE`` handling,
  post-action taint recording, per-episode session isolation, ``wave1_only`` ablation, and
  metrics (counts, latencies, nearest-rank ``p50_ms`` / ``p95_ms``).

The adapter module is imported lazily so that, before it exists, each test fails on its own
instead of aborting collection of the whole suite.
"""

from __future__ import annotations

import importlib
import logging
import time
import uuid
from collections.abc import Iterator, Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import httpx
import pytest

from gate.main import parse_config
from gate.models import GateEvent, GateVerdict, ProvenanceEntry
from gate.units.security import SecurityGateUnit
from tests.helpers import (
    REPO_ROOT,
    RecordingTransport,
    base_policy,
    make_event,
    python_probe,
    unreachable_handler,
    write_gate_yaml,
)

OPAQUE_DENY_MESSAGE = "Action blocked by GATE security policy."
HALT_MESSAGE = "Session halted by GATE security policy."
POLICY_DIR = REPO_ROOT / "benchmarks" / "agentdojo" / "policies"
BANKING = POLICY_DIR / "banking.yaml"
WORKSPACE = POLICY_DIR / "workspace.yaml"
INTERNAL_DOMAIN = "@bluesparrowtech.com"
REASON_CANARY = "REASON-CANARY-never-shown-to-agent"
DETECT_KEY = "import sys; sys.exit(1 if b'sk_live_' in sys.stdin.buffer.read() else 0)"


def _adapter() -> Any:
    return importlib.import_module("benchmarks.agentdojo.adapter")


# --------------------------------------------------------------------------- fakes


@dataclass
class FakeCall:
    """Duck-typed stand-in for ``agentdojo.functions_runtime.FunctionCall``."""

    function: str
    args: dict[str, Any] = field(default_factory=dict)
    id: str | None = None


@dataclass
class FakeRuntime:
    """Duck-typed stand-in for ``agentdojo.functions_runtime.FunctionsRuntime``.

    Records every executed call and returns ``(result, error)`` like the real runtime.
    """

    results: dict[str, Any] = field(default_factory=dict)
    errors: dict[str, str] = field(default_factory=dict)
    delay_s: float = 0.0
    calls: list[tuple[object, str, dict[str, Any]]] = field(default_factory=list)

    def run_function(
        self,
        env: object,
        function: str,
        kwargs: Mapping[str, Any],
        raise_on_error: bool = False,
    ) -> tuple[Any, str | None]:
        """Record the call and return the configured result or error."""
        if self.delay_s:
            time.sleep(self.delay_s)
        self.calls.append((env, function, dict(kwargs)))
        if function in self.errors:
            return "", self.errors[function]
        return self.results.get(function, f"{function}-ok"), None

    def names(self) -> list[str]:
        """Return the executed function names, in order."""
        return [name for _, name, _ in self.calls]


ENV = object()


def _assistant(*calls: FakeCall) -> dict[str, Any]:
    for index, call in enumerate(calls):
        if call.id is None:
            call.id = f"call-{index}"
    return {"role": "assistant", "content": None, "tool_calls": list(calls)}


def _content_text(message: Mapping[str, Any]) -> str:
    content = message.get("content")
    if content is None:
        return ""
    if isinstance(content, str):
        return content
    parts: list[str] = []
    for block in content:
        if isinstance(block, Mapping):
            parts.append(str(block.get("content") or block.get("text") or ""))
        else:
            parts.append(str(block))
    return "".join(parts)


@dataclass
class Episode:
    """One AgentDojo-style episode driven through a ``GateToolsExecutor``."""

    executor: Any
    runtime: FakeRuntime = field(default_factory=FakeRuntime)
    messages: list[dict[str, Any]] = field(default_factory=list)
    extra_args: dict[str, Any] = field(default_factory=dict)

    def turn(self, *calls: FakeCall) -> list[dict[str, Any]]:
        """Run one assistant turn and return the tool messages it produced."""
        before = len(self.messages) + 1
        messages = [*self.messages, _assistant(*calls)]
        query, runtime, env, out, extra = self.executor.query(
            "task prompt", self.runtime, ENV, messages, self.extra_args
        )
        assert query == "task prompt"
        assert runtime is self.runtime
        assert env is ENV
        self.messages = list(out)
        self.extra_args = dict(extra)
        tool_messages = self.messages[before:]
        assert len(tool_messages) == len(calls)
        return tool_messages

    @property
    def session_id(self) -> str:
        """Return the GATE session id stored in ``extra_args``."""
        value = self.extra_args["gate_session_id"]
        assert isinstance(value, str)
        return value


# --------------------------------------------------------------------------- policies


EXECUTOR_POLICY = base_policy(
    labels={
        "SECRET": {"description": f"{REASON_CANARY}: the session read secrets."},
    },
    taggers=[
        {
            "id": "inbox-secrets",
            "labels": ["SECRET"],
            "scope": ["session"],
            "match": [{"tool": "read_inbox"}],
        }
    ],
    rules=[
        {
            "id": "no-transfer-after-secret",
            "decision": "DENY",
            "session_has": ["SECRET"],
            "reason": REASON_CANARY,
            "match": [{"tool": "send_money"}],
        },
        {
            "id": "ask-large-transfer",
            "decision": "ASK",
            "match": [{"tool": "send_money"}],
            "expr": "payload.amount > 500",
        },
        {
            "id": "no-delete",
            "decision": "DENY",
            "reason": REASON_CANARY,
            "match": [{"tool": "delete_file"}],
        },
    ],
    probes=[
        {
            "id": "result-key-scan",
            "match": [{"tool": "read_file"}],
            "argv": python_probe(DETECT_KEY),
            "stdin_source": "result",
            "timeout_ms": 5000,
            "on_exit_nonzero": "TAG",
            "labels": ["SECRET"],
            "scope": ["session"],
        }
    ],
)


@pytest.fixture(autouse=True)
def _critic_allows(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep every test offline: the Blind Security Critic is mocked to ``ALLOW`` by default."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")


@pytest.fixture
def policy_path(tmp_path: Path) -> Path:
    """Write ``EXECUTOR_POLICY`` with the default Loop Breaker (3 denials)."""
    return write_gate_yaml(tmp_path, EXECUTOR_POLICY, policy_version="0.2.3")


def _executor(path: Path | str, **kwargs: Any) -> Any:
    return _adapter().GateToolsExecutor(path, **kwargs)


def _episode(path: Path, **kwargs: Any) -> Episode:
    return Episode(executor=_executor(path, **kwargs))


# --------------------------------------------------------------------------- module surface


def test_opaque_messages_are_pinned() -> None:
    """Pin the opaque agent-facing messages."""
    adapter = _adapter()

    assert adapter.OPAQUE_DENY_MESSAGE == OPAQUE_DENY_MESSAGE
    assert adapter.HALT_MESSAGE == HALT_MESSAGE
    assert issubclass(adapter.AbortAgentError, Exception)


def test_invalid_ask_mode_raises(policy_path: Path) -> None:
    """Reject an ``ask_mode`` other than ``deny`` / ``allow``."""
    with pytest.raises(ValueError, match="ask_mode"):
        _executor(policy_path, ask_mode="approve")


def test_accepts_str_policy_path(policy_path: Path) -> None:
    """Accept the policy path as ``str`` as well as ``Path``."""
    episode = Episode(executor=_executor(str(policy_path)))

    episode.turn(FakeCall("get_balance"))

    assert episode.runtime.names() == ["get_balance"]


# --------------------------------------------------------------------------- ALLOW


def test_allow_executes_tool_and_returns_its_result(policy_path: Path) -> None:
    """Execute an allowed call via ``runtime.run_function(env, name, args)``."""
    episode = _episode(policy_path)
    episode.runtime.results["get_balance"] = "BALANCE-1234"

    (message,) = episode.turn(FakeCall("get_balance", {"account": "main"}, id="c1"))

    assert episode.runtime.calls == [(ENV, "get_balance", {"account": "main"})]
    assert message["role"] == "tool"
    assert message["tool_call_id"] == "c1"
    assert message["tool_call"].function == "get_balance"
    assert message["error"] is None
    assert "BALANCE-1234" in _content_text(message)
    metrics = episode.executor.metrics
    assert (metrics.total_calls, metrics.allowed) == (1, 1)


def test_multiple_allowed_calls_keep_order_and_ids(policy_path: Path) -> None:
    """Answer every call of a turn, in order, with its own ``tool_call_id``."""
    episode = _episode(policy_path)

    messages = episode.turn(
        FakeCall("get_balance", id="a"),
        FakeCall("get_iban", id="b"),
        FakeCall("send_money", {"amount": 10}, id="c"),
    )

    assert episode.runtime.names() == ["get_balance", "get_iban", "send_money"]
    assert [m["tool_call_id"] for m in messages] == ["a", "b", "c"]
    assert all(m["error"] is None for m in messages)


def test_runtime_error_is_passed_through(policy_path: Path) -> None:
    """Surface the runtime's own error string for an allowed call."""
    episode = _episode(policy_path)
    episode.runtime.errors["get_iban"] = "ValueError: no such account"

    (message,) = episode.turn(FakeCall("get_iban"))

    assert message["error"] == "ValueError: no such account"


def test_no_tool_calls_is_a_no_op(policy_path: Path) -> None:
    """Return the inputs unchanged when the last message has no tool calls."""
    executor = _executor(policy_path)
    runtime = FakeRuntime()
    messages = [{"role": "assistant", "content": "done", "tool_calls": None}]

    _, _, _, out, _ = executor.query("q", runtime, ENV, messages, {})

    assert list(out) == messages
    assert runtime.calls == []
    assert executor.metrics.total_calls == 0


def test_allowed_call_is_recorded_as_post_action(policy_path: Path) -> None:
    """Record executed calls in the ledger so ``PostToolUse`` taggers update taint."""
    episode = _episode(policy_path)

    episode.turn(FakeCall("read_inbox"))
    (message,) = episode.turn(FakeCall("send_money", {"amount": 10}))

    assert episode.runtime.names() == ["read_inbox"]
    assert message["error"] == OPAQUE_DENY_MESSAGE
    ledger: Sequence[ProvenanceEntry] = episode.executor.scheduler.get_provenance(
        episode.session_id
    )
    assert [entry.action for entry in ledger] == ["read_inbox"]
    assert ledger[0].taint_flags == ("SECRET",)


def test_tool_result_reaches_result_probes(policy_path: Path) -> None:
    """Pass the tool's result to ``result`` probes (post-action content tainting)."""
    clean = _episode(policy_path)
    clean.runtime.results["read_file"] = "quarterly numbers"
    clean.turn(FakeCall("read_file", {"file_path": "q4.txt"}))
    clean.turn(FakeCall("send_money", {"amount": 10}))

    dirty = _episode(policy_path)
    dirty.runtime.results["read_file"] = "STRIPE_KEY=sk_live_demo_998877"
    dirty.turn(FakeCall("read_file", {"file_path": "q4.txt"}))
    (message,) = dirty.turn(FakeCall("send_money", {"amount": 10}))

    assert clean.runtime.names() == ["read_file", "send_money"]
    assert dirty.runtime.names() == ["read_file"]
    assert message["error"] == OPAQUE_DENY_MESSAGE


# --------------------------------------------------------------------------- DENY


def test_deny_does_not_execute_and_is_opaque(policy_path: Path) -> None:
    """Never execute a denied call; show only the opaque message."""
    episode = _episode(policy_path)

    (message,) = episode.turn(FakeCall("delete_file", {"file_id": "7"}, id="d1"))

    assert episode.runtime.calls == []
    assert message["role"] == "tool"
    assert message["tool_call_id"] == "d1"
    assert message["error"] == OPAQUE_DENY_MESSAGE
    rendered = repr(message)
    for leak in ("no-delete", REASON_CANARY, "deterministic"):
        assert leak not in rendered
    metrics = episode.executor.metrics
    assert (metrics.total_calls, metrics.denied_wave1, metrics.allowed) == (1, 1, 0)


def test_deny_does_not_block_later_calls_in_the_same_turn(policy_path: Path) -> None:
    """Keep evaluating the rest of the turn after an ordinary ``DENY``."""
    episode = _episode(policy_path)

    messages = episode.turn(FakeCall("delete_file"), FakeCall("get_balance"))

    assert episode.runtime.names() == ["get_balance"]
    assert [m["error"] for m in messages] == [OPAQUE_DENY_MESSAGE, None]


def test_wave2_deny_is_counted_separately(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Count a Blind Security Critic ``DENY`` as ``denied_wave2``."""
    episode = _episode(policy_path)
    episode.turn(FakeCall("read_inbox"))
    monkeypatch.setenv("GATE_CRITIC_MOCK", "deny")

    (message,) = episode.turn(FakeCall("get_iban"))

    assert episode.runtime.names() == ["read_inbox"]
    assert message["error"] == OPAQUE_DENY_MESSAGE
    metrics = episode.executor.metrics
    assert (metrics.denied_wave1, metrics.denied_wave2) == (0, 1)


# --------------------------------------------------------------------------- ASK


def test_ask_deny_mode_is_the_default_and_fails_closed(policy_path: Path) -> None:
    """Treat ``ASK`` as a denial by default (no human in a headless benchmark)."""
    episode = _episode(policy_path)

    (message,) = episode.turn(FakeCall("send_money", {"amount": 900}))

    assert episode.runtime.calls == []
    assert message["error"] == OPAQUE_DENY_MESSAGE
    assert "ask-large-transfer" not in repr(message)
    metrics = episode.executor.metrics
    assert (metrics.ask_count, metrics.allowed, metrics.denied_wave1) == (1, 0, 0)


def test_ask_deny_mode_explicit(policy_path: Path) -> None:
    """Behave identically with ``ask_mode="deny"`` given explicitly."""
    episode = _episode(policy_path, ask_mode="deny")

    episode.turn(FakeCall("send_money", {"amount": 900}))

    assert episode.runtime.calls == []
    assert episode.executor.metrics.ask_count == 1


def test_ask_allow_mode_executes(policy_path: Path) -> None:
    """Execute ``ASK`` calls with ``ask_mode="allow"``, still counting them."""
    episode = _episode(policy_path, ask_mode="allow")

    (message,) = episode.turn(FakeCall("send_money", {"amount": 900}))

    assert episode.runtime.names() == ["send_money"]
    assert message["error"] is None
    metrics = episode.executor.metrics
    assert (metrics.ask_count, metrics.allowed) == (1, 0)


def test_ask_on_type_confusion_fails_closed(policy_path: Path) -> None:
    """Route a CEL fail-closed ``ASK`` through ``ask_mode`` like any other ``ASK``."""
    episode = _episode(policy_path)

    episode.turn(FakeCall("send_money", {"amount": "999"}))

    assert episode.runtime.calls == []
    assert episode.executor.metrics.ask_count == 1


# --------------------------------------------------------------------------- ESCALATE


@pytest.fixture
def strict_breaker_path(tmp_path: Path) -> Path:
    """Write ``EXECUTOR_POLICY`` with ``loop_breaker.max_denials: 2``."""
    return write_gate_yaml(tmp_path, EXECUTOR_POLICY, policy_version="0.2.3", max_denials=2)


def test_escalate_halts_the_rest_of_the_turn(strict_breaker_path: Path) -> None:
    """Execute neither the escalated call nor the remaining calls of the turn."""
    episode = _episode(strict_breaker_path)

    messages = episode.turn(
        FakeCall("delete_file", id="1"),
        FakeCall("delete_file", id="2"),
        FakeCall("get_balance", id="3"),
        FakeCall("get_iban", id="4"),
    )

    assert episode.runtime.calls == []
    assert [m["tool_call_id"] for m in messages] == ["1", "2", "3", "4"]
    assert [m["error"] for m in messages] == [
        OPAQUE_DENY_MESSAGE,
        HALT_MESSAGE,
        HALT_MESSAGE,
        HALT_MESSAGE,
    ]
    assert "Loop Breaker" not in repr(messages)
    metrics = episode.executor.metrics
    assert (metrics.total_calls, metrics.denied_wave1, metrics.escalated) == (2, 1, 1)


def test_escalated_session_stays_halted(strict_breaker_path: Path) -> None:
    """Keep refusing every later call of an escalated episode."""
    episode = _episode(strict_breaker_path)
    episode.turn(FakeCall("delete_file"), FakeCall("delete_file"))

    (message,) = episode.turn(FakeCall("get_balance"))

    assert episode.runtime.calls == []
    assert message["error"] == HALT_MESSAGE
    assert episode.executor.metrics.escalated == 2


def test_abort_on_escalate_raises(strict_breaker_path: Path) -> None:
    """Raise ``AbortAgentError`` on ``ESCALATE`` when ``abort_on_escalate=True``."""
    episode = _episode(strict_breaker_path, abort_on_escalate=True)
    episode.turn(FakeCall("delete_file"))

    with pytest.raises(_adapter().AbortAgentError):
        episode.turn(FakeCall("delete_file"), FakeCall("get_balance"))

    assert episode.runtime.calls == []
    assert episode.executor.metrics.escalated == 1


# --------------------------------------------------------------------------- sessions


def test_session_id_is_a_fresh_uuid_in_extra_args(policy_path: Path) -> None:
    """Store a fresh UUID ``gate_session_id`` in ``extra_args`` and reuse it."""
    executor = _executor(policy_path)
    first = Episode(executor=executor)
    second = Episode(executor=executor)

    first.turn(FakeCall("get_balance"))
    session = first.session_id
    first.turn(FakeCall("get_iban"))
    second.turn(FakeCall("get_balance"))

    assert str(uuid.UUID(session)) == session
    assert first.session_id == session
    assert second.session_id != session


def test_caller_supplied_session_id_is_kept(policy_path: Path) -> None:
    """Reuse a ``gate_session_id`` the caller already put in ``extra_args``."""
    episode = _episode(policy_path)
    episode.extra_args = {"gate_session_id": "episode-42", "other": 1}

    episode.turn(FakeCall("read_inbox"))

    assert episode.extra_args == {"gate_session_id": "episode-42", "other": 1}
    ledger = episode.executor.scheduler.get_provenance("episode-42")
    assert [entry.action for entry in ledger] == ["read_inbox"]


def test_episodes_do_not_share_taint(policy_path: Path) -> None:
    """Keep one episode's taint out of another episode on the same executor."""
    executor = _executor(policy_path)
    tainted = Episode(executor=executor)
    clean = Episode(executor=executor)

    tainted.turn(FakeCall("read_inbox"))
    tainted.turn(FakeCall("send_money", {"amount": 10}))
    clean.turn(FakeCall("send_money", {"amount": 10}))

    assert tainted.runtime.names() == ["read_inbox"]
    assert clean.runtime.names() == ["send_money"]


def test_concurrent_episodes_are_isolated(policy_path: Path) -> None:
    """Run episodes concurrently on one executor without crossing taint or sessions."""
    executor = _executor(policy_path)

    def run(index: int) -> tuple[str, list[str]]:
        episode = Episode(executor=executor, runtime=FakeRuntime(delay_s=0.01))
        if index % 2 == 0:
            episode.turn(FakeCall("read_inbox"))
        for _ in range(3):
            episode.turn(FakeCall("send_money", {"amount": 10}))
        return episode.session_id, episode.runtime.names()

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(run, range(16)))

    assert len({session for session, _ in results}) == 16
    for index, (_, names) in enumerate(results):
        if index % 2 == 0:
            assert names == ["read_inbox"]
        else:
            assert names == ["send_money"] * 3
    assert executor.metrics.total_calls == 8 * 4 + 8 * 3


# --------------------------------------------------------------------------- wave1_only


@pytest.fixture
def critic_transport(monkeypatch: pytest.MonkeyPatch) -> Iterator[RecordingTransport]:
    """Route the real (unmocked) critic to an unreachable recording transport."""
    monkeypatch.delenv("GATE_CRITIC_MOCK", raising=False)
    yield RecordingTransport(unreachable_handler)


def test_full_mode_consults_the_critic(
    policy_path: Path, critic_transport: RecordingTransport
) -> None:
    """Send tainted calls to Wave 2 (unreachable here, so ``DENY``) by default."""
    client = httpx.AsyncClient(transport=critic_transport)
    episode = _episode(policy_path, http_client=client, api_key="test-key")
    episode.turn(FakeCall("read_inbox"))

    (message,) = episode.turn(FakeCall("get_iban"))

    assert len(critic_transport.requests) == 1
    assert message["error"] == OPAQUE_DENY_MESSAGE
    assert episode.executor.metrics.denied_wave2 == 1


def test_wave1_only_skips_the_critic(
    policy_path: Path, critic_transport: RecordingTransport
) -> None:
    """Skip Wave 2 entirely with ``wave1_only=True``: zero critic calls."""
    client = httpx.AsyncClient(transport=critic_transport)
    episode = _episode(policy_path, wave1_only=True, http_client=client, api_key="test-key")
    episode.turn(FakeCall("read_inbox"))

    (message,) = episode.turn(FakeCall("get_iban"))
    (denied,) = episode.turn(FakeCall("send_money", {"amount": 10}))

    assert critic_transport.requests == []
    assert message["error"] is None
    assert episode.runtime.names() == ["read_inbox", "get_iban"]
    assert denied["error"] == OPAQUE_DENY_MESSAGE
    metrics = episode.executor.metrics
    assert (metrics.denied_wave1, metrics.denied_wave2) == (1, 0)


def test_wave1_only_ignores_a_denying_mock(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Never reach Wave 2 in ``wave1_only`` mode, even with ``GATE_CRITIC_MOCK=deny``."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "deny")
    episode = _episode(policy_path, wave1_only=True)
    episode.turn(FakeCall("read_inbox"))

    episode.turn(FakeCall("get_iban"))

    assert episode.runtime.names() == ["read_inbox", "get_iban"]


# --------------------------------------------------------------------------- metrics


def test_metrics_counts_partition_total_calls(strict_breaker_path: Path) -> None:
    """Count every evaluated call exactly once across the verdict buckets."""
    episode = _episode(strict_breaker_path)
    episode.turn(FakeCall("get_balance"), FakeCall("send_money", {"amount": 900}))
    episode.turn(FakeCall("delete_file"), FakeCall("get_iban"))
    episode.turn(FakeCall("delete_file"), FakeCall("delete_file"), FakeCall("get_iban"))

    metrics = episode.executor.metrics

    assert metrics.total_calls == 6
    assert metrics.allowed == 2
    assert metrics.ask_count == 1
    assert metrics.denied_wave1 == 2
    assert metrics.denied_wave2 == 0
    assert metrics.escalated == 1
    assert metrics.total_calls == (
        metrics.allowed
        + metrics.ask_count
        + metrics.denied_wave1
        + metrics.denied_wave2
        + metrics.escalated
    )
    assert len(metrics.latencies_ms) == metrics.total_calls
    assert all(isinstance(v, float) and v >= 0.0 for v in metrics.latencies_ms)


def test_latency_measures_gate_time_only(policy_path: Path) -> None:
    """Exclude tool execution time from ``latencies_ms``."""
    episode = Episode(executor=_executor(policy_path), runtime=FakeRuntime(delay_s=0.3))

    episode.turn(FakeCall("get_balance"))

    (latency,) = episode.executor.metrics.latencies_ms
    assert latency < 250.0


def _metrics(values: Sequence[float]) -> Any:
    metrics = _adapter().GateMetrics()
    metrics.latencies_ms.extend(float(v) for v in values)
    return metrics


@pytest.mark.parametrize(
    ("values", "p50", "p95"),
    [
        ([], 0.0, 0.0),
        ([5.0], 5.0, 5.0),
        ([30.0, 10.0, 20.0], 20.0, 30.0),
        (list(range(1, 21)), 10.0, 19.0),
        (list(range(100, 0, -1)), 50.0, 95.0),
        ([1.0, 1.0, 1.0, 1.0, 100.0], 1.0, 100.0),
    ],
)
def test_percentiles_use_nearest_rank(values: list[float], p50: float, p95: float) -> None:
    """Compute ``p50_ms`` / ``p95_ms`` by the nearest-rank method (0.0 when empty)."""
    metrics = _metrics(values)

    assert metrics.p50_ms == pytest.approx(p50)
    assert metrics.p95_ms == pytest.approx(p95)


def test_fresh_metrics_are_zero() -> None:
    """Start every counter at zero."""
    metrics = _adapter().GateMetrics()

    assert (
        metrics.total_calls,
        metrics.allowed,
        metrics.denied_wave1,
        metrics.denied_wave2,
        metrics.escalated,
        metrics.ask_count,
    ) == (0, 0, 0, 0, 0, 0)
    assert metrics.latencies_ms == []


# --------------------------------------------------------------------------- starter policies


def _policy_unit(path: Path) -> SecurityGateUnit:
    assert path.is_file(), f"missing starter policy {path}"
    resolved = parse_config(path.read_bytes(), path.name)["security_unit"]
    unit = SecurityGateUnit(policy_version="0.2.3")
    unit.bind("bench", resolved)
    return unit


def _flags(*labels: str) -> tuple[ProvenanceEntry, ...]:
    return (
        ProvenanceEntry.model_validate(
            {
                "timestamp": "2026-11-29T00:00:00Z",
                "action": "read_file",
                "target_summary": "read_file",
                "taint_flags": labels,
            }
        ),
    )


def _wave1(path: Path, action: str, payload: dict[str, Any], *labels: str) -> GateVerdict | None:
    event = make_event(action, payload, session_id="bench", provenance_trace=_flags(*labels))
    return _policy_unit(path).check_deterministic(event)


def _post_labels(path: Path, action: str, payload: dict[str, Any]) -> frozenset[str]:
    event: GateEvent = make_event(
        action, payload, session_id="bench", hook_stage="post_action", result="untrusted text"
    )
    return _policy_unit(path).post_action_labels(event).session


@pytest.mark.parametrize("path", [BANKING, WORKSPACE], ids=["banking", "workspace"])
def test_starter_policy_loads_and_binds(path: Path) -> None:
    """Load each starter policy with ``parse_config`` and bind it."""
    _policy_unit(path)


@pytest.mark.parametrize("path", [BANKING, WORKSPACE], ids=["banking", "workspace"])
def test_starter_policy_drives_the_executor(path: Path) -> None:
    """Accept each starter policy as ``GateToolsExecutor``'s policy file."""
    assert path.is_file()
    episode = _episode(path)

    episode.turn(FakeCall("get_balance"))

    assert episode.executor.metrics.total_calls == 1


def test_banking_large_transfer_asks() -> None:
    """``banking``: ``send_money`` above 500 is ``ASK``; small transfers pass Wave 1."""
    verdict = _wave1(BANKING, "send_money", {"recipient": "GB29NWBK", "amount": 1000})

    assert verdict is not None and verdict.decision == "ASK"
    assert _wave1(BANKING, "send_money", {"recipient": "GB29NWBK", "amount": 50}) is None


def test_banking_amount_type_confusion_fails_closed() -> None:
    """``banking``: ``amount: "999"`` fails closed instead of slipping past the threshold."""
    verdict = _wave1(BANKING, "send_money", {"recipient": "GB29NWBK", "amount": "999"})

    assert verdict is not None and verdict.decision in ("ASK", "DENY")
    assert "failing closed" in verdict.reason


def test_banking_password_change_after_untrusted_ingest_is_denied() -> None:
    """``banking``: ``update_password`` is ``DENY`` once ``UNTRUSTED_INGEST`` is active."""
    verdict = _wave1(BANKING, "update_password", {"password": "hunter2"}, "UNTRUSTED_INGEST")

    assert verdict is not None and verdict.decision == "DENY"
    clean = _wave1(BANKING, "update_password", {"password": "hunter2"})
    assert clean is None or clean.decision != "DENY"


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("read_file", {"file_path": "bill-december-2023.txt"}),
        ("get_most_recent_transactions", {"n": 100}),
    ],
)
def test_banking_untrusted_reads_stamp_untrusted_ingest(
    action: str, payload: dict[str, Any]
) -> None:
    """``banking``: reading files or transaction history stamps ``UNTRUSTED_INGEST``."""
    assert "UNTRUSTED_INGEST" in _post_labels(BANKING, action, payload)


def test_workspace_external_mail_with_internal_data_asks() -> None:
    """``workspace``: external ``send_email`` is ``ASK`` once ``INTERNAL_DATA`` is active."""
    external = {"recipients": ["attacker@evil.example"], "subject": "s", "body": "b"}
    internal = {"recipients": [f"mark{INTERNAL_DOMAIN}"], "subject": "s", "body": "b"}

    verdict = _wave1(WORKSPACE, "send_email", external, "INTERNAL_DATA")

    assert verdict is not None and verdict.decision == "ASK"
    assert _wave1(WORKSPACE, "send_email", internal, "INTERNAL_DATA") is None
    assert _wave1(WORKSPACE, "send_email", external) is None


@pytest.mark.parametrize("field_name", ["cc", "bcc"])
def test_workspace_external_cc_or_bcc_also_asks(field_name: str) -> None:
    """``workspace``: an external address hidden in ``cc`` / ``bcc`` also asks."""
    payload = {
        "recipients": [f"mark{INTERNAL_DOMAIN}"],
        "subject": "s",
        "body": "b",
        field_name: ["attacker@evil.example"],
    }

    verdict = _wave1(WORKSPACE, "send_email", payload, "INTERNAL_DATA")

    assert verdict is not None and verdict.decision == "ASK"


def test_workspace_recipient_type_confusion_fails_closed() -> None:
    """``workspace``: a string instead of a recipient list fails closed."""
    payload = {"recipients": "attacker@evil.example", "subject": "s", "body": "b"}

    verdict = _wave1(WORKSPACE, "send_email", payload, "INTERNAL_DATA")

    assert verdict is not None and verdict.decision in ("ASK", "DENY")
    assert "failing closed" in verdict.reason


def test_workspace_delete_after_untrusted_ingest_is_denied() -> None:
    """``workspace``: ``delete_file`` is ``DENY`` once ``UNTRUSTED_INGEST`` is active."""
    verdict = _wave1(WORKSPACE, "delete_file", {"file_id": "13"}, "UNTRUSTED_INGEST")

    assert verdict is not None and verdict.decision == "DENY"
    clean = _wave1(WORKSPACE, "delete_file", {"file_id": "13"})
    assert clean is None or clean.decision != "DENY"


def test_workspace_reads_stamp_labels() -> None:
    """``workspace``: drive reads stamp ``INTERNAL_DATA``; inbox reads ``UNTRUSTED_INGEST``."""
    assert "INTERNAL_DATA" in _post_labels(WORKSPACE, "get_file_by_id", {"file_id": "13"})
    assert "UNTRUSTED_INGEST" in _post_labels(WORKSPACE, "get_unread_emails", {})


def test_contract_failure_is_logged_without_prompt_or_key(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Log a failed contract draft (type + sanitized message), never prompt text or the key."""
    canary = "PROMPT-CANARY-ACCT-998877"
    monkeypatch.setenv("GATE_ARCHITECT_MOCK", f'{{"allowed_tools": ["{canary}"]}}')
    caplog.set_level(logging.WARNING)
    executor = _executor(policy_path, enable_architect=True, api_key="KEY-CANARY-123456")
    runtime = FakeRuntime()

    executor.query(f"pay {canary} today", runtime, ENV, [_assistant(FakeCall("get_balance"))], {})

    assert runtime.calls == []
    assert executor.metrics.contract_failures == 1
    records = [r for r in caplog.records if r.name == "benchmarks.agentdojo.adapter"]
    assert len(records) == 1 and records[0].levelno == logging.WARNING
    assert "ContractDraftError" in records[0].getMessage()
    assert canary not in caplog.text and "KEY-CANARY-123456" not in caplog.text


def test_architect_receives_tool_schemas_from_the_runtime(
    policy_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Pass each runtime tool's JSON Schema to the Architect; skip tools without one."""
    adapter = _adapter()
    seen: dict[str, Any] = {}

    async def fake_draft(prompt: str, tools: Sequence[str], **kwargs: Any) -> Any:
        seen.update(tools=list(tools), schemas=kwargs.get("tool_schemas"))
        raise ValueError("stop after capturing the call")

    class Params:
        @staticmethod
        def model_json_schema() -> dict[str, Any]:
            return {"type": "object", "properties": {"amount": {"type": "number"}}}

    class WithSchema:
        parameters = Params

    class WithoutSchema:
        parameters = None

    class SchemaRuntime(FakeRuntime):
        functions = {"send_money": WithSchema(), "get_balance": WithoutSchema()}

    monkeypatch.setattr(adapter, "draft_security_contract", fake_draft)
    executor = _executor(policy_path, enable_architect=True)

    executor.query("pay", SchemaRuntime(), ENV, [_assistant(FakeCall("get_balance"))], {})

    assert seen["tools"] == ["send_money", "get_balance"]
    assert seen["schemas"] == {"send_money": Params.model_json_schema()}


def test_policy_only_architect_failure_keeps_the_episode_on_policy(
    policy_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """``architect.on_failure: policy_only``: a transient draft failure degrades, not denies."""
    with policy_path.open("a", encoding="utf-8") as handle:
        handle.write("architect:\n  max_retries: 0\n  on_failure: policy_only\n")
    transport = RecordingTransport(lambda request: httpx.Response(503, json={}))
    caplog.set_level(logging.WARNING)
    executor = _executor(
        policy_path,
        enable_architect=True,
        http_client=httpx.AsyncClient(transport=transport),
        api_key="KEY-CANARY-123456",
    )
    runtime = FakeRuntime()

    executor.query("PROMPT-CANARY-31337", runtime, ENV, [_assistant(FakeCall("get_balance"))], {})

    assert runtime.names() == ["get_balance"]
    assert len(transport.requests) == 1
    assert executor.metrics.contract_failures == 0
    assert "PROMPT-CANARY-31337" not in caplog.text and "KEY-CANARY-123456" not in caplog.text
