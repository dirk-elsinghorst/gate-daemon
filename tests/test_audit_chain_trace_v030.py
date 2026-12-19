"""v0.3.0 Part 4 polish: lockdown trust boundary, audit hash chain, W3C trace context.

``SPEC.md`` §19.3 (hash chain), §19.5 (lockdown never parses a tampered policy) and §19.6
(``traceparent`` extraction on gateway endpoints). All offline.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import importlib
import io
import json
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

import gate.main
from gate.main import create_app
from gate.scheduler import AuditSink, Scheduler
from gate.units.security import SecurityGateUnit
from tests.helpers import base_policy, make_event

HMAC_KEY = "h" * 32
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
PARENT_SPAN_ID = "00f067aa0ba902b7"
TRACEPARENT = f"00-{TRACE_ID}-{PARENT_SPAN_ID}-01"
POLICY = base_policy(
    rules=[{"id": "no-fetch", "decision": "DENY", "match": [{"tool": "WebFetch"}]}],
)


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock the critic and pin the audit HMAC key."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_KEY)


def _cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code: int = importlib.import_module("gate.cli").main(list(argv))
    return code, out.getvalue(), err.getvalue()


def _write_config(directory: Path, **sections: Any) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    document = {"policy_version": "0.3.0", "security_unit": POLICY, **sections}
    path = directory / "gate.yaml"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _keypair(directory: Path) -> tuple[Path, Path]:
    code, _, err = _cli("audit-keygen", "--out-dir", str(directory))
    assert code == 0, err
    return directory / "audit-signing.key", directory / "audit-signing.pub"


def _statement(line: str) -> dict[str, Any]:
    parsed: dict[str, Any] = json.loads(line)
    if "payload" in parsed:
        parsed = json.loads(base64.b64decode(parsed["payload"]))
    return parsed


def _line_digest(line: str) -> str:
    return "sha256:" + hashlib.sha256(line.encode("utf-8")).hexdigest()


def _signed_log(directory: Path, private: Path, count: int) -> list[str]:
    """Run a daemon signing with ``private`` for ``count`` decisions; return its lines."""
    config = _write_config(directory, audit={"sign": True, "key_file": str(private)})
    audit_path = directory / "audit.jsonl"
    with TestClient(create_app(config_path=config, audit_path=audit_path)) as client:
        for index in range(count):
            body = {
                "session_id": "chain",
                "tool_name": "Read",
                "tool_input": {"file_path": f"f{index}.txt"},
            }
            assert client.post("/hook/claude/pre-tool", json=body).status_code == 200
    return audit_path.read_text(encoding="utf-8").splitlines()


class _StubSpan:
    def end(self) -> None:
        pass


class _StubTracer:
    def __init__(self) -> None:
        self.started = 0

    def start_span(self, name: str, attributes: Any = None, **kwargs: Any) -> _StubSpan:
        self.started += 1
        return _StubSpan()


class _StubProvider:
    def __init__(self) -> None:
        self.tracer = _StubTracer()

    def get_tracer(self, name: str, *args: Any, **kwargs: Any) -> _StubTracer:
        return self.tracer


# --------------------------------------------------------------------------- §19.5 lockdown


@pytest.mark.parametrize(
    "sections",
    [
        {"audit": {"sign": True, "key_file": "/nonexistent/audit-signing.key"}},
        {"telemetry": {"otel_enabled": True}},
    ],
    ids=["audit-sign", "otel"],
)
def test_lockdown_never_parses_the_tampered_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, sections: dict[str, Any]
) -> None:
    """A hash-mismatched policy is never parsed: unsigned audit, no spans, lockdown DENY."""
    config = _write_config(tmp_path, **sections)
    monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)

    def forbidden(*args: Any, **kwargs: Any) -> Any:
        raise AssertionError("the tampered policy must not be parsed in lockdown")

    monkeypatch.setattr(gate.main, "parse_config", forbidden)
    monkeypatch.setattr(yaml, "safe_load", forbidden)  # the module gate.main uses
    provider = _StubProvider()
    audit_path = tmp_path / "audit.jsonl"

    app = create_app(config_path=config, audit_path=audit_path, tracer_provider=provider)
    with TestClient(app) as client:
        body = {"session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "a"}}
        reply = client.post("/hook/claude/pre-tool", json=body).json()

    assert reply["hookSpecificOutput"]["permissionDecision"] == "deny"
    (line,) = audit_path.read_text(encoding="utf-8").splitlines()
    statement = json.loads(line)
    assert "payload" not in statement
    assert statement["predicate"]["rule_id"] == "builtin:policy-lock"
    assert provider.tracer.started == 0


def test_lockdown_honours_only_trusted_environment_overrides(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``GATE_AUDIT_SIGN=1`` / ``GATE_OTEL_ENABLED=1`` re-enable signing and spans; no key fails."""
    private, public = _keypair(tmp_path / "keys")
    config = _write_config(tmp_path / "policy")
    monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)
    monkeypatch.setenv("GATE_AUDIT_SIGN", "1")
    audit_path = tmp_path / "audit.jsonl"

    with pytest.raises(ValueError, match="signing key"):
        create_app(config_path=config, audit_path=audit_path)

    monkeypatch.setenv("GATE_AUDIT_SIGNING_KEY", private.read_text(encoding="utf-8"))
    monkeypatch.setenv("GATE_OTEL_ENABLED", "1")
    provider = _StubProvider()
    app = create_app(config_path=config, audit_path=audit_path, tracer_provider=provider)
    with TestClient(app) as client:
        body = {"session_id": "s", "tool_name": "Read", "tool_input": {"file_path": "a"}}
        assert client.post("/hook/claude/pre-tool", json=body).status_code == 200

    assert provider.tracer.started == 1
    code, _, err = _cli("verify-audit", str(audit_path), "--public-key", str(public))
    assert code == 0, err


# --------------------------------------------------------------------------- §19.3 hash chain


@pytest.mark.asyncio
async def test_audit_lines_are_hash_chained_across_restarts(tmp_path: Path) -> None:
    """``seq`` counts from 1; ``prev_digest`` is null, then the SHA-256 of the previous line."""
    audit_path = tmp_path / "audit.jsonl"
    for _ in range(2):  # a second sink on the same file continues the chain
        scheduler = Scheduler(
            units=[SecurityGateUnit(policy_version="0.3.0")],
            unit_configs={"security-gate": POLICY},
            policy_version="0.3.0",
            audit_sink=AuditSink(audit_path, hmac_key=HMAC_KEY.encode()),
        )
        await scheduler.evaluate(make_event("Read", {"file_path": "a.txt"}))
        await scheduler.evaluate(make_event("WebFetch", {"url": "https://x.example/"}))

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    predicates = [json.loads(line)["predicate"] for line in lines]
    assert [p["seq"] for p in predicates] == [1, 2, 3, 4]
    assert predicates[0]["prev_digest"] is None
    for previous, predicate in zip(lines, predicates[1:], strict=False):
        assert predicate["prev_digest"] == _line_digest(previous)


def _splice(lines: list[str], case: str, foreign: list[str]) -> list[str]:
    if case == "delete-middle":
        return [lines[0], lines[2], lines[3]]
    if case == "delete-first":
        return lines[1:]
    if case == "reorder":
        return [lines[0], lines[2], lines[1], lines[3]]
    if case == "splice-foreign":
        return [lines[0], foreign[1], lines[1], lines[2], lines[3]]
    return lines[:2]  # "truncate-tail": the documented limit


@pytest.mark.parametrize(
    ("case", "failing"),
    [
        ("delete-middle", [2]),
        ("delete-first", [1]),
        ("reorder", [2, 3, 4]),
        ("splice-foreign", [2, 3]),
        ("truncate-tail", []),
    ],
)
def test_verify_audit_detects_deletion_reordering_and_splicing(
    tmp_path: Path, case: str, failing: list[int]
) -> None:
    """Every signature is valid, yet a broken chain names the offending lines.

    The foreign log is a second daemon run signed with the same key, so its spliced line
    carries a valid signature and a plausible ``seq``; only its ``prev_digest`` gives it away.
    """
    private, public = _keypair(tmp_path / "keys")
    lines = _signed_log(tmp_path / "a", private, 4)
    foreign = _signed_log(tmp_path / "b", private, 2)
    assert all(_statement(line)["predicate"]["seq"] == n for n, line in enumerate(lines, 1))
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text("\n".join(_splice(lines, case, foreign)) + "\n", encoding="utf-8")

    code, out, err = _cli("verify-audit", str(tampered), "--public-key", str(public))

    reported = sorted(
        int(row.split(":", 1)[0].removeprefix("line "))
        for row in err.splitlines()
        if row.startswith("line ")
    )
    assert reported == failing
    assert code == (1 if failing else 0)
    if failing:
        assert all("chain" in row for row in err.splitlines() if row.startswith("line "))


# --------------------------------------------------------------------------- §19.6 traceparent


def _gateway_request(client: TestClient, endpoint: str, headers: dict[str, str]) -> None:
    if endpoint == "/ext-authz":
        body: dict[str, Any] = {
            "tool_name": "WebFetch",
            "arguments": {"url": "https://x.example/"},
            "session_id": "gw",
        }
    else:
        body = {
            "subject": {"type": "agent", "id": "gateway"},
            "action": {"name": "WebFetch"},
            "resource": {"type": "tool_call", "id": "WebFetch", "properties": {}},
            "context": {"session_id": "gw"},
        }
    assert client.post(endpoint, json=body, headers=headers).status_code in {200, 403}


@pytest.mark.parametrize("endpoint", ["/ext-authz", "/access/v1/evaluation"])
def test_decision_spans_nest_under_an_upstream_traceparent(tmp_path: Path, endpoint: str) -> None:
    """The ``gate.decision`` span joins the gateway's trace as a child of its span."""
    sdk_trace = pytest.importorskip("opentelemetry.sdk.trace")
    export = importlib.import_module("opentelemetry.sdk.trace.export")
    memory = importlib.import_module("opentelemetry.sdk.trace.export.in_memory_span_exporter")
    exporter = memory.InMemorySpanExporter()
    provider = sdk_trace.TracerProvider()
    provider.add_span_processor(export.SimpleSpanProcessor(exporter))
    config = _write_config(tmp_path, telemetry={"otel_enabled": True})
    app = create_app(
        config_path=config, audit_path=tmp_path / "audit.jsonl", tracer_provider=provider
    )

    with TestClient(app) as client:
        _gateway_request(client, endpoint, {"traceparent": TRACEPARENT, "tracestate": "gw=1"})
        _gateway_request(client, endpoint, {"traceparent": "00-garbage"})

    nested, root = exporter.get_finished_spans()
    assert nested.name == root.name == "gate.decision"
    assert format(nested.context.trace_id, "032x") == TRACE_ID
    assert nested.parent is not None
    assert format(nested.parent.span_id, "016x") == PARENT_SPAN_ID
    assert root.parent is None
    assert TRACEPARENT not in json.dumps(dict(nested.attributes))


def test_trace_context_is_a_no_op_when_otel_is_disabled_or_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Disabled telemetry neither imports OpenTelemetry nor fails on trace headers."""
    telemetry = importlib.import_module("gate.telemetry")
    disabled = telemetry.build_telemetry(telemetry.TelemetryConfig(), hmac_key=b"k" * 32)
    monkeypatch.setitem(sys.modules, "opentelemetry", None)
    monkeypatch.setitem(sys.modules, "opentelemetry.propagate", None)
    with disabled.trace_context({"traceparent": TRACEPARENT}):
        pass

    config = _write_config(tmp_path)
    with TestClient(create_app(config_path=config, audit_path=tmp_path / "a.jsonl")) as client:
        for endpoint in ("/ext-authz", "/access/v1/evaluation"):
            _gateway_request(client, endpoint, {"traceparent": TRACEPARENT})
