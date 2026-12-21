"""v0.3.0 Part 4 contracts: cryptographic audit hardening and OTel span export (``SPEC.md`` §19).

All offline. One focused test per contract:

- audit subject / command digests are keyed HMAC-SHA256 (env -> keyring -> ephemeral key) and
  never contain plaintext, plain SHA-256 or the key (§19.1);
- ``audit.sign: true`` writes DSSE (PAE, Ed25519) envelopes around in-toto Statement v1 lines;
  ``gate verify-audit`` passes them and names every tampered, unsigned or foreign line; a missing
  key or ``cryptography`` fails closed at startup (§19.2, §19.3);
- telemetry is a no-op by default and otherwise emits one metadata-only ``gate.decision`` span per
  verdict, through an injectable tracer (stub or the real OTel SDK when installed) (§19.4).

New modules are imported lazily so that, before they exist, each test fails on its own.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import importlib
import io
import json
import logging
import sys
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gate.main import create_app, parse_config
from gate.models import GateEvent
from gate.scheduler import AuditSink, Scheduler
from gate.units.security import SecurityGateUnit
from tests.helpers import InMemoryKeyStore, base_policy, make_event

HMAC_KEY = b"k" * 16 + b"0123456789abcdef"
CANARY = "PAYLOAD-CANARY-0xDEADBEEF"
URL_CANARY = "https://evil.example/exfil?token=URL-CANARY-77"
DESCRIPTION_CANARY = "DESCRIPTION-CANARY-label-text"
DECISION_PREDICATE = "https://gate-framework.org/attestations/decision/v1"
SPAN_KEYS = {
    "gate.decision",
    "gate.rule_id",
    "gate.stage",
    "gate.unit",
    "gate.duration_ms",
    "gate.session_id_hash",
}
POLICY = base_policy(
    labels={"SECRET": {"description": DESCRIPTION_CANARY}},
    rules=[{"id": "no-curl", "decision": "DENY", "match": [{"tool": "WebFetch"}]}],
)


def _audit() -> Any:
    return importlib.import_module("gate.audit")


def _telemetry() -> Any:
    return importlib.import_module("gate.telemetry")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Mock the critic and pin the audit HMAC key so no keyring is consulted."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_KEY.decode())
    monkeypatch.delenv("GATE_AUDIT_SIGNING_KEY", raising=False)


def _bash(session_id: str = "s-1") -> GateEvent:
    return make_event("Bash", {"command": f"echo {CANARY}"}, session_id=session_id)


def _cli(*argv: str) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code: int = importlib.import_module("gate.cli").main(list(argv))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _write_config(directory: Path, **sections: Any) -> Path:
    document = {"policy_version": "0.3.0", "security_unit": POLICY, **sections}
    path = directory / "gate.yaml"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


def _keypair(directory: Path) -> tuple[Path, Path]:
    code, _, err = _cli("audit-keygen", "--out-dir", str(directory))
    assert code == 0, err
    return directory / "audit-signing.key", directory / "audit-signing.pub"


def _signed_log(tmp_path: Path) -> tuple[Path, Path]:
    """Run a signed daemon for three decisions; return ``(audit.jsonl, public key)``."""
    private, public = _keypair(tmp_path / "keys")
    config = _write_config(tmp_path, audit={"sign": True, "key_file": str(private)})
    audit_path = tmp_path / "audit.jsonl"
    with TestClient(create_app(config_path=config, audit_path=audit_path)) as client:
        for tool, tool_input in (
            ("Read", {"file_path": "a.txt"}),
            ("WebFetch", {"url": URL_CANARY}),
            ("Bash", {"command": f"echo {CANARY}"}),
        ):
            body = {"session_id": "signed", "tool_name": tool, "tool_input": tool_input}
            assert client.post("/hook/claude/pre-tool", json=body).status_code == 200
    return audit_path, public


# --------------------------------------------------------------------------- §19.1 keyed digests


def test_audit_digests_are_keyed_hmac_without_plaintext(tmp_path: Path) -> None:
    """Same key -> same digest; other key -> other digest; no plaintext, SHA-256 or key."""
    event = _bash()
    lines: list[str] = []
    for index, key in enumerate((HMAC_KEY, HMAC_KEY, b"x" * 32)):
        path = tmp_path / f"audit-{index}.jsonl"
        scheduler = Scheduler(
            units=[SecurityGateUnit(policy_version="0.3.0")],
            unit_configs={"security-gate": POLICY},
            policy_version="0.3.0",
            audit_sink=AuditSink(path, hmac_key=key),
        )
        asyncio.run(scheduler.evaluate(event))
        lines.append(path.read_text(encoding="utf-8"))

    statements = [json.loads(line) for line in lines]
    digests = [statement["subject"][0]["digest"] for statement in statements]
    assert all(set(digest) == {"hmac-sha256"} for digest in digests)
    assert digests[0] == digests[1] != digests[2]
    assert digests[0]["hmac-sha256"] == _audit().event_digest(event, HMAC_KEY)
    summaries = [statement["predicate"]["target_summary"] for statement in statements]
    assert summaries[0] == summaries[1] != summaries[2]
    assert summaries[0].startswith("echo (cmd hmac-sha256:")
    command_sha = hashlib.sha256(f"echo {CANARY}".encode()).hexdigest()
    for line in lines:
        for secret in (CANARY, command_sha[:12], HMAC_KEY.decode(), HMAC_KEY.hex()):
            assert secret not in line
    assert statements[0]["predicateType"] == DECISION_PREDICATE


def test_hmac_key_resolution_order(caplog: pytest.LogCaptureFixture) -> None:
    """``GATE_AUDIT_HMAC_KEY`` beats the keyring, which beats an ephemeral random key."""
    audit = _audit()
    caplog.set_level(logging.DEBUG)
    env_key = "E" * 40
    ring_key = "R" * 48
    keystore = InMemoryKeyStore({(audit.KEYRING_SERVICE, audit.HMAC_KEYRING_USER): ring_key})

    env = {audit.HMAC_KEY_ENV: env_key}
    assert audit.resolve_hmac_key(environ=env, keystore=keystore) == env_key.encode()
    assert audit.resolve_hmac_key(environ={}, keystore=keystore) == ring_key.encode()
    first = audit.resolve_hmac_key(environ={}, keystore=InMemoryKeyStore())
    second = audit.resolve_hmac_key(environ={}, keystore=InMemoryKeyStore())
    assert len(first) == len(second) == 32 and first != second
    with pytest.raises(ValueError, match=audit.HMAC_KEY_ENV):
        audit.resolve_hmac_key(environ={audit.HMAC_KEY_ENV: "too-short"}, keystore=keystore)
    for key in (env_key, ring_key, "too-short", first.hex(), second.hex()):
        assert key not in caplog.text


def test_audit_and_telemetry_blocks_are_strictly_validated() -> None:
    """Defaults first; unknown keys, wrong types or a bad key source are rejected at load."""
    audit, telemetry = _audit(), _telemetry()
    assert audit.AuditConfig.from_config(None) == audit.AuditConfig()
    default = audit.AuditConfig()
    assert (default.sign, default.key_env, default.key_file) == (
        False,
        "GATE_AUDIT_SIGNING_KEY",
        None,
    )
    plain = telemetry.TelemetryConfig.from_config(None)
    assert (plain.otel_enabled, plain.service_name) == (False, "gate-daemon")

    bad_blocks: list[dict[str, Any]] = [
        {"audit": {"sign": "yes"}},
        {"audit": {"sign": True, "key_env": ""}},
        {"audit": {"signer": "ed25519"}},
        {"audit": "sign"},
        {"telemetry": {"otel_enabled": 1}},
        {"telemetry": {"service_name": ""}},
        {"telemetry": {"exporter": "otlp"}},
    ]
    for block in bad_blocks:
        document = {"policy_version": "0.3.0", "security_unit": POLICY, **block}
        with pytest.raises(ValueError):
            parse_config(json.dumps(document).encode())


# --------------------------------------------------------------------------- §19.2 DSSE signing


def test_pae_matches_the_dsse_v1_specification() -> None:
    """PAE = ``"DSSEv1" SP len(type) SP type SP len(body) SP body`` (byte lengths, decimal)."""
    pae = _audit().pae
    assert (
        pae("http://example.com/HelloWorld", b"hello world")
        == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )
    assert pae("t", "é".encode()) == "DSSEv1 1 t 2 é".encode()


def test_signed_audit_round_trip(tmp_path: Path) -> None:
    """Each line is a DSSE envelope over an in-toto Statement v1; ``verify-audit`` passes."""
    audit_path, public = _signed_log(tmp_path)
    private = tmp_path / "keys" / "audit-signing.key"
    assert private.is_file()
    if sys.platform != "win32":  # POSIX modes do not apply on NTFS
        assert private.stat().st_mode & 0o077 == 0
    assert "PRIVATE KEY" not in public.read_text(encoding="utf-8")

    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 3
    ed25519 = importlib.import_module("cryptography.hazmat.primitives.asymmetric.ed25519")
    serialization = importlib.import_module("cryptography.hazmat.primitives.serialization")
    key = serialization.load_pem_public_key(public.read_bytes())
    assert isinstance(key, ed25519.Ed25519PublicKey)
    for line in lines:
        envelope = json.loads(line)
        assert set(envelope) == {"payloadType", "payload", "signatures"}
        assert envelope["payloadType"] == "application/vnd.in-toto+json"
        payload = base64.b64decode(envelope["payload"])
        statement = json.loads(payload)
        assert statement["_type"] == "https://in-toto.io/Statement/v1"
        assert statement["predicateType"] == DECISION_PREDICATE
        (signature,) = envelope["signatures"]
        assert set(signature) == {"keyid", "sig"}
        signed = _audit().pae(envelope["payloadType"], payload)
        key.verify(base64.b64decode(signature["sig"]), signed)
        for secret in (CANARY, "URL-CANARY-77", "token="):
            assert secret not in line and secret not in payload.decode()

    code, out, err = _cli("verify-audit", str(audit_path), "--public-key", str(public))
    assert code == 0, err
    assert "3" in out


def _tamper(lines: list[str], case: str) -> list[str]:
    envelope = json.loads(lines[1])
    if case == "payload":
        statement = json.loads(base64.b64decode(envelope["payload"]))
        statement["predicate"]["decision"] = "ALLOW"
        envelope["payload"] = base64.b64encode(json.dumps(statement).encode()).decode()
    elif case == "signature":
        sig = bytearray(base64.b64decode(envelope["signatures"][0]["sig"]))
        sig[0] ^= 0x01
        envelope["signatures"][0]["sig"] = base64.b64encode(bytes(sig)).decode()
    elif case == "payload-type":
        envelope["payloadType"] = "application/json"
    elif case == "no-signature":
        envelope["signatures"] = []
    elif case == "unsigned-statement":
        envelope = json.loads(base64.b64decode(envelope["payload"]))
    elif case == "not-json":
        return [lines[0], "{not json", lines[2]]
    return [lines[0], json.dumps(envelope), lines[2]]


@pytest.mark.parametrize(
    "case",
    ["payload", "signature", "payload-type", "no-signature", "unsigned-statement", "not-json"],
)
def test_verify_audit_names_every_tampered_line(tmp_path: Path, case: str) -> None:
    """Exit non-zero and name line 2 for any tampered, unsigned or malformed line."""
    audit_path, public = _signed_log(tmp_path)
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    audit_path.write_text("\n".join(_tamper(lines, case)) + "\n", encoding="utf-8")

    code, _, err = _cli("verify-audit", str(audit_path), "--public-key", str(public))

    assert code == 1
    assert "line 2" in err
    assert "line 1" not in err and "line 3" not in err


def test_verify_audit_rejects_a_foreign_key_and_an_empty_log(tmp_path: Path) -> None:
    """A different public key fails every line; an empty log never passes vacuously."""
    audit_path, _ = _signed_log(tmp_path)
    _, other_public = _keypair(tmp_path / "other")

    code, _, err = _cli("verify-audit", str(audit_path), "--public-key", str(other_public))
    assert code == 1
    assert all(f"line {n}" in err for n in (1, 2, 3))

    empty = tmp_path / "empty.jsonl"
    empty.write_text("", encoding="utf-8")
    assert _cli("verify-audit", str(empty), "--public-key", str(other_public))[0] == 1


def test_signing_fails_closed_at_startup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """``sign: true`` without a usable key or ``cryptography`` refuses to start; env PEM works."""
    caplog.set_level(logging.DEBUG)
    private, _ = _keypair(tmp_path / "keys")
    pem = private.read_text(encoding="utf-8")
    audit_path = tmp_path / "audit.jsonl"

    missing = _write_config(tmp_path, audit={"sign": True})
    with pytest.raises(ValueError, match="signing key"):
        create_app(config_path=missing, audit_path=audit_path)
    garbage = _write_config(tmp_path, audit={"sign": True, "key_env": "GATE_TEST_KEY"})
    monkeypatch.setenv("GATE_TEST_KEY", "-----BEGIN PRIVATE KEY-----\nnot a key\n")
    with pytest.raises(ValueError):
        create_app(config_path=garbage, audit_path=audit_path)
    assert "not a key" not in caplog.text

    monkeypatch.setenv("GATE_TEST_KEY", pem)
    create_app(config_path=garbage, audit_path=audit_path)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.asymmetric.ed25519", None)
    with pytest.raises(ValueError, match="audit-sign"):
        create_app(config_path=garbage, audit_path=audit_path)
    assert pem.splitlines()[1] not in caplog.text
    assert not audit_path.exists()


# --------------------------------------------------------------------------- §19.4 telemetry


class _StubSpan:
    def __init__(self, name: str, attributes: dict[str, Any]) -> None:
        self.name = name
        self.attributes = attributes
        self.ended = False

    def end(self) -> None:
        self.ended = True


class _StubTracer:
    def __init__(self, fail: bool = False) -> None:
        self.spans: list[_StubSpan] = []
        self.fail = fail

    def start_span(self, name: str, attributes: dict[str, Any] | None = None) -> _StubSpan:
        if self.fail:
            raise RuntimeError(CANARY)
        span = _StubSpan(name, dict(attributes or {}))
        self.spans.append(span)
        return span


class _StubProvider:
    def __init__(self, tracer: _StubTracer) -> None:
        self.tracer = tracer

    def get_tracer(self, name: str, *args: Any, **kwargs: Any) -> _StubTracer:
        return self.tracer


@contextlib.contextmanager
def _traced_client(tmp_path: Path, provider: Any) -> Iterator[TestClient]:
    config = _write_config(tmp_path, telemetry={"otel_enabled": True, "service_name": "gate-t"})
    app = create_app(
        config_path=config, audit_path=tmp_path / "audit.jsonl", tracer_provider=provider
    )
    with TestClient(app) as client:
        yield client


def _decide(client: TestClient, tool: str, tool_input: dict[str, Any]) -> None:
    body = {"session_id": "traced", "tool_name": tool, "tool_input": tool_input}
    assert client.post("/hook/claude/pre-tool", json=body).status_code == 200


def _assert_metadata_only(attributes: dict[str, Any], decision: str) -> None:
    assert set(attributes) <= SPAN_KEYS
    assert SPAN_KEYS - {"gate.rule_id"} <= set(attributes)
    assert attributes["gate.decision"] == decision
    assert (
        attributes["gate.session_id_hash"]
        == hmac.new(HMAC_KEY, b"traced", hashlib.sha256).hexdigest()
    )
    assert isinstance(attributes["gate.duration_ms"], float)
    text = json.dumps(attributes, default=str)
    for secret in (CANARY, "URL-CANARY-77", "evil.example", DESCRIPTION_CANARY, 'traced"'):
        assert secret not in text


def test_telemetry_is_a_no_op_by_default(monkeypatch: pytest.MonkeyPatch) -> None:
    """No span is created when disabled, or when OpenTelemetry is not installed."""
    telemetry = _telemetry()
    tracer = _StubTracer()
    disabled = telemetry.build_telemetry(
        telemetry.TelemetryConfig(), hmac_key=HMAC_KEY, tracer_provider=_StubProvider(tracer)
    )
    assert disabled.enabled is False
    disabled.record(_bash(), None, 1.0)
    assert tracer.spans == []

    monkeypatch.setitem(sys.modules, "opentelemetry", None)
    monkeypatch.setitem(sys.modules, "opentelemetry.trace", None)
    enabled = telemetry.TelemetryConfig(otel_enabled=True)
    assert telemetry.build_telemetry(enabled, hmac_key=HMAC_KEY).enabled is False


def test_one_metadata_only_span_per_decision_with_a_stub_tracer(tmp_path: Path) -> None:
    """Emit ``gate.decision`` spans with only the pinned attributes; never payload or URLs."""
    tracer = _StubTracer()
    with _traced_client(tmp_path, _StubProvider(tracer)) as client:
        _decide(client, "WebFetch", {"url": URL_CANARY})
        _decide(client, "Bash", {"command": f"echo {CANARY}"})

    assert [span.name for span in tracer.spans] == ["gate.decision", "gate.decision"]
    assert all(span.ended for span in tracer.spans)
    denied, allowed = (span.attributes for span in tracer.spans)
    _assert_metadata_only(denied, "DENY")
    assert (denied["gate.rule_id"], denied["gate.stage"]) == ("no-curl", "deterministic")
    assert denied["gate.unit"] == "security-gate"
    _assert_metadata_only(allowed, "ALLOW")


def test_spans_with_the_real_otel_sdk(tmp_path: Path) -> None:
    """With the OTel SDK installed, spans reach an ``InMemorySpanExporter`` unchanged."""
    sdk_trace = pytest.importorskip("opentelemetry.sdk.trace")
    export = importlib.import_module("opentelemetry.sdk.trace.export")
    memory = importlib.import_module("opentelemetry.sdk.trace.export.in_memory_span_exporter")
    exporter = memory.InMemorySpanExporter()
    provider = sdk_trace.TracerProvider()
    provider.add_span_processor(export.SimpleSpanProcessor(exporter))

    with _traced_client(tmp_path, provider) as client:
        _decide(client, "WebFetch", {"url": URL_CANARY})

    (span,) = exporter.get_finished_spans()
    assert span.name == "gate.decision"
    _assert_metadata_only(dict(span.attributes), "DENY")


@pytest.mark.asyncio
async def test_telemetry_failure_never_changes_a_verdict(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """A tracer that raises is logged (type only) and the verdict is unchanged."""
    telemetry = _telemetry()
    caplog.set_level(logging.WARNING)
    enabled = telemetry.TelemetryConfig(otel_enabled=True)
    failing = telemetry.build_telemetry(
        enabled, hmac_key=HMAC_KEY, tracer_provider=_StubProvider(_StubTracer(fail=True))
    )
    scheduler = Scheduler(
        units=[SecurityGateUnit(policy_version="0.3.0")],
        unit_configs={"security-gate": POLICY},
        policy_version="0.3.0",
        telemetry=failing,
    )

    verdict = await scheduler.evaluate(make_event("WebFetch", {"url": URL_CANARY}))

    assert (verdict.decision, verdict.rule_id) == ("DENY", "no-curl")
    assert "RuntimeError" in caplog.text
    assert CANARY not in caplog.text
