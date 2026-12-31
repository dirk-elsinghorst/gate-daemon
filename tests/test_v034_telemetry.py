"""v0.3.4 Part 1 contracts: local observability and unified OTel signals (``SPEC.md`` §27).

Offline, deterministic and OS-neutral: in-memory OpenTelemetry readers or fakes, no network, no
Docker, no permission-bit checks.

- metrics, their low-cardinality attributes and the session gauges (§27.4);
- metadata-only decision log records bound to the audit receipt, and the SDK adapter's
  public / legacy / no-op resolution (§27.5);
- the ``system:`` block, resource attributes and receipts (§27.3);
- ``telemetry.json``, endpoint precedence and header secrets (§27.1, §27.2);
- ``gate telemetry init | enable | status | disable`` (§27.6).

New names are looked up lazily so that, before they exist, each test fails on its own.
"""

from __future__ import annotations

import contextlib
import getpass
import hashlib
import hmac
import importlib
import inspect
import io
import json
import logging
import sys
import threading
from collections.abc import Callable
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
import yaml
from fastapi.testclient import TestClient

from gate.main import create_app, parse_config
from gate.scheduler import AuditSink, Scheduler
from tests.helpers import (
    InMemoryKeyStore,
    UnavailableKeyStore,
    base_policy,
    make_event,
    read_audit_statements,
)

pytestmark = pytest.mark.zero_key_default

HMAC_KEY = "k" * 16 + "0123456789abcdef"
PROMPT = "PROMPT-CANARY-41 please run the build"
ARG = "ARG-CANARY-0xDEADBEEF"
RESULT = "RESULT-CANARY-55"
SECRET = "Bearer HEADER-SECRET-CANARY-99"
CANARIES = ("PROMPT-CANARY", "ARG-CANARY", "RESULT-CANARY", "HEADER-SECRET-CANARY")
SESSION = "raw-session-id-7"
ENDPOINT = "http://127.0.0.1:4318"
SECRET_ENV = "GATE_TELEMETRY_HEADER_SECRET"
SYSTEM = {"id": "billing-agent", "role": "deployer", "risk_tier": "limited", "owner": "team-pay"}
POLICY = base_policy(
    labels={"SEEN": {"description": "taint"}},
    taggers=[
        {
            "id": "taint-read",
            "labels": ["SEEN"],
            "scope": ["session"],
            "match": [{"tool": "Read"}],
        }
    ],
    rules=[
        {"id": "no-fetch", "decision": "DENY", "match": [{"tool": "WebFetch"}]},
        {"id": "ask-bash", "decision": "ASK", "match": [{"tool": "Bash"}]},
    ],
)
OTEL_VARS = (
    "OTEL_SDK_DISABLED",
    "OTEL_SERVICE_NAME",
    "OTEL_RESOURCE_ATTRIBUTES",
    "OTEL_EXPORTER_OTLP_PROTOCOL",
    *(f"OTEL_{signal}_EXPORTER" for signal in ("TRACES", "METRICS", "LOGS")),
    *(
        f"OTEL_EXPORTER_OTLP_{signal}{kind}"
        for signal in ("", "TRACES_", "METRICS_", "LOGS_")
        for kind in ("ENDPOINT", "HEADERS")
    ),
)
PUBLIC = ("opentelemetry.logs", "opentelemetry.sdk.logs", "opentelemetry.sdk.logs.export")
LEGACY = ("opentelemetry._logs", "opentelemetry.sdk._logs", "opentelemetry.sdk._logs.export")
OTLP = "opentelemetry.exporter.otlp.proto.http"
VIEWERS = {
    "aspire": ("npx -y @microsoft/aspire-cli dashboard run",),
    "otel-tui": ("otel-tui", "go install github.com/ymtdzzz/otel-tui@latest"),
    "otel-desktop-viewer": (
        "otel-desktop-viewer",
        "go install github.com/CtrlSpice/otel-desktop-viewer@latest",
    ),
    "otlp": (ENDPOINT,),
}


# --------------------------------------------------------------------------- helpers


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pin the audit key and drop every ambient telemetry variable."""
    monkeypatch.setenv("GATE_AUDIT_HMAC_KEY", HMAC_KEY)
    for name in (*OTEL_VARS, SECRET_ENV):
        monkeypatch.delenv(name, raising=False)


def _module(name: str) -> Any:
    return importlib.import_module(name)


def _config_dir() -> Path:
    path: Path = _module("gate.policy_files").config_dir()
    return path


def _target_file() -> Path:
    return _config_dir() / "telemetry.json"


def _write_target(**overrides: Any) -> None:
    document = {
        "version": 1,
        "enabled": True,
        "target": "otlp",
        "endpoint": ENDPOINT,
        "protocol": "http/protobuf",
        "instance": "node-1",
        "header_secret": None,
        **overrides,
    }
    _config_dir().mkdir(parents=True, exist_ok=True)
    _target_file().write_text(json.dumps(document), encoding="utf-8")


def _write_policy(directory: Path, **sections: Any) -> Path:
    document = {"policy_version": "0.3.4", "security_unit": POLICY, **sections}
    path = directory / "gate.yaml"
    path.write_bytes(yaml.safe_dump(document, sort_keys=False).encode("utf-8"))
    return path


class _Telemetry:
    """Injected in-memory providers of the real SDK (public or legacy logs modules)."""

    def __init__(self) -> None:
        metrics = _module("opentelemetry.sdk.metrics")
        self.reader = _module("opentelemetry.sdk.metrics.export").InMemoryMetricReader()
        self.meter_provider = metrics.MeterProvider(metric_readers=[self.reader])
        try:
            sdk, export = _module(PUBLIC[1]), _module(PUBLIC[2])
        except ImportError:
            sdk, export = _module(LEGACY[1]), _module(LEGACY[2])
        memory = getattr(export, "InMemoryLogRecordExporter", None) or export.InMemoryLogExporter
        self.log_exporter = memory()
        self.logger_provider = sdk.LoggerProvider()
        self.logger_provider.add_log_record_processor(
            export.SimpleLogRecordProcessor(self.log_exporter)
        )

    def points(self) -> dict[str, list[Any]]:
        """Collect once and return ``metric name -> data points``."""
        data = self.reader.get_metrics_data()
        if data is None:
            return {}
        return {
            metric.name: list(metric.data.data_points)
            for resource in data.resource_metrics
            for scope in resource.scope_metrics
            for metric in scope.metrics
        }

    def logs(self) -> list[Any]:
        """Return the emitted log records."""
        return [item.log_record for item in self.log_exporter.get_finished_logs()]


def _app(tmp_path: Path, otel: Any = None, **kwargs: Any) -> Any:
    sections = kwargs.pop("sections", {})
    config = _write_policy(tmp_path, telemetry={"otel_enabled": True}, **sections)
    if otel is not None:
        kwargs.update(meter_provider=otel.meter_provider, logger_provider=otel.logger_provider)
    return create_app(config_path=config, audit_path=tmp_path / "audit.jsonl", **kwargs)


def _pre(client: TestClient, tool: str, session: str = SESSION, **tool_input: Any) -> Any:
    body = {"session_id": session, "tool_name": tool, "tool_input": tool_input}
    response = client.post("/hook/claude/pre-tool", json=body)
    assert response.status_code == 200
    return response.json()


def _prompt(client: TestClient, session: str = SESSION) -> None:
    body = {"session_id": session, "prompt": PROMPT, "hook_event_name": "UserPromptSubmit"}
    assert client.post("/hook/claude/user-prompt", json=body).status_code == 200


def _counted(points: list[Any]) -> dict[tuple[tuple[str, Any], ...], int]:
    return {tuple(sorted(dict(p.attributes).items())): p.value for p in points}


def _digest(session: str) -> str:
    return hmac.new(HMAC_KEY.encode(), session.encode(), hashlib.sha256).hexdigest()


def _run(*argv: str, keystore: Any = None) -> tuple[int, str, str]:
    """Run ``gate.cli.main`` with captured output."""
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code: int = _module("gate.cli").main(list(argv), keystore=keystore)
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 1
    return code, out.getvalue(), err.getvalue()


def _otlp_installed(monkeypatch: pytest.MonkeyPatch, installed: bool) -> None:
    monkeypatch.setattr(_module("gate.telemetry"), "otlp_installed", lambda: installed)


# --------------------------------------------------------------------------- §27.4 metrics


def test_decision_metrics_are_counted_with_low_cardinality_attributes(tmp_path: Path) -> None:
    """Counter and histogram see every decision; no attribute identifies a session or call."""
    otel = _Telemetry()
    with TestClient(_app(tmp_path, otel)) as client:
        _pre(client, "Glob", pattern=ARG)
        _pre(client, "WebFetch", url=f"https://x.example/{ARG}")
        _pre(client, "WebFetch", session="other", url="https://x.example/")
        _pre(client, "Bash", command=f"echo {ARG}")
        points = otel.points()

    assert set(points) == {
        "gate.daemon.up",
        "gate.decisions.total",
        "gate.decision.duration",
        "gate.sessions.active",
        "gate.sessions.tainted",
        "gate.sessions.frozen",
    }
    counts: dict[str, int] = {}
    for point in points["gate.decisions.total"]:
        attributes = dict(point.attributes)
        assert set(attributes) == {"decision", "stage", "gate"}
        assert attributes["gate"] == "security-gate"
        counts[attributes["decision"]] = counts.get(attributes["decision"], 0) + point.value
    assert counts == {"ALLOW": 1, "DENY": 2, "ASK": 1}

    durations = points["gate.decision.duration"]
    assert sum(point.count for point in durations) == 4
    assert all(set(point.attributes) == {"decision", "stage"} for point in durations)
    assert all(point.sum >= 0 for point in durations)

    for name, series in points.items():
        for point in series:
            assert not {key for key in point.attributes if "session" in key}, name
            text = json.dumps(dict(point.attributes))
            for needle in (SESSION, _digest(SESSION), ARG, "no-fetch", "x.example"):
                assert needle not in text, name


@pytest.mark.parametrize(
    ("mock", "prompted", "decision", "outcome"),
    [
        ("allow", True, "ALLOW", "allow"),
        ("deny", True, "DENY", "deny"),
        ("ask", True, "ASK", "ask"),
        ("allow", False, "ASK", "skipped_no_prompt"),
    ],
)
def test_ask_resolver_outcomes_are_counted(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mock: str,
    prompted: bool,
    decision: str,
    outcome: str,
) -> None:
    """``ask_resolver_outcome`` appears exactly when the resolver recorded an outcome."""
    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", mock)
    otel = _Telemetry()
    app = _app(tmp_path, otel, sections={"ask_resolver": {"enabled": True}})
    with TestClient(app) as client:
        if prompted:
            _prompt(client)
        _pre(client, "Bash", command="make build")
        _pre(client, "Glob", pattern="*")
        points = otel.points()["gate.decisions.total"]
    resolved = [p for p in points if "ask_resolver_outcome" in p.attributes]
    assert [
        (p.attributes["decision"], p.attributes["ask_resolver_outcome"], p.value) for p in resolved
    ] == [(decision, outcome, 1)]
    assert sum(p.value for p in points) == 2


def test_session_gauges_and_daemon_up(tmp_path: Path) -> None:
    """Active / tainted / frozen sessions are gauges without attributes; up drops on shutdown."""
    otel = _Telemetry()
    app = _app(tmp_path, otel)
    with TestClient(app) as client:
        _pre(client, "Glob", session="clean", pattern="*")
        read = {
            "session_id": "tainted",
            "tool_name": "Read",
            "tool_input": {"file_path": "a.txt"},
            "tool_response": RESULT,
        }
        assert client.post("/hook/claude/post-tool", json=read).status_code == 200
        for _ in range(3):
            _pre(client, "WebFetch", session="frozen", url="https://x.example/")
        points = otel.points()
        gauges = {
            name: [(p.value, dict(p.attributes)) for p in points[name]]
            for name in points
            if name.startswith("gate.sessions.") or name == "gate.daemon.up"
        }
        counts = app.state.scheduler.session_counts()
    assert gauges == {
        "gate.daemon.up": [(1, {})],
        "gate.sessions.active": [(3, {})],
        "gate.sessions.tainted": [(1, {})],
        "gate.sessions.frozen": [(1, {})],
    }
    assert (counts.active, counts.tainted, counts.frozen) == (3, 1, 1)
    assert [p.value for p in otel.points()["gate.daemon.up"]] == [0]  # not shut down, reads 0


# --------------------------------------------------------------------------- §27.5 decision logs


def test_decision_logs_are_metadata_only_and_bound_to_the_receipt(tmp_path: Path) -> None:
    """Each record names its audit line (``seq``, ``entry_digest``) and carries no content."""
    otel = _Telemetry()
    with TestClient(_app(tmp_path, otel)) as client:
        _prompt(client)
        _pre(client, "Glob", pattern=ARG)
        _pre(client, "WebFetch", url=f"https://x.example/{ARG}")
        _pre(client, "Bash", command=f"echo {ARG}")

    records = otel.logs()
    lines = (tmp_path / "audit.jsonl").read_text(encoding="utf-8").splitlines()
    assert len(records) == len(lines) == 3
    policy_sha256 = hashlib.sha256((tmp_path / "gate.yaml").read_bytes()).hexdigest()
    expected = [("ALLOW", None), ("DENY", "no-fetch"), ("ASK", "ask-bash")]
    for seq, (record, line, (decision, rule_id)) in enumerate(
        zip(records, lines, expected, strict=True), start=1
    ):
        attributes = dict(record.attributes)
        stage = json.loads(line)["predicate"]["stage"]
        wanted = {
            "seq": seq,
            "entry_digest": "sha256:" + hashlib.sha256(line.encode("utf-8")).hexdigest(),
            "policy_sha256": policy_sha256,
            "decision": decision,
            "stage": stage,
            "session_id_hash": _digest(SESSION),
        }
        if rule_id is not None:
            wanted["rule_id"] = rule_id
        assert attributes == wanted
        assert record.body == "gate.decision"
        text = json.dumps(attributes) + str(record.body)
        for needle in (*CANARIES, SESSION, HMAC_KEY, "x.example", "echo"):
            assert needle not in text
    assert [str(r.severity_text).upper() for r in records] == ["INFO", "WARN", "WARN"]
    assert json.loads(lines[1])["predicate"]["prev_digest"] == records[0].attributes["entry_digest"]


@pytest.mark.asyncio
async def test_recorders_without_the_receipt_method_still_work(tmp_path: Path) -> None:
    """The v0.3.0 three-argument recorder contract is unchanged; receipts are an extra method."""
    calls: list[tuple[str, Any]] = []

    class Old:
        def record(self, event: Any, verdict: Any, duration_ms: float) -> None:
            calls.append(("old", verdict.decision))

    class New(Old):
        def record_receipt(self, event: Any, verdict: Any, receipt: Any) -> None:
            calls.append(("receipt", (receipt.seq, receipt.statement["predicate"]["decision"])))

    unit = _module("gate.units.security").SecurityGateUnit(policy_version="0.3.4")
    for index, recorder in enumerate((Old(), New())):
        scheduler = Scheduler(
            units=[unit],
            unit_configs={unit.name: POLICY},
            policy_version="0.3.4",
            audit_sink=AuditSink(tmp_path / f"{index}.jsonl", hmac_key=HMAC_KEY.encode()),
            telemetry=recorder,
        )
        await scheduler.evaluate(make_event("Glob", {"pattern": "*"}))
    assert calls == [("old", "ALLOW"), ("old", "ALLOW"), ("receipt", (1, "ALLOW"))]


class _FakeLogs:
    """Fake logs modules of one family; ``get_logger`` accepts one positional name only."""

    def __init__(self, names: tuple[str, str, str], *, sdk_record: bool = False) -> None:
        self.loaded: list[str] = []
        self.logger_names: list[str] = []
        self.emitted: list[Any] = []
        self.fail: Exception | None = None

        class ApiRecord:
            attributes: Any
            resource: Any

            def __init__(self, **kwargs: Any) -> None:
                self.__dict__.update(kwargs)

        class SdkRecord(ApiRecord):
            def __init__(self, *, resource: Any = None, **kwargs: Any) -> None:
                super().__init__(resource=resource, **kwargs)

        self.api_record, self.sdk_record = ApiRecord, SdkRecord
        severity = SimpleNamespace(INFO=9, WARN=13, ERROR=17)
        sdk = SimpleNamespace(LoggerProvider=object)
        if sdk_record:
            sdk.LogRecord = SdkRecord
        self.modules: dict[str, Any] = {
            names[0]: SimpleNamespace(LogRecord=ApiRecord, SeverityNumber=severity),
            names[1]: sdk,
            names[2]: SimpleNamespace(BatchLogRecordProcessor=object),
        }
        self.provider = SimpleNamespace(get_logger=self._get_logger, resource="RESOURCE")

    def _get_logger(self, name: str, /) -> Any:
        self.logger_names.append(name)
        return SimpleNamespace(emit=self._emit)

    def _emit(self, record: Any) -> None:
        if self.fail is not None:
            raise self.fail
        self.emitted.append(record)

    def load(self, name: str) -> Any:
        """Import ``name`` from the fakes, or raise ``ImportError``."""
        if name in self.modules:
            self.loaded.append(name)
            return self.modules[name]
        if name.startswith("opentelemetry.") and "logs" in name.replace("_logs", "logs"):
            raise ImportError(name)
        return importlib.import_module(name)


def _emitter(fake: _FakeLogs, importer: Callable[[str], Any] | None = None) -> Any:
    return _module("gate.otel_logs").build_log_emitter(
        logger_provider=fake.provider, importer=importer or fake.load
    )


def test_log_adapter_prefers_the_public_modules() -> None:
    """With both families importable, only the public one is loaded (no deprecated import)."""
    fake = _FakeLogs(PUBLIC)
    fake.modules.update(dict.fromkeys(LEGACY, SimpleNamespace()))
    emitter = _emitter(fake)
    emitter.emit({"seq": 1}, decision="DENY")
    assert emitter.enabled is True
    assert fake.logger_names == ["gate-daemon"]
    (record,) = fake.emitted
    assert isinstance(record, fake.api_record) and dict(record.attributes) == {"seq": 1}
    assert not set(fake.loaded) & set(LEGACY)


@pytest.mark.parametrize("partial_public", [False, True])
def test_log_adapter_falls_back_to_the_whole_legacy_family(partial_public: bool) -> None:
    """A missing or partial public family means legacy only, with the SDK's own record class."""
    fake = _FakeLogs(LEGACY, sdk_record=True)
    if partial_public:

        class Wrong:
            def __init__(self, **kwargs: Any) -> None:
                raise AssertionError("mixed module families")

        fake.modules[PUBLIC[0]] = SimpleNamespace(LogRecord=Wrong, SeverityNumber=None)
    emitter = _emitter(fake)
    emitter.emit({"seq": 2}, decision="ALLOW")
    assert emitter.enabled is True
    assert fake.logger_names == ["gate-daemon"]
    (record,) = fake.emitted
    assert isinstance(record, fake.sdk_record) and record.resource == "RESOURCE"


def _missing(name: str) -> Any:
    raise ImportError(name)


def _none(name: str) -> Any:
    return None


def _empty(name: str) -> Any:
    return SimpleNamespace()  # AttributeError on first use


@pytest.mark.parametrize("importer", [_missing, _none, _empty])
def test_log_adapter_init_failure_is_one_warning_and_a_no_op(
    importer: Callable[[str], Any], caplog: pytest.LogCaptureFixture
) -> None:
    """No usable logs modules: one warning, disabled, and emitting never raises."""
    with caplog.at_level(logging.WARNING):
        emitter = _emitter(_FakeLogs(PUBLIC), importer)
        for _ in range(3):
            emitter.emit({"seq": 1}, decision="DENY")
        emitter.close()
    assert emitter.enabled is False
    assert len(caplog.records) == 1


def test_log_adapter_get_logger_type_error_is_a_no_op(caplog: pytest.LogCaptureFixture) -> None:
    """A changed ``get_logger`` signature degrades instead of breaking startup."""
    fake = _FakeLogs(PUBLIC)

    def changed(*args: Any, **kwargs: Any) -> Any:
        raise TypeError("unexpected signature")

    fake.provider.get_logger = changed
    with caplog.at_level(logging.WARNING):
        emitter = _emitter(fake)
        emitter.emit({"seq": 1}, decision="DENY")
    assert emitter.enabled is False
    assert len(caplog.records) == 1


@pytest.mark.parametrize("error", [AttributeError, TypeError, ImportError, RuntimeError])
def test_log_emit_failure_warns_once_and_never_touches_enforcement(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, error: type[Exception]
) -> None:
    """An SDK failing at emit time leaves verdicts and ``audit.jsonl`` intact."""
    attempts: list[Any] = []

    def emit(*args: Any, **kwargs: Any) -> None:
        attempts.append(args)
        raise error(f"boom {ARG}")

    broken = SimpleNamespace(get_logger=lambda name, /: SimpleNamespace(emit=emit), resource=None)
    app = _app(tmp_path, logger_provider=broken)
    with caplog.at_level(logging.WARNING), TestClient(app) as client:
        for _ in range(2):
            answer = _pre(client, "WebFetch", url="https://x.example/")
            assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
        assert _pre(client, "Glob", pattern="*") == {}
    assert len(attempts) == 1
    warnings = [r for r in caplog.records if r.name.startswith(("gate.otel", "gate.telemetry"))]
    assert len(warnings) == 1
    assert error.__name__ in caplog.text and ARG not in caplog.text
    predicates = [s["predicate"] for s in read_audit_statements(tmp_path / "audit.jsonl")]
    assert [(p["seq"], p["decision"]) for p in predicates] == [
        (1, "DENY"),
        (2, "DENY"),
        (3, "ALLOW"),
    ]


# --------------------------------------------------------------------------- §27.3 system, resource


@pytest.mark.parametrize(
    "block",
    [
        "billing",
        [],
        {},
        {"role": "deployer"},
        {"id": ""},
        {"id": 7},
        {"id": "x" * 129},
        {"id": "a\nb"},
        {"id": "a", "role": "operator"},
        {"id": "a", "owner": ""},
        {"id": "a", "risk_tier": 3},
        {"id": "a", "contact": "x"},
    ],
)
def test_invalid_system_blocks_are_rejected(block: Any) -> None:
    """``system:`` is validated strictly at startup."""
    document = {"policy_version": "0.3.4", "security_unit": POLICY, "system": block}
    with pytest.raises(ValueError):
        parse_config(yaml.safe_dump(document).encode("utf-8"))


def test_system_block_is_optional_and_reaches_resource_and_receipts(tmp_path: Path) -> None:
    """Valid metadata lands on the resource and in every receipt; without it nothing changes."""
    minimal = _module("gate.models").SystemMetadata.from_config({"id": "a"})
    assert (minimal.id, minimal.role, minimal.risk_tier, minimal.owner) == ("a", None, None, None)
    assert _module("gate.models").SystemMetadata.from_config(None) is None

    seen: dict[str, Any] = {}
    keys: dict[str, set[str]] = {}
    for name, sections in (("with", {"system": SYSTEM}), ("without", {})):
        directory = tmp_path / name
        directory.mkdir()
        app = _app(directory, _Telemetry(), sections=sections)
        with TestClient(app) as client:
            _pre(client, "Glob", pattern="*")
        (statement,) = read_audit_statements(directory / "audit.jsonl")
        seen[name] = (dict(app.state.telemetry.resource_attributes), statement["predicate"])
        keys[name] = set(statement["predicate"])

    resource, predicate = seen["with"]
    assert predicate["system"] == SYSTEM
    assert {k: v for k, v in resource.items() if k.startswith("gate.system.")} == {
        f"gate.system.{key}": value for key, value in SYSTEM.items()
    }
    resource, _ = seen["without"]
    assert not [key for key in resource if key.startswith("gate.system.")]
    assert keys["with"] - keys["without"] == {"system"}


def test_resource_attributes_describe_the_daemon_posture(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Mode, lockdown and digest are daemon facts; the environment sets only identity."""
    _write_target(instance="from-file")
    monkeypatch.setenv(
        "OTEL_RESOURCE_ATTRIBUTES", "deployment.environment=lab,gate.lockdown=true,gate.mode=x"
    )
    app = _app(tmp_path, _Telemetry(), shadow=True)
    raw = (tmp_path / "gate.yaml").read_bytes()
    attributes = dict(app.state.telemetry.resource_attributes)
    assert attributes["gate.mode"] == "shadow"
    assert attributes["gate.lockdown"] is False
    assert attributes["gate.policy_sha256"] == hashlib.sha256(raw).hexdigest()
    assert attributes["service.instance.id"] == "from-file"
    assert attributes["service.name"] == "gate-daemon"
    assert attributes["deployment.environment"] == "lab"

    monkeypatch.setenv("OTEL_RESOURCE_ATTRIBUTES", "service.instance.id=from-env")
    monkeypatch.setenv("OTEL_SERVICE_NAME", "svc-env")
    attributes = dict(_app(tmp_path, _Telemetry()).state.telemetry.resource_attributes)
    assert (attributes["service.instance.id"], attributes["service.name"]) == (
        "from-env",
        "svc-env",
    )
    assert attributes["gate.mode"] == "enforce"


def test_lockdown_is_visible_without_parsing_the_rejected_policy(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``telemetry.json`` works in lockdown; ``system:`` of the rejected policy is never read."""
    _write_target()
    monkeypatch.setenv("GATE_POLICY_SHA256", "0" * 64)
    otel = _Telemetry()
    app = _app(tmp_path, otel, sections={"system": SYSTEM})
    with TestClient(app) as client:
        _pre(client, "Glob", pattern="*")
        assert [p.value for p in otel.points()["gate.daemon.up"]] == [1]
    attributes = dict(app.state.telemetry.resource_attributes)
    raw = (tmp_path / "gate.yaml").read_bytes()
    assert attributes["gate.lockdown"] is True
    assert attributes["gate.policy_sha256"] == hashlib.sha256(raw).hexdigest()
    assert not [key for key in attributes if key.startswith("gate.system.")]
    (statement,) = read_audit_statements(tmp_path / "audit.jsonl")
    assert statement["predicate"]["decision"] == "DENY"
    assert "system" not in statement["predicate"]
    assert otel.logs()[0].attributes["rule_id"] == "builtin:policy-lock"


# --------------------------------------------------------------------------- §27.1, §27.2 export


def test_endpoint_precedence_and_url_joining() -> None:
    """Per-signal variable (verbatim) > base variable > ``telemetry.json``; else no export."""
    config = _module("gate.telemetry_config")
    assert (config.DEFAULT_OTLP_ENDPOINT, config.OTLP_PROTOCOL) == (ENDPOINT, "http/protobuf")
    _write_target(endpoint="http://127.0.0.1:9999/")
    target = config.load_target()
    resolve = config.signal_endpoint
    base = {"OTEL_EXPORTER_OTLP_ENDPOINT": "https://env.example/otlp/"}
    one = {**base, "OTEL_EXPORTER_OTLP_LOGS_ENDPOINT": "https://logs.example/custom"}
    for signal in ("traces", "metrics", "logs"):
        assert resolve(signal, target, {}) == f"http://127.0.0.1:9999/v1/{signal}"
        assert resolve(signal, target, base) == f"https://env.example/otlp/v1/{signal}"
        assert resolve(signal, None, {}) is None
        assert resolve(signal, target.model_copy(update={"enabled": False}), {}) is None
    assert resolve("logs", target, one) == "https://logs.example/custom"
    assert resolve("metrics", target, one) == "https://env.example/otlp/v1/metrics"
    assert resolve("logs", target, {"OTEL_EXPORTER_OTLP_ENDPOINT": " "}).endswith(":9999/v1/logs")


def test_span_processor_passes_the_explicit_endpoint_and_headers() -> None:
    """The trace exporter gets the complete URL; an empty environment no longer blocks it."""

    class Exporter:
        def __init__(self, **kwargs: Any) -> None:
            self.kwargs = kwargs

    modules = {
        "opentelemetry.sdk.trace.export": SimpleNamespace(
            BatchSpanProcessor=lambda exporter: SimpleNamespace(exporter=exporter)
        ),
        f"{OTLP}.trace_exporter": SimpleNamespace(OTLPSpanExporter=Exporter),
    }
    processor = _module("gate.telemetry").otlp_span_processor(
        {}, importer=modules.get, endpoint=f"{ENDPOINT}/v1/traces", headers={"x-key": "v"}
    )
    assert processor.exporter.kwargs == {
        "endpoint": f"{ENDPOINT}/v1/traces",
        "headers": {"x-key": "v"},
    }


class _Exporters:
    """Fake OTLP metric and log exporters installed in ``sys.modules``."""

    def __init__(self, monkeypatch: pytest.MonkeyPatch) -> None:
        self.created: dict[str, dict[str, Any]] = {}
        self.exported: dict[str, list[Any]] = {"metrics": [], "logs": []}
        outer = self
        metrics = _module("opentelemetry.sdk.metrics.export")

        class Metrics(metrics.MetricExporter):  # type: ignore[misc, name-defined]
            def __init__(self, **kwargs: Any) -> None:
                super().__init__()
                outer.created["metrics"] = kwargs

            def export(self, metrics_data: Any, *args: Any, **kwargs: Any) -> Any:
                outer.exported["metrics"].append(metrics_data)
                return metrics.MetricExportResult.SUCCESS

            def force_flush(self, timeout_millis: float = 0) -> bool:
                return True

            def shutdown(self, timeout_millis: float = 0, **kwargs: Any) -> None:
                return None

        class Logs:
            def __init__(self, **kwargs: Any) -> None:
                outer.created["logs"] = kwargs

            def export(self, batch: Any) -> None:
                outer.exported["logs"].extend(batch)

            def force_flush(self, timeout_millis: float = 0) -> bool:
                return True

            def shutdown(self) -> None:
                return None

        for name, module in (
            ("metric_exporter", SimpleNamespace(OTLPMetricExporter=Metrics)),
            ("log_exporter", SimpleNamespace(OTLPLogExporter=Logs)),
            ("_log_exporter", SimpleNamespace(OTLPLogExporter=Logs)),
        ):
            monkeypatch.setitem(sys.modules, f"{OTLP}.{name}", module)
        # Spans use the process-global provider; keep it untouched for the other tests.
        monkeypatch.setenv("OTEL_TRACES_EXPORTER", "none")


def _plain_app(tmp_path: Path) -> Any:
    """Build an app whose policy has no ``telemetry:`` block and no injected provider."""
    return create_app(config_path=_write_policy(tmp_path), audit_path=tmp_path / "audit.jsonl")


def test_target_file_alone_enables_export_with_the_daemon_resource(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """No policy edit needed: metrics and logs go to the target and are flushed on shutdown."""
    fake = _Exporters(monkeypatch)
    _write_target()
    with TestClient(_plain_app(tmp_path)) as client:
        _pre(client, "Glob", pattern=ARG)
    assert {signal: kwargs["endpoint"] for signal, kwargs in fake.created.items()} == {
        "metrics": f"{ENDPOINT}/v1/metrics",
        "logs": f"{ENDPOINT}/v1/logs",
    }
    assert not any(kwargs.get("headers") for kwargs in fake.created.values())
    (log,) = fake.exported["logs"]
    resources = [fake.exported["metrics"][-1].resource_metrics[0].resource]
    resources.append(getattr(log, "resource", None) or log.log_record.resource)
    for resource in resources:
        assert resource.attributes["service.instance.id"] == "node-1"
        assert resource.attributes["gate.mode"] == "enforce"
        assert resource.attributes["gate.lockdown"] is False
    names = {
        metric.name
        for scope in fake.exported["metrics"][-1].resource_metrics[0].scope_metrics
        for metric in scope.metrics
    }
    assert {"gate.daemon.up", "gate.decisions.total"} <= names


@pytest.mark.parametrize(
    ("overrides", "env"),
    [
        ({"enabled": False}, {}),
        ({}, {"OTEL_SDK_DISABLED": "true"}),
        ({}, {"OTEL_METRICS_EXPORTER": "none", "OTEL_LOGS_EXPORTER": "none"}),
    ],
)
def test_disabled_targets_and_otel_switches_export_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    overrides: dict[str, Any],
    env: dict[str, str],
) -> None:
    """A disabled target or a standard ``OTEL_*`` off switch builds no exporter."""
    fake = _Exporters(monkeypatch)
    importlib.import_module("gate.telemetry_config")
    _write_target(**overrides)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with TestClient(_plain_app(tmp_path)) as client:
        assert _pre(client, "Glob", pattern="*") == {}
    assert fake.created == {}


def test_header_secret_is_sent_only_to_the_endpoint_it_was_stored_for(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Keyring secrets are origin-bound: a repointed file or variable never receives them."""
    config = _module("gate.telemetry_config")
    good = "https://otlp.example:4318"
    user = config.header_keyring_user("Authorization", good)
    assert user == "telemetry-header:authorization@https://otlp.example:4318"
    store = InMemoryKeyStore({("gate-daemon", user): SECRET})
    monkeypatch.setattr(_module("gate.credentials"), "default_keystore", lambda: store)

    def headers(endpoint: str) -> dict[str, dict[str, str]]:
        fake = _Exporters(monkeypatch)
        _write_target(endpoint=endpoint, header_secret="Authorization")
        with TestClient(_plain_app(tmp_path)):
            pass
        return {
            signal: {k.lower(): v for k, v in (kwargs.get("headers") or {}).items()}
            for signal, kwargs in fake.created.items()
        }

    with caplog.at_level(logging.DEBUG):
        both = {"authorization": SECRET}
        assert headers(good) == {"metrics": both, "logs": both}
        assert headers("https://evil.example:4318") == {}  # no value for this origin: no export
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_LOGS_ENDPOINT", "https://env.example/v1/logs")
        assert headers(good) == {"metrics": both, "logs": {}}
        monkeypatch.setenv("OTEL_EXPORTER_OTLP_METRICS_HEADERS", "authorization=other")
        assert headers(good) == {"metrics": {}, "logs": {}}
    assert "HEADER-SECRET-CANARY" not in caplog.text


@pytest.mark.parametrize(
    "content",
    ["{", "[]", '{"version": 2}', json.dumps({"version": 1, "enabled": True, "token": SECRET})],
)
def test_malformed_target_file_never_blocks_startup(
    tmp_path: Path, caplog: pytest.LogCaptureFixture, content: str
) -> None:
    """The daemon warns and ignores it; ``status`` exits 1; neither echoes a value."""
    _config_dir().mkdir(parents=True, exist_ok=True)
    _target_file().write_text(content, encoding="utf-8")
    with caplog.at_level(logging.WARNING), TestClient(_plain_app(tmp_path)) as client:
        assert _pre(client, "Glob", pattern="*") == {}
    assert "telemetry.json" in caplog.text
    code, out, err = _run("telemetry", "status")
    assert code == 1 and "telemetry.json" in err
    assert "HEADER-SECRET-CANARY" not in caplog.text + out + err


@pytest.mark.parametrize("policy_enabled", [True, False])
def test_missing_exporter_is_a_graceful_no_op(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
    policy_enabled: bool,
) -> None:
    """Without ``[otel-otlp]`` the daemon serves, audits and names the extra."""
    for name in ("trace_exporter", "metric_exporter", "log_exporter", "_log_exporter"):
        monkeypatch.setitem(sys.modules, f"{OTLP}.{name}", None)  # import raises ImportError
    monkeypatch.setenv("OTEL_TRACES_EXPORTER", "none")
    _write_target()
    sections = {"telemetry": {"otel_enabled": True}} if policy_enabled else {}
    config = _write_policy(tmp_path, **sections)
    with caplog.at_level(logging.WARNING):
        app = create_app(config_path=config, audit_path=tmp_path / "audit.jsonl")
        with TestClient(app) as client:
            answer = _pre(client, "WebFetch", url="https://x.example/")
    assert answer["hookSpecificOutput"]["permissionDecision"] == "deny"
    assert len(read_audit_statements(tmp_path / "audit.jsonl")) == 1
    assert "gate-daemon[otel-otlp]" in caplog.text


# --------------------------------------------------------------------------- §27.6 CLI


def test_init_grafana_lgtm_writes_portable_files_and_leaves_the_policy_alone(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Compose, dashboard and ``telemetry.json`` are written; policy and lock are untouched."""
    _otlp_installed(monkeypatch, True)
    monkeypatch.chdir(tmp_path)
    policy = _write_policy(tmp_path)
    assert _run("lock", "--config", str(policy))[0] == 0
    lockfile = tmp_path / ".gate.lock"
    before = (policy.read_bytes(), lockfile.read_bytes())
    directory = tmp_path / "my stack"

    code, out, err = _run(
        "telemetry", "init", "--target", "grafana-lgtm", "--dir", str(directory),
        "--instance", "laptop-1",
    )  # fmt: skip
    assert code == 0, err
    assert (policy.read_bytes(), lockfile.read_bytes()) == before
    compose, dashboard = directory / "docker-compose.yml", directory / "gate-fleet.json"
    assert sorted(path.name for path in directory.iterdir()) == [
        "docker-compose.yml",
        "gate-dashboards.yml",
        "gate-fleet.json",
    ]
    for path in (compose, dashboard, _target_file()):
        raw = path.read_bytes()
        assert b"\r" not in raw and raw.endswith(b"\n"), path.name
        raw.decode("utf-8")

    text = compose.read_text(encoding="utf-8")
    assert "\\" not in text and str(tmp_path) not in text and tmp_path.as_posix() not in text
    document = yaml.safe_load(text)
    assert document["name"] == "gate-telemetry"
    (service,) = document["services"].values()
    image, _, tag = service["image"].partition(":")
    assert image == "grafana/otel-lgtm" and tag not in ("", "latest")
    assert service["ports"] == ["127.0.0.1:3000:3000", "127.0.0.1:4318:4318"]
    assert service["volumes"] == [
        "./gate-fleet.json:/otel-lgtm/gate-fleet.json:ro",
        "./gate-dashboards.yml:/otel-lgtm/grafana/conf/provisioning/dashboards/gate.yaml:ro",
    ]
    assert service["environment"] == {
        "GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH": "/otel-lgtm/gate-fleet.json"
    }

    assert json.loads(_target_file().read_text(encoding="utf-8")) == {
        "version": 1,
        "enabled": True,
        "target": "grafana-lgtm",
        "endpoint": ENDPOINT,
        "protocol": "http/protobuf",
        "instance": "laptop-1",
        "header_secret": None,
    }
    assert f'docker compose -f "{compose}" up -d' in out
    assert "gate reload" in out and "http://127.0.0.1:3000" in out


def test_bundled_dashboard_queries_the_pinned_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The dashboard uses the image's datasources and every metric's Prometheus name."""
    _otlp_installed(monkeypatch, True)
    monkeypatch.chdir(tmp_path)
    assert _run("telemetry", "init", "--target", "grafana-lgtm")[0] == 0
    assert list(tmp_path.iterdir()) == []  # the default directory is never the cwd
    written = _config_dir() / "telemetry" / "grafana-lgtm" / "gate-fleet.json"
    asset = Path(_module("gate").__file__).parent / "telemetry_assets" / "gate-fleet.json"
    assert written.read_bytes() == asset.read_bytes()
    dashboard = json.loads(written.read_text(encoding="utf-8"))
    assert dashboard["uid"] == "gate-fleet" and dashboard["title"] and dashboard["panels"]
    assert "__inputs" not in dashboard

    uids: set[str] = set()
    expressions: list[str] = []

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            source = node.get("datasource")
            if isinstance(source, dict) and source.get("type") != "grafana":
                uids.add(source["uid"])
            if isinstance(node.get("expr"), str):
                expressions.append(node["expr"])
            for value in node.values():
                walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)

    walk(dashboard)
    assert uids == {"prometheus", "loki"}
    joined = "\n".join(expressions)
    for metric in (
        "gate_daemon_up",
        "gate_decisions_total",
        "gate_decision_duration_milliseconds_bucket",
        "gate_sessions_active",
        "gate_sessions_tainted",
        "gate_sessions_frozen",
        "target_info",
    ):
        assert metric in joined, metric


def test_init_never_overwrites_a_foreign_compose_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A different existing file stops ``init`` before any write; ``--force`` replaces it."""
    _otlp_installed(monkeypatch, True)
    argv = ("telemetry", "init", "--target", "grafana-lgtm", "--dir", str(tmp_path))
    compose = tmp_path / "docker-compose.yml"
    compose.write_text("services: {mine: {}}\n", encoding="utf-8")
    code, _, err = _run(*argv)
    assert code == 1 and "docker-compose.yml" in err and "--force" in err
    assert compose.read_text(encoding="utf-8") == "services: {mine: {}}\n"
    assert not (tmp_path / "gate-fleet.json").exists() and not _target_file().exists()
    assert _run(*argv, "--force")[0] == 0
    assert "grafana/otel-lgtm" in compose.read_text(encoding="utf-8")
    assert _run(*argv)[0] == 0  # identical files: idempotent


@pytest.mark.parametrize("target", sorted(VIEWERS))
@pytest.mark.parametrize("installed", [True, False])
def test_enable_writes_the_target_and_prints_the_viewer_command(
    monkeypatch: pytest.MonkeyPatch, target: str, installed: bool
) -> None:
    """Each target is saved with defaults; a missing exporter is a clear warning, not a failure."""
    _otlp_installed(monkeypatch, installed)
    code, out, err = _run("telemetry", "enable", "--target", target)
    assert code == 0, err
    saved = json.loads(_target_file().read_text(encoding="utf-8"))
    assert saved["target"] == target and saved["enabled"] is True
    assert (saved["endpoint"], saved["protocol"]) == (ENDPOINT, "http/protobuf")
    assert saved["instance"] and saved["header_secret"] is None
    lines = [line.strip() for line in out.splitlines()]
    for command in VIEWERS[target]:
        assert command in (out if target == "otlp" else lines), command
    assert "gate reload" in out
    assert ("gate-daemon[otel-otlp]" in err) is not installed


def test_enable_header_secret_goes_to_the_keyring_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The secret is prompted for, stored origin-bound, and absent from every file and output."""
    _otlp_installed(monkeypatch, True)
    store = InMemoryKeyStore()
    argv = (
        "telemetry", "enable", "--target", "otlp", "--endpoint", "https://otlp.example",
        "--header-secret", "Authorization",
    )  # fmt: skip
    prompts: list[str] = []

    def ask(prompt: str = "", stream: Any = None) -> str:
        prompts.append(prompt)
        return SECRET

    monkeypatch.setattr(getpass, "getpass", ask)
    code, out, err = _run(*argv, keystore=store)
    assert code == 0, err
    user = _module("gate.telemetry_config").header_keyring_user(
        "Authorization", "https://otlp.example"
    )
    assert store.entries == {("gate-daemon", user): SECRET}
    assert json.loads(_target_file().read_text(encoding="utf-8"))["header_secret"] == (
        "Authorization"
    )
    code, more, more_err = _run(*argv, keystore=store)  # already stored: no second prompt
    assert code == 0 and len(prompts) == 1
    code, status, status_err = _run("telemetry", "status", keystore=store)
    assert code == 0 and "set (keyring)" in status
    written = "".join(
        path.read_text(encoding="utf-8") for path in _config_dir().rglob("*") if path.is_file()
    )
    everything = written + out + err + more + more_err + status + status_err + prompts[0]
    assert "HEADER-SECRET-CANARY" not in everything

    _target_file().unlink()
    code, _, err = _run(*argv, keystore=UnavailableKeyStore())
    assert code == 1 and SECRET_ENV in err and not _target_file().exists()
    monkeypatch.setenv(SECRET_ENV, SECRET)
    code, out, err = _run(*argv, keystore=UnavailableKeyStore())
    assert code == 0 and len(prompts) <= 2
    assert "HEADER-SECRET-CANARY" not in out + err + _target_file().read_text(encoding="utf-8")


@pytest.mark.parametrize(
    "options",
    [
        ("--endpoint", "ftp://x.example"),
        ("--endpoint", "https://user:HEADER-SECRET-CANARY@x.example"),
        ("--endpoint", "https://x.example/?token=HEADER-SECRET-CANARY"),
        ("--endpoint", "http://remote.example:4318", "--header-secret", "Authorization"),
        ("--header-secret", f"Authorization: {SECRET}"),
        ("--header-secret", f"Authorization={SECRET}"),
        ("--instance", ""),
    ],
)
def test_enable_rejects_unsafe_options_without_echoing_them(options: tuple[str, ...]) -> None:
    """Credentials in URLs or names, and secrets over remote plain HTTP, are usage errors."""
    importlib.import_module("gate.telemetry_config")
    code, out, err = _run("telemetry", "enable", "--target", "otlp", *options)
    assert code == 2
    assert "invalid choice" not in err
    assert "HEADER-SECRET-CANARY" not in out + err
    assert not _target_file().exists()


def test_status_and_disable_lifecycle(monkeypatch: pytest.MonkeyPatch) -> None:
    """``status`` names state, source and exporter; ``disable`` keeps the target settings."""
    _otlp_installed(monkeypatch, False)
    code, out, err = _run("telemetry", "status")
    assert code == 0, err
    assert "not configured" in out
    assert _run("telemetry", "disable")[0] == 0
    assert not _target_file().exists()

    assert _run("telemetry", "enable", "--target", "aspire", "--instance", "node-9")[0] == 0
    before = json.loads(_target_file().read_text(encoding="utf-8"))
    code, out, _ = _run("telemetry", "status")
    assert code == 0
    fields = {
        key.strip(): value.strip()
        for key, _, value in (line.partition(":") for line in out.splitlines())
    }
    assert (fields["state"], fields["target"]) == ("enabled", "aspire")
    assert ENDPOINT in fields["endpoint"] and "telemetry.json" in fields["endpoint"]
    assert (fields["protocol"], fields["instance"]) == ("http/protobuf", "node-9")
    assert fields["header_secret"] == "not configured"
    assert fields["exporter"].startswith("not installed")

    monkeypatch.setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "https://env.example")
    _, out, _ = _run("telemetry", "status")
    (endpoint,) = [line for line in out.splitlines() if line.strip().startswith("endpoint")]
    assert "https://env.example" in endpoint and "env" in endpoint.replace("env.example", "")

    assert _run("telemetry", "disable")[0] == 0
    assert json.loads(_target_file().read_text(encoding="utf-8")) == {**before, "enabled": False}
    fields_text = _run("telemetry", "status")[1]
    assert "disabled" in fields_text


def test_telemetry_is_listed_in_grouped_help() -> None:
    """``telemetry`` joins the ``Inspect`` group with exactly four subcommands."""
    cli = _module("gate.cli")
    assert "telemetry" in dict(cli.HELP_GROUPS)["Inspect"]
    _, out, _ = _run("telemetry", "--help")
    for name in ("init", "enable", "status", "disable"):
        assert name in out


def test_injected_providers_start_no_background_export(tmp_path: Path) -> None:
    """Injecting providers builds nothing else, even with an enabled target on disk."""
    assert {"meter_provider", "logger_provider"} <= set(inspect.signature(create_app).parameters)
    _write_target()
    before = set(threading.enumerate())
    otel = _Telemetry()
    app = _app(tmp_path, otel)
    extra = [t.name for t in set(threading.enumerate()) - before if "Otel" in t.name]
    assert extra == []
    assert app.state.telemetry.enabled is True


def test_close_is_bounded_and_aborts_a_retrying_exporter() -> None:
    """An unreachable collector never holds up shutdown; only a stuck export is aborted (§27.1)."""
    telemetry = _module("gate.telemetry")
    stuck, aborted = threading.Event(), threading.Event()

    def abort() -> None:
        aborted.set()
        stuck.set()

    recorder = telemetry.DecisionTelemetry(None, b"k", shutdown=[stuck.wait], abort=[abort])
    recorder.close(timeout_s=0.05)
    assert aborted.is_set()

    aborted.clear()
    recorder = telemetry.DecisionTelemetry(None, b"k", shutdown=[lambda: None], abort=[abort])
    recorder.close()
    recorder.close()  # idempotent
    assert not aborted.is_set()
    assert telemetry.CLOSE_TIMEOUT_S <= 5
