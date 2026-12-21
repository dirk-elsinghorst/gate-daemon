"""v0.2.0 contracts for deterministic probes (Policy Information Point), SPEC §7.6.

Probes are exercised with tiny ``python -c`` one-liners via ``sys.executable``,
so CI needs no external binaries such as ``gitleaks``.
"""

from __future__ import annotations

import json
import time
from pathlib import Path
from typing import Any

import pytest

from gate.models import GateEvent
from gate.scheduler import Scheduler
from gate.units.security import SecurityGateUnit
from tests.helpers import (
    SECRET_VALUE,
    base_policy,
    make_event,
    python_probe,
    read_audit_statements,
)

SESSION = "session-1"

DETECT_SECRET = "import sys; sys.exit(1 if b'sk_live_' in sys.stdin.buffer.read() else 0)"
COUNT_AND_DETECT = (
    "import sys, pathlib; data = sys.stdin.buffer.read(); "
    "f = pathlib.Path(sys.argv[1]).open('a'); f.write('x'); f.close(); "
    "sys.exit(1 if b'sk_live_' in data else 0)"
)
COUNT_AND_SLEEP = (
    "import sys, time, pathlib; "
    "f = pathlib.Path(sys.argv[1]).open('a'); f.write('x'); f.close(); time.sleep(10)"
)
SLEEP = "import time; time.sleep(10)"
RECORD_ARGV_AND_STDIN = (
    "import sys, json, pathlib; data = sys.stdin.read(); "
    "pathlib.Path(sys.argv[1]).write_text(json.dumps({'argv': sys.argv[2:], 'stdin': data}))"
)
SECRET_RESULT = {"type": "text", "file": {"content": f"STRIPE_API_KEY={SECRET_VALUE}\n"}}
CLEAN_RESULT = {"type": "text", "file": {"content": "hello world\n"}}


def _result_probe(argv: list[Any], **overrides: Any) -> dict[str, Any]:
    probe: dict[str, Any] = {
        "id": "secret-scan",
        "match": [{"tool": "Read"}],
        "argv": argv,
        "stdin_source": "result",
        "timeout_ms": 5000,
        "on_exit_nonzero": "TAG",
        "labels": ["SECRET"],
        "scope": ["session", "resource"],
    }
    probe.update(overrides)
    return probe


def _payload_probe(argv: list[Any], **overrides: Any) -> dict[str, Any]:
    probe: dict[str, Any] = {
        "id": "payload-scan",
        "match": [{"tool": "Bash"}, {"tool": "mcp__db__query"}],
        "argv": argv,
        "stdin_source": "payload",
        "timeout_ms": 5000,
        "on_exit_nonzero": "DENY",
    }
    probe.update(overrides)
    return probe


def _policy(*probes: dict[str, Any], **sections: Any) -> dict[str, Any]:
    return base_policy(
        labels={"SECRET": {"description": "Holds live credentials."}},
        probes=list(probes),
        **sections,
    )


def _unit(config: dict[str, Any]) -> SecurityGateUnit:
    unit = SecurityGateUnit(policy_version="0.2.0")
    unit.bind(SESSION, config)
    return unit


def _scheduler(config: dict[str, Any], audit_path: Path | None = None) -> Scheduler:
    unit = SecurityGateUnit(policy_version="0.2.0")
    return Scheduler(
        units=[unit],
        unit_configs={unit.name: config},
        max_denials=3,
        policy_version="0.2.0",
        audit_path=audit_path,
    )


def _read_post(
    file_path: str = "/repo/notes/config.py",
    result: Any = SECRET_RESULT,
    session_id: str = SESSION,
) -> GateEvent:
    return make_event(
        "Read",
        {"file_path": file_path},
        session_id=session_id,
        hook_stage="post_action",
        result=result,
    )


def _runs(counter: Path) -> int:
    return len(counter.read_text()) if counter.exists() else 0


# --------------------------------------------------------------------------- validation


INVALID_PROBES: dict[str, dict[str, Any]] = {
    "argv_shell_string": _payload_probe("gitleaks stdin --redact"),  # type: ignore[arg-type]
    "argv_empty": _payload_probe([]),
    "argv_non_string": _payload_probe(["python", 3]),
    "missing_timeout_ms": {k: v for k, v in _payload_probe(["true"]).items() if k != "timeout_ms"},
    "zero_timeout_ms": _payload_probe(["true"], timeout_ms=0),
    "negative_timeout_ms": _payload_probe(["true"], timeout_ms=-5),
    "bool_timeout_ms": _payload_probe(["true"], timeout_ms=True),
    "float_timeout_ms": _payload_probe(["true"], timeout_ms=1.5),
    "shell_key": _payload_probe(["true"], shell=True),
    "unknown_stdin_source": _payload_probe(["true"], stdin_source="tool_input"),
    "payload_probe_tags": _payload_probe(["true"], on_exit_nonzero="TAG"),
    "payload_probe_allows": _payload_probe(["true"], on_exit_nonzero="ALLOW"),
    "payload_probe_timeout_allows": _payload_probe(["true"], on_timeout="ALLOW"),
    "result_probe_denies": _result_probe(["true"], on_exit_nonzero="DENY"),
    "result_probe_timeout_ignores": _result_probe(["true"], on_timeout="IGNORE"),
    "result_probe_without_labels": {
        k: v for k, v in _result_probe(["true"]).items() if k != "labels"
    },
    "result_probe_undeclared_label": _result_probe(["true"], labels=["UNDECLARED"]),
    "result_probe_bad_scope": _result_probe(["true"], scope=["global"]),
    "probe_missing_match": {k: v for k, v in _payload_probe(["true"]).items() if k != "match"},
    "probe_missing_id": {k: v for k, v in _payload_probe(["true"]).items() if k != "id"},
}


@pytest.mark.parametrize("probe", INVALID_PROBES.values(), ids=INVALID_PROBES.keys())
def test_bind_rejects_invalid_probe(probe: dict[str, Any]) -> None:
    """Reject probe definitions that could run a shell, fail open, or never time out."""
    unit = SecurityGateUnit(policy_version="0.2.0")
    with pytest.raises(ValueError):
        unit.bind(SESSION, _policy(probe))


def test_bind_rejects_probe_id_colliding_with_rule() -> None:
    """Require ids to be unique across rules and probes."""
    rule = {"id": "payload-scan", "decision": "DENY", "match": [{"tool": "X"}]}
    unit = SecurityGateUnit(policy_version="0.2.0")
    with pytest.raises(ValueError):
        unit.bind(SESSION, _policy(_payload_probe(["true"]), rules=[rule]))


# --------------------------------------------------------------------------- shell=False


def test_probe_never_interprets_shell_metacharacters(tmp_path: Path) -> None:
    """Pass ``argv`` verbatim and untrusted data only via stdin (``shell=False``)."""
    record = tmp_path / "record.json"
    markers = [tmp_path / f"pwned{i}" for i in range(4)]
    argv = python_probe(
        RECORD_ARGV_AND_STDIN,
        str(record),
        f"$(touch {markers[0]})",
        f"; touch {markers[1]}",
        f"`touch {markers[2]}`",
    )
    unit = _unit(_policy(_payload_probe(argv)))
    hostile_path = f"x$(touch {markers[3]}); touch {markers[3]}"

    verdict = unit.check_deterministic(
        make_event("Bash", {"command": f"cat '{hostile_path}'", "file_path": hostile_path})
    )

    assert verdict is None
    assert not any(marker.exists() for marker in markers)
    recorded = json.loads(record.read_text())
    assert recorded["argv"] == argv[4:]
    stdin = json.loads(recorded["stdin"])  # parsed: Windows paths are JSON-escaped in raw text
    assert hostile_path in stdin["command"]
    assert stdin["file_path"] == hostile_path


def test_payload_probe_stdin_is_canonical_json(tmp_path: Path) -> None:
    """Encode a mapping source as canonical JSON (sorted keys, compact separators)."""
    record = tmp_path / "record.json"
    payload = {"query": "SELECT 1", "database": "crm"}
    unit = _unit(_policy(_payload_probe(python_probe(RECORD_ARGV_AND_STDIN, str(record)))))

    unit.check_deterministic(make_event("mcp__db__query", payload))

    stdin = json.loads(record.read_text())["stdin"]
    assert stdin == json.dumps(payload, sort_keys=True, separators=(",", ":"))


# --------------------------------------------------------------------------- payload probes


def test_payload_probe_denies_on_nonzero_exit() -> None:
    """Deny in Wave 1 when a ``payload`` probe exits non-zero."""
    unit = _unit(_policy(_payload_probe(python_probe(DETECT_SECRET))))

    verdict = unit.check_deterministic(make_event("Bash", {"command": f"echo {SECRET_VALUE}"}))

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.stage == "deterministic"
    assert verdict.rule_id == "payload-scan"
    assert "payload-scan" in verdict.reason
    assert SECRET_VALUE not in verdict.reason


def test_payload_probe_passes_on_zero_exit() -> None:
    """Defer to Wave 2 when the probe exits zero."""
    unit = _unit(_policy(_payload_probe(python_probe(DETECT_SECRET))))
    assert unit.check_deterministic(make_event("Bash", {"command": "ls"})) is None


def test_payload_probe_can_ask() -> None:
    """Map ``on_exit_nonzero: ASK`` to an ``ASK`` verdict."""
    unit = _unit(_policy(_payload_probe(python_probe(DETECT_SECRET), on_exit_nonzero="ASK")))

    verdict = unit.check_deterministic(make_event("Bash", {"command": f"echo {SECRET_VALUE}"}))

    assert verdict is not None
    assert verdict.decision == "ASK"
    assert verdict.rule_id == "payload-scan"


def test_payload_probe_only_runs_for_matching_tools(tmp_path: Path) -> None:
    """Skip probes whose ``match`` does not cover the event's tool."""
    counter = tmp_path / "runs"
    unit = _unit(_policy(_payload_probe(python_probe(COUNT_AND_DETECT, str(counter)))))

    unit.check_deterministic(make_event("Read", {"file_path": "README.md"}))

    assert _runs(counter) == 0


def test_deny_rule_short_circuits_probes(tmp_path: Path) -> None:
    """Never spawn a probe once a policy rule has already denied the event."""
    counter = tmp_path / "runs"
    rule = {"id": "no-bash", "decision": "DENY", "match": [{"tool": "Bash"}]}
    probe = _payload_probe(python_probe(COUNT_AND_DETECT, str(counter)))
    unit = _unit(_policy(probe, rules=[rule]))

    verdict = unit.check_deterministic(make_event("Bash", {"command": "ls"}))

    assert verdict is not None and verdict.rule_id == "no-bash"
    assert _runs(counter) == 0


def test_probe_deny_overrides_rule_ask() -> None:
    """Let a probe ``DENY`` tighten an earlier rule ``ASK``."""
    rule = {"id": "ask-bash", "decision": "ASK", "match": [{"tool": "Bash"}]}
    unit = _unit(_policy(_payload_probe(python_probe(DETECT_SECRET)), rules=[rule]))

    verdict = unit.check_deterministic(make_event("Bash", {"command": f"echo {SECRET_VALUE}"}))

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "payload-scan"


# --------------------------------------------------------------------------- fail closed


def test_payload_probe_fails_closed_on_timeout() -> None:
    """Kill a probe that exceeds ``timeout_ms`` and deny promptly."""
    unit = _unit(_policy(_payload_probe(python_probe(SLEEP), timeout_ms=300)))

    started = time.monotonic()
    verdict = unit.check_deterministic(make_event("Bash", {"command": "ls"}))
    elapsed = time.monotonic() - started

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "payload-scan"
    assert elapsed < 5


def test_payload_probe_fails_closed_on_missing_binary() -> None:
    """Deny when the probe executable cannot be started (OS error)."""
    unit = _unit(_policy(_payload_probe(["/nonexistent/gate-probe-binary"])))

    verdict = unit.check_deterministic(make_event("Bash", {"command": "ls"}))

    assert verdict is not None
    assert verdict.decision == "DENY"


def test_payload_probe_on_timeout_ask() -> None:
    """Honor ``on_timeout: ASK`` (never ``ALLOW``) for a timed-out probe."""
    probe = _payload_probe(python_probe(SLEEP), timeout_ms=300, on_timeout="ASK")
    unit = _unit(_policy(probe))

    verdict = unit.check_deterministic(make_event("Bash", {"command": "ls"}))

    assert verdict is not None
    assert verdict.decision == "ASK"


def test_result_probe_tags_on_timeout() -> None:
    """Fail closed for tagging probes: a timeout applies the probe's labels."""
    scheduler = _scheduler(_policy(_result_probe(python_probe(SLEEP), timeout_ms=300)))

    entry = scheduler.record_post_action(_read_post(result=CLEAN_RESULT))

    assert "SECRET" in entry.taint_flags


# --------------------------------------------------------------------------- result probes


def test_result_probe_tags_session_and_resource_on_nonzero_exit() -> None:
    """Pipe the action result via stdin and stamp ``SECRET`` on a hit."""
    scheduler = _scheduler(_policy(_result_probe(python_probe(DETECT_SECRET))))

    entry = scheduler.record_post_action(_read_post())

    assert "SECRET" in entry.taint_flags
    assert entry.resource == "/repo/notes/config.py"
    assert "SECRET" in entry.resource_labels
    assert SECRET_VALUE not in entry.model_dump_json()


def test_result_probe_leaves_clean_output_untagged() -> None:
    """Stamp nothing when the probe exits zero."""
    scheduler = _scheduler(_policy(_result_probe(python_probe(DETECT_SECRET))))

    entry = scheduler.record_post_action(_read_post(result=CLEAN_RESULT))

    assert entry.taint_flags == ()
    assert entry.resource_labels == ()


def test_result_probe_session_scope_only() -> None:
    """Respect ``scope: [session]`` by leaving ``resource_labels`` empty."""
    probe = _result_probe(python_probe(DETECT_SECRET), scope=["session"])
    scheduler = _scheduler(_policy(probe))

    entry = scheduler.record_post_action(_read_post())

    assert entry.taint_flags == ("SECRET",)
    assert entry.resource_labels == ()


@pytest.mark.asyncio
async def test_probe_resource_label_feeds_target_has(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block archiving a file once a probe found secrets in it (gitleaks-style flow)."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    rule = {
        "id": "no-archiving-secrets",
        "decision": "DENY",
        "target_has": ["SECRET"],
        "match": [{"tool": "Bash", "cmd_regex": r"\b(tar|zip|mv)\b"}],
    }
    scheduler = _scheduler(_policy(_result_probe(python_probe(DETECT_SECRET)), rules=[rule]))

    archive = make_event("Bash", {"command": "tar czf o.tgz notes/config.py"})

    before = await scheduler.evaluate(archive)
    scheduler.record_post_action(_read_post())
    after = await scheduler.evaluate(archive)

    assert before.decision == "ALLOW"
    assert after.decision == "DENY"
    assert after.rule_id == "no-archiving-secrets"


# --------------------------------------------------------------------------- caching


def test_result_probe_is_cached_per_session_by_content_digest(tmp_path: Path) -> None:
    """Run the subprocess once per ``(probe, sha256(stdin))`` within a session."""
    counter = tmp_path / "runs"
    scheduler = _scheduler(_policy(_result_probe(python_probe(COUNT_AND_DETECT, str(counter)))))

    first = scheduler.record_post_action(_read_post())
    second = scheduler.record_post_action(_read_post())
    assert _runs(counter) == 1
    assert "SECRET" in first.taint_flags and "SECRET" in second.taint_flags

    scheduler.record_post_action(_read_post(result=CLEAN_RESULT))
    assert _runs(counter) == 2

    scheduler.record_post_action(_read_post(session_id="other-session"))
    assert _runs(counter) == 3


def test_payload_probe_is_cached(tmp_path: Path) -> None:
    """Reuse a cached ``payload`` probe outcome for an identical payload."""
    counter = tmp_path / "runs"
    unit = _unit(_policy(_payload_probe(python_probe(COUNT_AND_DETECT, str(counter)))))
    event = make_event("Bash", {"command": f"echo {SECRET_VALUE}"})

    first = unit.check_deterministic(event)
    second = unit.check_deterministic(event)

    assert first is not None and first.decision == "DENY"
    assert second is not None and second.decision == "DENY"
    assert _runs(counter) == 1


def test_probe_failures_are_not_cached(tmp_path: Path) -> None:
    """Re-run (and re-fail closed) a probe whose previous attempt timed out."""
    counter = tmp_path / "runs"
    probe = _payload_probe(python_probe(COUNT_AND_SLEEP, str(counter)), timeout_ms=300)
    unit = _unit(_policy(probe))
    event = make_event("Bash", {"command": "ls"})

    verdicts = [unit.check_deterministic(event), unit.check_deterministic(event)]

    assert all(v is not None and v.decision == "DENY" for v in verdicts)
    assert _runs(counter) == 2


# --------------------------------------------------------------------------- telemetry


@pytest.mark.asyncio
async def test_audit_duration_includes_probe_time(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Record ``duration_ms`` covering a slow probe's runtime."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    audit_path = tmp_path / "audit.jsonl"
    slow = "import sys, time; sys.stdin.read(); time.sleep(0.2)"
    scheduler = _scheduler(_policy(_payload_probe(python_probe(slow))), audit_path)

    await scheduler.evaluate(make_event("mcp__db__query", {"query": "SELECT 1"}))

    (statement,) = read_audit_statements(audit_path)
    duration = statement["predicate"]["duration_ms"]
    assert isinstance(duration, float)
    assert duration >= 150.0
