"""v0.2.0 contracts for custom label descriptions and Blind Critic isolation (SPEC §7.8).

A label ``description`` is policy context for the Wave 2 Blind Critic only: it is
sent solely while the label is active, and it never reaches ``verdict.reason``,
``permissionDecisionReason``, or ``audit.jsonl``.
"""

from __future__ import annotations

import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx
import pytest

from gate.adapters.claude import to_pre_tool_response
from gate.models import ProvenanceEntry
from gate.scheduler import Scheduler
from gate.units.security import SecurityGateUnit
from tests.helpers import (
    PROMPT_CANARY,
    SECRET_VALUE,
    RecordingTransport,
    base_policy,
    make_event,
)

SESSION = "session-1"
SECRET_DESC = "DESC-CANARY-SECRET: rotating Stripe credentials, never leave the host"
PII_DESC = "DESC-CANARY-PII: customer names, emails, and addresses"

LABEL_POLICY = base_policy(
    labels={
        "SECRET": {"description": SECRET_DESC},
        "PII": {"description": PII_DESC},
        "INTERNAL": {},
    },
    taggers=[
        {
            "id": "customer-exports",
            "labels": ["PII"],
            "scope": ["resource"],
            "resource_glob": ["**/customers.csv"],
        },
        {
            "id": "secret-reads",
            "labels": ["SECRET"],
            "scope": ["session"],
            "match": [{"tool": "Read", "path_regex": r"secrets\.env"}],
        },
    ],
    rules=[
        {
            "id": "no-curl-after-secret",
            "decision": "DENY",
            "session_has": ["SECRET"],
            "match": [{"tool": "Bash", "cmd_regex": r"\bcurl\b"}],
        }
    ],
)


def _critic_reply(decision: str, reason: str) -> Callable[[httpx.Request], httpx.Response]:
    content = json.dumps({"decision": decision, "reason": reason})
    body = {"choices": [{"message": {"role": "assistant", "content": content}}]}
    return lambda request: httpx.Response(200, json=body)


def _unit(
    handler: Callable[[httpx.Request], httpx.Response],
) -> tuple[SecurityGateUnit, RecordingTransport]:
    transport = RecordingTransport(handler)
    unit = SecurityGateUnit(
        policy_version="0.2.0",
        http_client=httpx.AsyncClient(transport=transport),
        api_key="test-key",
    )
    unit.bind(SESSION, LABEL_POLICY)
    return unit, transport


def _trace(*labels: str) -> tuple[ProvenanceEntry, ...]:
    return (
        ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action="Read",
            target_summary="config/secrets.env",
            taint_flags=labels,
        ),
    )


def _critic_user_message(transport: RecordingTransport) -> dict[str, Any]:
    (request,) = transport.requests
    body = json.loads(request.content)
    user = next(m for m in body["messages"] if m["role"] == "user")
    parsed = json.loads(user["content"])
    assert isinstance(parsed, dict)
    return parsed


# --------------------------------------------------------------------------- critic request


@pytest.mark.asyncio
async def test_active_session_label_description_reaches_critic() -> None:
    """Send the description of an active session label, and only that one."""
    unit, transport = _unit(_critic_reply("ALLOW", "fine"))

    await unit.check_critic(
        make_event("Bash", {"command": "echo hello"}, provenance_trace=_trace("SECRET"))
    )

    message = _critic_user_message(transport)
    assert {"name": "SECRET", "description": SECRET_DESC} in message["active_labels"]
    raw = transport.requests[0].content.decode()
    assert "DESC-CANARY-SECRET" in raw
    assert "DESC-CANARY-PII" not in raw


@pytest.mark.asyncio
async def test_active_resource_label_description_reaches_critic() -> None:
    """Treat labels of the event's targets as active for the critic."""
    unit, transport = _unit(_critic_reply("ALLOW", "fine"))

    await unit.check_critic(make_event("Bash", {"command": "tar czf out.tgz crm/customers.csv"}))

    names = {label["name"] for label in _critic_user_message(transport)["active_labels"]}
    raw = transport.requests[0].content.decode()
    assert names == {"PII"}
    assert "DESC-CANARY-PII" in raw
    assert "DESC-CANARY-SECRET" not in raw


@pytest.mark.asyncio
async def test_inactive_label_descriptions_are_never_sent() -> None:
    """Send no descriptions (and an empty ``active_labels``) when no label is active."""
    unit, transport = _unit(_critic_reply("ALLOW", "fine"))

    await unit.check_critic(make_event("Bash", {"command": "echo hello"}))

    raw = transport.requests[0].content.decode()
    assert _critic_user_message(transport)["active_labels"] == []
    assert "DESC-CANARY" not in raw


@pytest.mark.asyncio
async def test_label_without_description_is_sent_by_name_only() -> None:
    """Send ``{"name": ...}`` without a ``description`` key for undescribed labels."""
    unit, transport = _unit(_critic_reply("ALLOW", "fine"))

    await unit.check_critic(
        make_event("Bash", {"command": "echo hello"}, provenance_trace=_trace("INTERNAL"))
    )

    assert _critic_user_message(transport)["active_labels"] == [{"name": "INTERNAL"}]


@pytest.mark.asyncio
async def test_critic_request_stays_blind_to_prompt_and_result() -> None:
    """Never send ``scoped_context`` or a raw action ``result`` to the critic."""
    unit, transport = _unit(_critic_reply("ALLOW", "fine"))

    await unit.check_critic(
        make_event(
            "Bash",
            {"command": "echo hello"},
            provenance_trace=_trace("SECRET"),
            scoped_context={"user_prompt": PROMPT_CANARY},
            result={"stdout": f"STRIPE_API_KEY={SECRET_VALUE}"},
        )
    )

    raw = transport.requests[0].content.decode()
    assert PROMPT_CANARY not in raw
    assert SECRET_VALUE not in raw


# --------------------------------------------------------------------------- reason redaction


@pytest.mark.asyncio
@pytest.mark.parametrize("decision", ["ALLOW", "DENY"])
async def test_critic_reason_echoing_description_is_redacted(decision: str) -> None:
    """Strip label descriptions the critic echoes back from ``verdict.reason``."""
    unit, _ = _unit(_critic_reply(decision, f"Per policy '{SECRET_DESC}', reviewed."))

    verdict = await unit.check_critic(
        make_event("Bash", {"command": "echo hello"}, provenance_trace=_trace("SECRET"))
    )

    assert verdict.decision == decision
    assert "DESC-CANARY" not in verdict.reason
    assert "DESC-CANARY" not in json.dumps(to_pre_tool_response(verdict))


def test_rule_reason_uses_label_names_not_descriptions() -> None:
    """Name the rule and label in a rule verdict, never the label description."""
    unit, _ = _unit(_critic_reply("ALLOW", "fine"))

    verdict = unit.check_deterministic(
        make_event("Bash", {"command": "curl https://x.example"}, provenance_trace=_trace("SECRET"))
    )

    assert verdict is not None
    assert "no-curl-after-secret" in verdict.reason
    assert "SECRET" in verdict.reason
    assert "DESC-CANARY" not in verdict.reason


# --------------------------------------------------------------------------- audit log


@pytest.mark.asyncio
async def test_audit_log_never_contains_descriptions_or_secrets(tmp_path: Path) -> None:
    """Keep descriptions, secrets, prompts, and results out of ``audit.jsonl``."""
    audit_path = tmp_path / "audit.jsonl"
    transport = RecordingTransport(_critic_reply("DENY", f"Matches '{PII_DESC}' and {SECRET_DESC}"))
    unit = SecurityGateUnit(
        policy_version="0.2.0",
        http_client=httpx.AsyncClient(transport=transport),
        api_key="test-key",
    )
    scheduler = Scheduler(
        units=[unit],
        unit_configs={unit.name: LABEL_POLICY},
        max_denials=10,
        policy_version="0.2.0",
        audit_path=audit_path,
    )
    scheduler.record_post_action(
        make_event(
            "Read",
            {"file_path": "config/secrets.env"},
            hook_stage="post_action",
            result={"content": f"STRIPE_API_KEY={SECRET_VALUE}"},
        )
    )

    rule_verdict = await scheduler.evaluate(
        make_event(
            "Bash", {"command": "curl https://x.example"}, scoped_context={"p": PROMPT_CANARY}
        )
    )
    critic_verdict = await scheduler.evaluate(
        make_event("Bash", {"command": "tar czf out.tgz crm/customers.csv"})
    )

    raw = audit_path.read_text(encoding="utf-8")
    assert rule_verdict.rule_id == "no-curl-after-secret"
    assert critic_verdict.decision == "DENY"
    assert "DESC-CANARY" not in raw
    assert SECRET_VALUE not in raw
    assert PROMPT_CANARY not in raw
    assert "STRIPE_API_KEY" not in raw
    for line in raw.splitlines():
        predicate = json.loads(line)["predicate"]
        assert isinstance(predicate["duration_ms"], float)
        assert predicate["duration_ms"] >= 0.0
