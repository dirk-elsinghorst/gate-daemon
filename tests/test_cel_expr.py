"""v0.2.3 Part A contracts: CEL ``expr`` conditions on rules and dynamic taggers.

See ``SPEC.md`` §10. Covers:

- §10.1 eager bind-time validation (non-string, empty, syntax errors, static taggers);
- §10.2 the read-only variables ``action``, ``payload``, ``session_labels``, ``target_labels``
  and exact, type-preserving JSON -> CEL conversion;
- §10.3 evaluation order (``expr`` last, only after the cheaper filters; before payload probes);
- §10.4 fail-closed evaluation errors (anti-type-confusion) for rules and taggers;
- non-leakage of raw payload values into the verdict reason, ``audit.jsonl``, the daemon log and
  the agent-facing response; Policy Lock coverage and preset compatibility.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from gate.adapters.claude import OPAQUE_DENY_REASON
from gate.main import LOCKFILE_NAME, create_app, lockfile_payload, parse_config
from gate.models import GateEvent, GateVerdict, PostActionLabels, ProvenanceEntry
from gate.scheduler import Scheduler
from gate.units.security import SecurityGateUnit
from tests.helpers import (
    base_policy,
    make_event,
    python_probe,
    read_audit_statements,
    write_gate_yaml,
    write_yaml,
)

SESSION = "session-1"
PRE_TOOL = "/hook/claude/pre-tool"
POST_TOOL = "/hook/claude/post-tool"
AMOUNT_EXPR = "payload.amount > 500"
GUARDED_AMOUNT_EXPR = "has(payload.amount) && payload.amount > 500"
EXTERNAL_MAIL_EXPR = "!payload.recipient.endsWith('@acme.com')"
LABELS: dict[str, Any] = {
    "SECRET": {"description": "DESC-CANARY: live credentials."},
    "PII": {"description": "Personal data."},
    "HIGH_VALUE": {"description": "A large payment was initiated."},
    "FINANCE": {"description": "Finance records."},
}
COUNT_AND_PASS = (
    "import sys, pathlib; sys.stdin.buffer.read(); "
    "f = pathlib.Path(sys.argv[1]).open('a'); f.write('x'); f.close()"
)
COUNT_AND_FAIL = (
    "import sys, pathlib; sys.stdin.buffer.read(); "
    "f = pathlib.Path(sys.argv[1]).open('a'); f.write('x'); f.close(); sys.exit(1)"
)


# --------------------------------------------------------------------------- builders


def _rule(
    expr: Any,
    *,
    rule_id: str = "send-money-limit",
    tool: str = "send_money",
    decision: str = "DENY",
    **extra: Any,
) -> dict[str, Any]:
    rule: dict[str, Any] = {
        "id": rule_id,
        "decision": decision,
        "match": [{"tool": tool}],
        "expr": expr,
    }
    rule.update(extra)
    return rule


def _tagger(
    expr: Any,
    *,
    tagger_id: str = "large-payment",
    tool: str = "send_money",
    labels: list[str] | None = None,
    scope: list[str] | None = None,
    **extra: Any,
) -> dict[str, Any]:
    tagger: dict[str, Any] = {
        "id": tagger_id,
        "labels": labels or ["HIGH_VALUE"],
        "scope": scope or ["session"],
        "match": [{"tool": tool}],
        "expr": expr,
    }
    tagger.update(extra)
    return tagger


def _policy(**sections: Any) -> dict[str, Any]:
    return base_policy(labels=LABELS, **sections)


def _unit(config: dict[str, Any]) -> SecurityGateUnit:
    unit = SecurityGateUnit(policy_version="0.2.3")
    unit.bind(SESSION, config)
    return unit


def _entry(
    action: str = "Read",
    *,
    taint_flags: tuple[str, ...] = (),
    resource: str | None = None,
    resource_labels: tuple[str, ...] = (),
) -> ProvenanceEntry:
    return ProvenanceEntry(
        timestamp=datetime.now(UTC),
        action=action,
        target_summary=resource or action,
        taint_flags=taint_flags,
        resource=resource,
        resource_labels=resource_labels,
    )


def _pre(action: str, payload: dict[str, Any], *trace: ProvenanceEntry, **kwargs: Any) -> GateEvent:
    return make_event(action, payload, provenance_trace=tuple(trace), **kwargs)


def _post(
    action: str, payload: dict[str, Any], *trace: ProvenanceEntry, result: Any = "ok"
) -> GateEvent:
    return make_event(
        action,
        payload,
        hook_stage="post_action",
        provenance_trace=tuple(trace),
        result=result,
    )


def _wave1(config: dict[str, Any], event: GateEvent) -> GateVerdict | None:
    return _unit(config).check_deterministic(event)


def _tags(config: dict[str, Any], event: GateEvent) -> PostActionLabels:
    return _unit(config).post_action_labels(event)


def _assert_decision(verdict: GateVerdict | None, decision: str, rule_id: str) -> GateVerdict:
    assert verdict is not None
    assert verdict.decision == decision
    assert verdict.stage == "deterministic"
    assert verdict.rule_id == rule_id
    return verdict


def _runs(counter: Path) -> int:
    return len(counter.read_text()) if counter.exists() else 0


def _gate_log(caplog: pytest.LogCaptureFixture) -> str:
    return "\n".join(r.getMessage() for r in caplog.records if r.name.startswith("gate"))


# --------------------------------------------------------------------------- §10.1 bind time


def test_valid_expr_binds_on_rules_and_taggers() -> None:
    """Accept a well-formed ``expr`` on a rule and on a dynamic tagger."""
    _unit(_policy(rules=[_rule(AMOUNT_EXPR)], taggers=[_tagger(AMOUNT_EXPR)]))


INVALID_SYNTAX = (
    "payload.amount >",
    "payload.amount > > 5",
    "(payload.amount > 500",
    "payload.amount > 500)",
    "payload..amount > 1",
    "payload.amount = 500",
    "'unterminated",
)


@pytest.mark.parametrize("expr", INVALID_SYNTAX)
def test_invalid_cel_syntax_on_rule_raises_at_bind(expr: str) -> None:
    """Reject a CEL syntax error on a rule eagerly, naming ``rules[i].expr``."""
    with pytest.raises(ValueError, match=r"rules\[0\]\.expr"):
        _unit(_policy(rules=[_rule(expr)]))


@pytest.mark.parametrize("expr", INVALID_SYNTAX)
def test_invalid_cel_syntax_on_tagger_raises_at_bind(expr: str) -> None:
    """Reject a CEL syntax error on a dynamic tagger eagerly, naming ``taggers[i].expr``."""
    with pytest.raises(ValueError, match=r"taggers\[0\]\.expr"):
        _unit(_policy(taggers=[_tagger(expr)]))


@pytest.mark.parametrize("expr", ["", "   ", "\n\t"])
def test_empty_expr_raises_at_bind(expr: str) -> None:
    """Reject empty and whitespace-only expressions on rules and taggers."""
    with pytest.raises(ValueError, match=r"rules\[0\]\.expr"):
        _unit(_policy(rules=[_rule(expr)]))
    with pytest.raises(ValueError, match=r"taggers\[0\]\.expr"):
        _unit(_policy(taggers=[_tagger(expr)]))


@pytest.mark.parametrize("expr", [None, 500, 1.5, True, ["payload.amount > 500"], {"a": "b"}])
def test_non_string_expr_raises_at_bind(expr: Any) -> None:
    """Reject non-string ``expr`` values on rules and taggers."""
    with pytest.raises(ValueError, match=r"rules\[0\]\.expr"):
        _unit(_policy(rules=[_rule(expr)]))
    with pytest.raises(ValueError, match=r"taggers\[0\]\.expr"):
        _unit(_policy(taggers=[_tagger(expr)]))


def test_invalid_expr_after_valid_items_names_its_index() -> None:
    """Name the offending item's index when an earlier ``expr`` is valid."""
    rules = [_rule(AMOUNT_EXPR), _rule("payload.amount >", rule_id="second")]
    with pytest.raises(ValueError, match=r"rules\[1\]\.expr"):
        _unit(_policy(rules=rules))


def test_expr_on_static_tagger_raises_at_bind() -> None:
    """Reject ``expr`` on a ``resource_glob`` tagger (no event to evaluate)."""
    tagger = {
        "id": "vault-files",
        "labels": ["SECRET"],
        "scope": ["resource"],
        "resource_glob": ["**/vault/**"],
        "expr": "true",
    }
    with pytest.raises(ValueError, match=r"taggers\[0\]\.expr"):
        _unit(_policy(taggers=[tagger]))


def test_expr_on_matcher_raises_but_probe_expr_binds() -> None:
    """Keep rejecting ``expr`` inside matchers; accept it on probes.

    v0.3.0 (``SPEC.md`` §10.1, §17.3) intentionally replaces the old "``expr`` is rejected on
    probes" contract: a probe ``expr`` now gates whether the probe runs.
    """
    probe = {
        "id": "scan",
        "match": [{"tool": "Bash"}],
        "argv": ["true"],
        "stdin_source": "payload",
        "timeout_ms": 1000,
        "on_exit_nonzero": "DENY",
        "expr": "true",
    }
    _unit(_policy(probes=[probe]))
    matcher_probe = {k: v for k, v in probe.items() if k != "expr"}
    matcher_probe["match"] = [{"tool": "Bash", "expr": "true"}]
    with pytest.raises(ValueError, match="expr"):
        _unit(_policy(probes=[matcher_probe]))
    rule = {"id": "r", "decision": "DENY", "match": [{"tool": "Bash", "expr": "true"}]}
    with pytest.raises(ValueError, match="expr"):
        _unit(_policy(rules=[rule]))


# --------------------------------------------------------------------------- §10.2-10.3 rules


@pytest.mark.parametrize(
    ("amount", "expected"),
    [(1000, "DENY"), (501, "DENY"), (500, None), (50, None), (-1000, None)],
)
def test_numeric_rule_on_amount(amount: int, expected: str | None) -> None:
    """Deny ``send_money`` above 500 and pass Wave 1 otherwise."""
    verdict = _wave1(
        _policy(rules=[_rule(AMOUNT_EXPR)]),
        _pre("send_money", {"amount": amount, "currency": "EUR"}),
    )
    if expected is None:
        assert verdict is None
    else:
        _assert_decision(verdict, expected, "send-money-limit")


def test_ask_rule_with_expr() -> None:
    """Apply an ``ASK`` decision when the expression is true."""
    config = _policy(rules=[_rule(AMOUNT_EXPR, decision="ASK")])

    _assert_decision(_wave1(config, _pre("send_money", {"amount": 900})), "ASK", "send-money-limit")
    assert _wave1(config, _pre("send_money", {"amount": 9})) is None


@pytest.mark.parametrize(
    ("recipient", "blocked"),
    [
        ("alice@acme.com", False),
        ("bob@evil.example", True),
        ("alice@acme.com.evil.example", True),
        ("alice@notacme.com", True),
    ],
)
def test_string_rule_blocks_external_recipients(recipient: str, blocked: bool) -> None:
    """Block mail to recipients outside ``@acme.com`` using CEL string functions."""
    rule = _rule(EXTERNAL_MAIL_EXPR, rule_id="external-mail", tool="send_email")
    verdict = _wave1(
        _policy(rules=[rule]), _pre("send_email", {"recipient": recipient, "body": "hi"})
    )
    if blocked:
        _assert_decision(verdict, "DENY", "external-mail")
    else:
        assert verdict is None


def test_list_payload_rule() -> None:
    """Evaluate list arguments (``size`` and ``exists``) from the payload."""
    rule = _rule(
        "size(payload.recipients) > 2 || payload.recipients.exists(r, !r.endsWith('@acme.com'))",
        rule_id="bulk-or-external",
        tool="send_email",
    )
    config = _policy(rules=[rule])

    internal = {"recipients": ["a@acme.com", "b@acme.com"]}
    assert _wave1(config, _pre("send_email", internal)) is None
    external = {"recipients": ["a@acme.com", "x@evil.example"]}
    _assert_decision(_wave1(config, _pre("send_email", external)), "DENY", "bulk-or-external")
    bulk = {"recipients": ["a@acme.com", "b@acme.com", "c@acme.com"]}
    _assert_decision(_wave1(config, _pre("send_email", bulk)), "DENY", "bulk-or-external")


def test_nested_payload_fields() -> None:
    """Expose nested mappings of the payload as CEL maps."""
    rule = _rule("payload.transfer.amount > 500 && payload.transfer.currency == 'USD'")
    config = _policy(rules=[rule])

    usd = {"transfer": {"amount": 800, "currency": "USD"}}
    _assert_decision(_wave1(config, _pre("send_money", usd)), "DENY", "send-money-limit")
    eur = {"transfer": {"amount": 800, "currency": "EUR"}}
    assert _wave1(config, _pre("send_money", eur)) is None


def test_action_variable() -> None:
    """Expose the tool name as ``action``."""
    rule = _rule("action.startsWith('mcp__bank__')", rule_id="bank-tools", tool="mcp__.*")
    config = _policy(rules=[rule])

    _assert_decision(_wave1(config, _pre("mcp__bank__transfer", {})), "DENY", "bank-tools")
    assert _wave1(config, _pre("mcp__slack__post_message", {})) is None


def test_expr_sees_original_not_redacted_payload() -> None:
    """Evaluate against the original payload, not the §9.5 redacted critic copy."""
    rule = _rule("payload.command.contains('prod-db.internal')", rule_id="prod-db", tool="Bash")
    command = 'psql "postgres://prod-db.internal/app" -c "select 1"'

    verdict = _wave1(_policy(rules=[rule]), _pre("Bash", {"command": command}))

    _assert_decision(verdict, "DENY", "prod-db")


def test_session_has_combined_with_expr() -> None:
    """Fire only when both ``session_has`` and ``expr`` hold."""
    rule = _rule(
        EXTERNAL_MAIL_EXPR,
        rule_id="external-mail-after-secret",
        tool="send_email",
        session_has=["SECRET"],
    )
    config = _policy(rules=[rule])
    secret = _entry(taint_flags=("SECRET",))
    external = {"recipient": "x@evil.example"}
    internal = {"recipient": "a@acme.com"}

    assert _wave1(config, _pre("send_email", external)) is None
    _assert_decision(
        _wave1(config, _pre("send_email", external, secret)),
        "DENY",
        "external-mail-after-secret",
    )
    assert _wave1(config, _pre("send_email", internal, secret)) is None


def test_session_labels_variable() -> None:
    """Expose session labels as a list of strings usable with ``in``."""
    rule = _rule("'PII' in session_labels && payload.amount > 100", rule_id="pii-payment")
    config = _policy(rules=[rule])
    pii = _entry(taint_flags=("PII",))
    secret = _entry(taint_flags=("SECRET",))

    _assert_decision(
        _wave1(config, _pre("send_money", {"amount": 200}, pii)), "DENY", "pii-payment"
    )
    assert _wave1(config, _pre("send_money", {"amount": 200}, secret)) is None
    assert _wave1(config, _pre("send_money", {"amount": 200})) is None
    assert _wave1(config, _pre("send_money", {"amount": 50}, pii)) is None


def test_session_labels_are_sorted_and_deduplicated() -> None:
    """Pass the union of ``taint_flags`` as a sorted list."""
    rule = _rule("session_labels == ['PII', 'SECRET']", rule_id="exact-labels")
    config = _policy(rules=[rule])
    trace = (
        _entry(taint_flags=("SECRET",)),
        _entry(taint_flags=("PII", "SECRET")),
        _entry(taint_flags=("PII",)),
    )

    _assert_decision(_wave1(config, _pre("send_money", {}, *trace)), "DENY", "exact-labels")


def test_empty_label_lists_are_empty_lists() -> None:
    """Pass empty lists (not null) when nothing is labeled."""
    rule = _rule("size(session_labels) == 0 && size(target_labels) == 0", rule_id="clean-session")

    verdict = _wave1(_policy(rules=[rule]), _pre("send_money", {}))

    _assert_decision(verdict, "DENY", "clean-session")


VAULT_TAGGER: dict[str, Any] = {
    "id": "vault-files",
    "labels": ["SECRET"],
    "scope": ["resource"],
    "resource_glob": ["**/vault/**"],
}


def test_target_labels_variable_static() -> None:
    """Expose static ``resource_glob`` labels of the rule's targets as ``target_labels``."""
    rule = _rule(
        "'SECRET' in target_labels && payload.command.startsWith('cp ')",
        rule_id="no-copy-secrets",
        tool="Bash",
    )
    config = _policy(taggers=[VAULT_TAGGER], rules=[rule])

    _assert_decision(
        _wave1(config, _pre("Bash", {"command": "cp vault/key.pem /tmp/x"})),
        "DENY",
        "no-copy-secrets",
    )
    assert _wave1(config, _pre("Bash", {"command": "cp src/a.py /tmp/x"})) is None
    assert _wave1(config, _pre("Bash", {"command": "ls vault/key.pem"})) is None


def test_target_labels_variable_dynamic_and_sorted() -> None:
    """Include dynamic ledger resource labels, sorted, in ``target_labels``."""
    rule = _rule("target_labels == ['PII', 'SECRET']", rule_id="labeled-archive", tool="Bash")
    config = _policy(rules=[rule])
    notes = _entry(resource="/repo/notes/q4.md", resource_labels=("SECRET", "PII"))

    _assert_decision(
        _wave1(config, _pre("Bash", {"command": "tar -czf out.tgz notes/"}, notes)),
        "DENY",
        "labeled-archive",
    )
    assert _wave1(config, _pre("Bash", {"command": "tar -czf out.tgz src/"}, notes)) is None


def test_target_labels_respect_exclusions() -> None:
    """Compute ``target_labels`` over the remaining targets when exclusions apply."""
    rule = _rule(
        "'SECRET' in target_labels",
        rule_id="rm-secrets",
        tool="Bash",
        exclude_target_glob=["vault/old/**"],
    )
    config = _policy(taggers=[VAULT_TAGGER], rules=[rule])

    assert _wave1(config, _pre("Bash", {"command": "rm vault/old/key.pem"})) is None
    _assert_decision(
        _wave1(config, _pre("Bash", {"command": "rm vault/live/key.pem"})), "DENY", "rm-secrets"
    )


def test_target_has_combined_with_expr() -> None:
    """Fire only when both ``target_has`` and ``expr`` hold."""
    rule = _rule(
        "payload.command.contains('--force')",
        rule_id="force-on-secrets",
        tool="Bash",
        target_has=["SECRET"],
    )
    config = _policy(taggers=[VAULT_TAGGER], rules=[rule])

    _assert_decision(
        _wave1(config, _pre("Bash", {"command": "shred --force vault/k.pem"})),
        "DENY",
        "force-on-secrets",
    )
    assert _wave1(config, _pre("Bash", {"command": "shred vault/k.pem"})) is None
    assert _wave1(config, _pre("Bash", {"command": "shred --force src/a.py"})) is None


def test_deny_wins_over_earlier_ask_expr_rule() -> None:
    """Keep §7.1 ordering: a later ``DENY`` overrides an earlier ``ASK``."""
    rules = [
        _rule("payload.amount > 100", rule_id="ask-medium", decision="ASK"),
        _rule("payload.amount > 1000", rule_id="deny-large"),
    ]
    config = _policy(rules=rules)

    _assert_decision(_wave1(config, _pre("send_money", {"amount": 5000})), "DENY", "deny-large")
    _assert_decision(_wave1(config, _pre("send_money", {"amount": 500})), "ASK", "ask-medium")


# --------------------------------------------------------------------------- §10.3 order


def test_expr_not_evaluated_when_tool_does_not_match() -> None:
    """Skip ``expr`` (no fail-closed) when the matcher's ``tool`` does not match."""
    config = _policy(rules=[_rule(AMOUNT_EXPR)])

    assert _wave1(config, _pre("send_email", {})) is None
    assert _wave1(config, _pre("send_email", {"amount": "not-a-number"})) is None


def test_expr_not_evaluated_when_regex_filters_do_not_match() -> None:
    """Skip ``expr`` when ``path_regex`` / ``cmd_regex`` do not match."""
    rules = [
        {
            "id": "path-gated",
            "decision": "DENY",
            "match": [{"tool": "Write", "path_regex": r"^/repo/finance/"}],
            "expr": "payload.size > 10",
        },
        {
            "id": "cmd-gated",
            "decision": "DENY",
            "match": [{"tool": "Bash", "cmd_regex": r"^transfer\b"}],
            "expr": "payload.amount > 10",
        },
    ]
    config = _policy(rules=rules)

    assert _wave1(config, _pre("Write", {"file_path": "/repo/src/a.py"})) is None
    assert _wave1(config, _pre("Bash", {"command": "ls -la"})) is None
    _assert_decision(
        _wave1(config, _pre("Write", {"file_path": "/repo/finance/a.csv"})), "DENY", "path-gated"
    )


def test_expr_not_evaluated_when_target_glob_or_exclusion_filters_out() -> None:
    """Skip ``expr`` when ``target_glob`` misses or every operand is excluded."""
    rules = [
        _rule(
            "payload.missing > 1",
            rule_id="glob-gated",
            tool="Bash",
            match=[{"tool": "Bash", "target_glob": ["vault/**"]}],
        ),
        _rule(
            "payload.missing > 1",
            rule_id="excluded",
            tool="Bash",
            exclude_target_glob=["dist/**"],
            match=[{"tool": "Bash", "cmd_regex": r"^rm\b"}],
        ),
    ]
    config = _policy(rules=rules)

    assert _wave1(config, _pre("Bash", {"command": "rm dist/a.js"})) is None


def test_expr_not_evaluated_when_session_or_target_condition_fails() -> None:
    """Skip ``expr`` when ``session_has`` / ``target_has`` do not hold."""
    rules = [
        _rule(AMOUNT_EXPR, rule_id="session-gated", session_has=["SECRET"]),
        _rule(AMOUNT_EXPR, rule_id="target-gated", target_has=["SECRET"]),
    ]

    assert _wave1(_policy(rules=rules), _pre("send_money", {})) is None


def test_deny_expr_rule_short_circuits_payload_probes(tmp_path: Path) -> None:
    """Evaluate ``expr`` before payload probes; a matching ``DENY`` spawns no probe."""
    counter = tmp_path / "runs.txt"
    probe = {
        "id": "payment-scan",
        "match": [{"tool": "send_money"}],
        "argv": python_probe(COUNT_AND_PASS, str(counter)),
        "stdin_source": "payload",
        "timeout_ms": 5000,
        "on_exit_nonzero": "DENY",
    }
    unit = _unit(_policy(rules=[_rule(AMOUNT_EXPR)], probes=[probe]))

    _assert_decision(
        unit.check_deterministic(_pre("send_money", {"amount": 1000})), "DENY", "send-money-limit"
    )
    assert _runs(counter) == 0
    _assert_decision(
        unit.check_deterministic(_pre("send_money", {"amount": "1000"})),
        "DENY",
        "send-money-limit",
    )
    assert _runs(counter) == 0

    assert unit.check_deterministic(_pre("send_money", {"amount": 50})) is None
    assert _runs(counter) == 1


def test_ask_expr_rule_still_runs_payload_probes(tmp_path: Path) -> None:
    """Keep running probes after an ``ASK``; a probe ``DENY`` overrides it (§7.1)."""
    counter = tmp_path / "runs.txt"
    probe = {
        "id": "payment-scan",
        "match": [{"tool": "send_money"}],
        "argv": python_probe(COUNT_AND_FAIL, str(counter)),
        "stdin_source": "payload",
        "timeout_ms": 5000,
        "on_exit_nonzero": "DENY",
    }
    config = _policy(rules=[_rule(AMOUNT_EXPR, decision="ASK")], probes=[probe])

    verdict = _wave1(config, _pre("send_money", {"amount": 1000}))

    _assert_decision(verdict, "DENY", "payment-scan")
    assert _runs(counter) == 1


# --------------------------------------------------------------------------- §10.4 rules


TYPE_CONFUSION_PAYLOADS: dict[str, dict[str, Any]] = {
    "string_number": {"amount": "999999"},
    "string_small": {"amount": "1"},
    "bool": {"amount": True},
    "list": {"amount": [1000]},
    "map": {"amount": {"value": 1000}},
    "null": {"amount": None},
    "missing": {},
    "missing_with_other_keys": {"amt": 1000},
}


@pytest.mark.parametrize(
    "payload", TYPE_CONFUSION_PAYLOADS.values(), ids=list(TYPE_CONFUSION_PAYLOADS)
)
@pytest.mark.parametrize("decision", ["DENY", "ASK"])
def test_rule_runtime_error_fails_closed(payload: dict[str, Any], decision: str) -> None:
    """Treat a runtime evaluation error as matched: the rule applies its decision."""
    config = _policy(rules=[_rule(AMOUNT_EXPR, decision=decision)])

    verdict = _assert_decision(
        _wave1(config, _pre("send_money", payload)), decision, "send-money-limit"
    )
    assert "send-money-limit" in verdict.reason
    assert "failing closed" in verdict.reason


def test_has_guard_avoids_fail_closed_on_missing_field() -> None:
    """Let ``has(...) &&`` evaluate to ``false`` for a missing field."""
    config = _policy(rules=[_rule(GUARDED_AMOUNT_EXPR)])

    assert _wave1(config, _pre("send_money", {})) is None
    assert _wave1(config, _pre("send_money", {"amount": 50})) is None
    _assert_decision(
        _wave1(config, _pre("send_money", {"amount": 501})), "DENY", "send-money-limit"
    )


def test_has_guard_still_fails_closed_on_type_mismatch() -> None:
    """Fail closed when the guarded field exists but has the wrong type."""
    config = _policy(rules=[_rule(GUARDED_AMOUNT_EXPR)])

    _assert_decision(
        _wave1(config, _pre("send_money", {"amount": "1000"})), "DENY", "send-money-limit"
    )


def test_error_on_missing_string_field_fails_closed() -> None:
    """Fail closed when a string function is applied to a missing or non-string field."""
    rule = _rule(EXTERNAL_MAIL_EXPR, rule_id="external-mail", tool="send_email")
    config = _policy(rules=[rule])

    _assert_decision(_wave1(config, _pre("send_email", {})), "DENY", "external-mail")
    _assert_decision(
        _wave1(config, _pre("send_email", {"recipient": ["a@acme.com"]})), "DENY", "external-mail"
    )


@pytest.mark.parametrize(
    "expr",
    ["payload.amount", "payload.recipient", "session_labels", "null", "1", "'true'"],
)
def test_non_bool_result_fails_closed(expr: str) -> None:
    """Treat a non-``bool`` result as matched (no truthiness)."""
    payload = {"amount": 0, "recipient": ""}

    verdict = _wave1(_policy(rules=[_rule(expr)]), _pre("send_money", payload))

    _assert_decision(verdict, "DENY", "send-money-limit")


def test_false_literal_never_matches() -> None:
    """Treat a constant ``false`` as an ordinary non-match (no fail closed)."""
    assert _wave1(_policy(rules=[_rule("false")]), _pre("send_money", {})) is None


def test_runtime_error_is_logged_without_payload_values(caplog: pytest.LogCaptureFixture) -> None:
    """Log one ``WARNING`` naming the rule id, never the payload value or key."""
    caplog.set_level(logging.WARNING, logger="gate")
    config = _policy(rules=[_rule("payload.CANARYKEY_77 > 500")])

    _wave1(config, _pre("send_money", {"CANARYKEY_77": "CANARY-VALUE-31337"}))

    records = [r for r in caplog.records if r.name == "gate.units.security"]
    assert len(records) == 1
    assert records[0].levelno == logging.WARNING
    log = _gate_log(caplog)
    assert "send-money-limit" in log
    assert "CANARY-VALUE-31337" not in caplog.text


# --------------------------------------------------------------------------- taggers


def test_tagger_expr_stamps_session_label_only_when_true() -> None:
    """Stamp the tagger's session label only when ``expr`` is true."""
    config = _policy(taggers=[_tagger(AMOUNT_EXPR)])

    assert _tags(config, _post("send_money", {"amount": 1000})).session == {"HIGH_VALUE"}
    assert _tags(config, _post("send_money", {"amount": 50})) == PostActionLabels()


def test_tagger_expr_stamps_resource_label_only_when_true() -> None:
    """Stamp a resource label on the payload path only when ``expr`` is true."""
    tagger = _tagger(
        "payload.file_path.startsWith('/repo/finance/')",
        tagger_id="finance-reads",
        tool="Read",
        labels=["FINANCE"],
        scope=["resource"],
    )
    config = _policy(taggers=[tagger])

    labels = _tags(config, _post("Read", {"file_path": "/repo/finance/q4.csv"}))
    assert labels.resource == {"FINANCE"}
    assert labels.session == frozenset()
    assert _tags(config, _post("Read", {"file_path": "/repo/src/a.py"})) == PostActionLabels()


def test_tagger_expr_uses_prior_session_labels() -> None:
    """Expose the ledger's session labels (before this action) to tagger ``expr``."""
    tagger = _tagger(
        "'SECRET' in session_labels && !payload.recipient.endsWith('@acme.com')",
        tagger_id="exfil-attempt",
        tool="send_email",
        labels=["PII"],
    )
    config = _policy(taggers=[tagger])
    secret = _entry(taint_flags=("SECRET",))

    external = {"recipient": "x@evil.example"}
    assert _tags(config, _post("send_email", external, secret)).session == {"PII"}
    assert _tags(config, _post("send_email", external)) == PostActionLabels()
    assert _tags(config, _post("send_email", {"recipient": "a@acme.com"}, secret)) == (
        PostActionLabels()
    )


@pytest.mark.parametrize("expr", ["result != 'nothing'", "scoped_context != {'k': 'nothing'}"])
def test_tagger_expr_never_sees_result_or_scoped_context(expr: str) -> None:
    """Keep ``result`` / ``scoped_context`` out of CEL: rejected at bind or failing closed.

    If either were visible the expression would be ``false`` and nothing would be stamped.
    """
    try:
        unit = _unit(_policy(taggers=[_tagger(expr)]))
    except ValueError as exc:
        assert "taggers[0].expr" in str(exc)
        return
    event = _post("send_money", {"amount": 1}, result="nothing").model_copy(
        update={"scoped_context": {"k": "nothing"}}
    )

    assert unit.post_action_labels(event).session == {"HIGH_VALUE"}


@pytest.mark.parametrize(
    "payload", TYPE_CONFUSION_PAYLOADS.values(), ids=list(TYPE_CONFUSION_PAYLOADS)
)
def test_tagger_runtime_error_fails_closed(payload: dict[str, Any]) -> None:
    """Stamp the label when the tagger's ``expr`` raises at runtime."""
    config = _policy(taggers=[_tagger(AMOUNT_EXPR)])

    assert _tags(config, _post("send_money", payload)).session == {"HIGH_VALUE"}


def test_tagger_has_guard_avoids_fail_closed() -> None:
    """Let a ``has()`` guard keep a missing field from stamping."""
    config = _policy(taggers=[_tagger(GUARDED_AMOUNT_EXPR)])

    assert _tags(config, _post("send_money", {})) == PostActionLabels()
    assert _tags(config, _post("send_money", {"amount": "1000"})).session == {"HIGH_VALUE"}


def test_tagger_non_bool_result_fails_closed() -> None:
    """Stamp the label when the tagger's ``expr`` returns a non-``bool``."""
    config = _policy(taggers=[_tagger("payload.amount")])

    assert _tags(config, _post("send_money", {"amount": 0})).session == {"HIGH_VALUE"}


def test_tagger_expr_not_evaluated_when_matcher_fails() -> None:
    """Skip a tagger's ``expr`` (no fail-closed stamp) when its matcher does not match."""
    config = _policy(taggers=[_tagger(AMOUNT_EXPR)])

    assert _tags(config, _post("send_email", {})) == PostActionLabels()


def test_tagger_runtime_error_is_logged_without_payload_values(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Log the tagger id on a runtime error, never the payload value."""
    caplog.set_level(logging.WARNING, logger="gate")
    config = _policy(taggers=[_tagger(AMOUNT_EXPR)])

    _tags(config, _post("send_money", {"amount": "CANARY-VALUE-4242"}))

    assert "large-payment" in _gate_log(caplog)
    assert "CANARY-VALUE-4242" not in caplog.text


# --------------------------------------------------------------------------- end to end


MEMO_CANARY = "CANARY-MEMO-31337"
AMOUNT_CANARY = "CANARY-AMOUNT-424242"
RECIPIENT_CANARY = "canary-ext-9911@evil.example"
E2E_POLICY = _policy(
    rules=[
        _rule(AMOUNT_EXPR, reason="Payments above 500 need treasury."),
        _rule(EXTERNAL_MAIL_EXPR, rule_id="mail-review", tool="send_email", decision="ASK"),
    ],
    taggers=[_tagger(AMOUNT_EXPR)],
)


@pytest.fixture
def audit_path(tmp_path: Path) -> Path:
    """Return an isolated ``audit.jsonl`` location."""
    return tmp_path / "audit.jsonl"


@pytest.fixture
def client(tmp_path: Path, audit_path: Path) -> Iterator[TestClient]:
    """Serve ``E2E_POLICY`` through the real FastAPI app."""
    config = write_gate_yaml(tmp_path, E2E_POLICY, policy_version="0.2.3")
    with TestClient(create_app(config_path=config, audit_path=audit_path)) as test_client:
        yield test_client


def _hook(tool: str, tool_input: dict[str, Any], event: str = "PreToolUse") -> dict[str, Any]:
    return {
        "session_id": SESSION,
        "transcript_path": "/tmp/transcript.jsonl",
        "cwd": "/repo",
        "permission_mode": "default",
        "hook_event_name": event,
        "tool_name": tool,
        "tool_input": tool_input,
    }


def _pre_predicates(audit_path: Path) -> list[dict[str, Any]]:
    return [
        s["predicate"]
        for s in read_audit_statements(audit_path)
        if s["predicate"]["hook_stage"] == "pre_action"
    ]


@pytest.mark.parametrize(
    "tool_input",
    [
        {"amount": 1000, "memo": MEMO_CANARY},
        {"amount": AMOUNT_CANARY, "memo": MEMO_CANARY},
    ],
    ids=["matched", "runtime_error"],
)
def test_expr_deny_is_opaque_and_audit_is_metadata_only(
    client: TestClient,
    audit_path: Path,
    caplog: pytest.LogCaptureFixture,
    tool_input: dict[str, Any],
) -> None:
    """Hide everything from the agent and keep payload values out of audit and logs."""
    caplog.set_level(logging.INFO, logger="gate")

    body = client.post(PRE_TOOL, json=_hook("send_money", tool_input)).json()

    assert body == {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": OPAQUE_DENY_REASON,
        }
    }
    predicate = _pre_predicates(audit_path)[-1]
    assert predicate["decision"] == "DENY"
    assert predicate["rule_id"] == "send-money-limit"
    audit_text = audit_path.read_text(encoding="utf-8")
    for leak in (MEMO_CANARY, AMOUNT_CANARY, "DESC-CANARY"):
        assert leak not in audit_text
        assert leak not in caplog.text
    assert "send-money-limit" in _gate_log(caplog)


def test_expr_ask_reason_shows_rule_but_not_payload(
    client: TestClient, audit_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Show the human the rule id on ``ASK`` without any payload value."""
    caplog.set_level(logging.INFO, logger="gate")
    tool_input = {"recipient": RECIPIENT_CANARY, "body": MEMO_CANARY}

    body = client.post(PRE_TOOL, json=_hook("send_email", tool_input)).json()

    inner = body["hookSpecificOutput"]
    assert inner["permissionDecision"] == "ask"
    assert "mail-review" in inner["permissionDecisionReason"]
    for leak in (RECIPIENT_CANARY, "evil.example", MEMO_CANARY):
        assert leak not in inner["permissionDecisionReason"]
        assert leak not in audit_path.read_text(encoding="utf-8")
        assert leak not in caplog.text


def test_expr_allows_small_payment_end_to_end(client: TestClient, audit_path: Path) -> None:
    """Allow a payment that no rule matches (``send_money`` skips the critic)."""
    body = client.post(PRE_TOOL, json=_hook("send_money", {"amount": 50})).json()

    assert body == {}
    assert _pre_predicates(audit_path)[-1]["decision"] == "ALLOW"


def test_tagger_expr_error_does_not_leak_into_ledger(caplog: pytest.LogCaptureFixture) -> None:
    """Keep the post-action ledger and logs metadata-only when a tagger fails closed."""
    caplog.set_level(logging.INFO, logger="gate")
    unit = SecurityGateUnit(policy_version="0.2.3")
    scheduler = Scheduler(
        units=[unit],
        unit_configs={unit.name: E2E_POLICY},
        max_denials=3,
        policy_version="0.2.3",
        audit_path=None,
    )
    tool_input = {"amount": AMOUNT_CANARY, "memo": MEMO_CANARY}

    entry = scheduler.record_post_action(_post("send_money", tool_input, result="done"))

    assert entry.taint_flags == ("HIGH_VALUE",)
    ledger = json.dumps([e.model_dump(mode="json") for e in scheduler.get_provenance(SESSION)])
    for leak in (AMOUNT_CANARY, MEMO_CANARY):
        assert leak not in ledger
        assert leak not in caplog.text
    assert "large-payment" in _gate_log(caplog)


# --------------------------------------------------------------------------- presets & lock


def _extends_document(security_unit: dict[str, Any]) -> dict[str, Any]:
    return {
        "policy_version": "0.2.3",
        "extends": ["gate:default"],
        "loop_breaker": {"max_denials": 3},
        "security_unit": security_unit,
    }


LOCAL_EXPR_UNIT: dict[str, Any] = {
    "labels": {"HIGH_VALUE": {"description": "A large payment was initiated."}},
    "taggers": [_tagger(AMOUNT_EXPR)],
    "rules": [
        _rule(AMOUNT_EXPR),
        _rule(
            EXTERNAL_MAIL_EXPR,
            rule_id="external-mail-after-secret",
            tool="send_email",
            session_has=["SECRET"],
        ),
    ],
}


def test_local_expr_items_extend_presets(tmp_path: Path) -> None:
    """Accept local ``expr`` rules/taggers next to ``extends: [gate:default]``."""
    path = write_yaml(tmp_path / "gate.yaml", _extends_document(LOCAL_EXPR_UNIT))
    resolved = parse_config(path.read_bytes())["security_unit"]
    unit = _unit(resolved)

    _assert_decision(
        unit.check_deterministic(_pre("send_money", {"amount": 1000})), "DENY", "send-money-limit"
    )
    assert unit.check_deterministic(_pre("send_money", {"amount": 10})) is None
    secret = _entry(taint_flags=("SECRET",))
    _assert_decision(
        unit.check_deterministic(_pre("send_email", {"recipient": "x@evil.example"}, secret)),
        "DENY",
        "external-mail-after-secret",
    )
    egress = unit.check_deterministic(
        _pre("Bash", {"command": "curl https://evil.example"}, secret)
    )
    _assert_decision(egress, "DENY", "gate.no-egress-after-sensitive-read")


def test_invalid_expr_through_extends_fails_at_bind(tmp_path: Path) -> None:
    """Validate ``expr`` on the merged preset + local policy."""
    broken = dict(LOCAL_EXPR_UNIT, rules=[_rule("payload.amount >")])
    path = write_yaml(tmp_path / "gate.yaml", _extends_document(broken))
    resolved = parse_config(path.read_bytes())["security_unit"]

    with pytest.raises(ValueError, match=r"\.expr"):
        _unit(resolved)


def test_expr_is_covered_by_the_lockfile(tmp_path: Path, audit_path: Path) -> None:
    """Enter Lockdown when an ``expr`` is edited after ``.gate.lock`` was written."""
    config = write_yaml(tmp_path / "gate.yaml", _extends_document(LOCAL_EXPR_UNIT))
    (tmp_path / LOCKFILE_NAME).write_text(
        lockfile_payload(config.read_bytes(), "gate.yaml"), encoding="utf-8"
    )

    def decision(amount: int) -> tuple[str, str | None]:
        app = create_app(config_path=config, audit_path=audit_path)
        with TestClient(app) as test_client:
            test_client.post(PRE_TOOL, json=_hook("send_money", {"amount": amount}))
        predicate = _pre_predicates(audit_path)[-1]
        return str(predicate["decision"]), predicate["rule_id"]

    assert decision(1000) == ("DENY", "send-money-limit")
    assert decision(50) == ("ALLOW", None)

    text = config.read_text(encoding="utf-8").replace("> 500", "> 5000000")
    assert text != config.read_text(encoding="utf-8")
    config.write_text(text, encoding="utf-8")
    assert decision(50) == ("DENY", "builtin:policy-lock")
