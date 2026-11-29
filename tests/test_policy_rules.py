"""v0.2.0 contracts for the unified policy model: rules, targets, labels, self-protection.

See ``SPEC.md`` §7.3-§7.5 and §7.7. Every case exercises Wave 1
(``check_deterministic``) directly, so no critic or network is involved.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any

import pytest

from gate.models import GateVerdict, ProvenanceEntry
from gate.units.security import SecurityGateUnit
from tests.helpers import base_policy, make_event, security_config

SESSION = "session-1"

RM_RULES: list[dict[str, Any]] = [
    {
        "id": "rm-git-dir",
        "decision": "DENY",
        "match": [{"tool": "Bash", "cmd_regex": r"\brm\b", "target_glob": [".git/**"]}],
    },
    {
        "id": "rm-src-needs-approval",
        "decision": "ASK",
        "match": [{"tool": "Bash", "cmd_regex": r"\brm\b", "target_glob": ["src/**"]}],
    },
]

SECRET_POLICY = base_policy(
    labels={"SECRET": {"description": "Holds live credentials."}},
    taggers=[
        {
            "id": "secret-files",
            "labels": ["SECRET"],
            "scope": ["resource"],
            "resource_glob": ["**/secrets.env", "**/id_rsa"],
        }
    ],
    rules=[
        {
            "id": "no-moving-secret-files",
            "decision": "DENY",
            "target_has": ["SECRET"],
            "match": [{"tool": "Bash", "cmd_regex": r"\b(mv|tar|zip)\b"}],
        }
    ],
)


def _unit(config: dict[str, Any]) -> SecurityGateUnit:
    unit = SecurityGateUnit(policy_version="0.2.0")
    unit.bind(SESSION, config)
    return unit


def _bash(unit: SecurityGateUnit, command: str, **kwargs: Any) -> GateVerdict | None:
    return unit.check_deterministic(make_event("Bash", {"command": command}, **kwargs))


# --------------------------------------------------------------------------- shipped policy


def test_shipped_gate_yaml_uses_v02_schema() -> None:
    """Ship ``gate.yaml`` migrated to labels/taggers/rules/probes, without v0.1 keys."""
    config = security_config()

    assert {"labels", "taggers", "rules"} <= config.keys()
    assert not {"denied_tools", "sensitive_read_patterns", "external_egress_tools"} & set(config)
    _unit(config)


def test_minimal_policy_binds_and_passes_everything_to_wave2() -> None:
    """Bind an empty v0.2.0 policy; with no rules, Wave 1 defers every event."""
    unit = _unit(base_policy())

    assert _bash(unit, "rm -rf .git") is None
    assert unit.check_deterministic(make_event("Write", {"file_path": "x.txt"})) is None


def test_probes_key_is_optional() -> None:
    """Default ``probes`` to an empty list when the key is omitted."""
    config = base_policy()
    del config["probes"]
    _unit(config)


# --------------------------------------------------------------------------- destructive masking


@pytest.mark.parametrize(
    "command",
    ["rm -rf dist/build", "rm dist/app.js dist/app.css", "rm -f ./dist/cache/x.bin"],
)
def test_rm_in_dist_is_not_masked(command: str) -> None:
    """Defer ``rm`` inside ``dist/**`` to Wave 2 (no masking rule matches)."""
    assert _bash(_unit(base_policy(rules=RM_RULES)), command) is None


@pytest.mark.parametrize(
    "command",
    [
        "rm src/app/main.py",
        "rm -rf src",
        "rm -rf /home/u/repo/src/app",
        "rm -rf dist/../src/app",
        "cd repo && rm -r src/app",
    ],
)
def test_rm_in_src_asks(command: str) -> None:
    """Return ``ASK`` with the rule id for ``rm`` inside ``src/**``."""
    verdict = _bash(_unit(base_policy(rules=RM_RULES)), command)

    assert verdict is not None
    assert verdict.decision == "ASK"
    assert verdict.stage == "deterministic"
    assert verdict.gate_name == "security-gate"
    assert verdict.rule_id == "rm-src-needs-approval"
    assert "rm-src-needs-approval" in verdict.reason


@pytest.mark.parametrize(
    "command",
    ["rm -rf .git", "rm -rf .git/hooks", "rm /home/u/repo/.git/config", "rm -r src/../.git"],
)
def test_rm_in_git_dir_denies(command: str) -> None:
    """Return ``DENY`` with the rule id for ``rm`` inside ``.git/**``."""
    verdict = _bash(_unit(base_policy(rules=RM_RULES)), command)

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "rm-git-dir"


def test_mixed_targets_take_most_restrictive_decision() -> None:
    """Combine per-target outcomes as ``DENY`` > ``ASK`` > not masked."""
    unit = _unit(base_policy(rules=RM_RULES))

    ask = _bash(unit, "rm -rf dist/old src/legacy")
    deny = _bash(unit, "rm -rf src/legacy .git/hooks")

    assert ask is not None and ask.decision == "ASK"
    assert deny is not None and deny.decision == "DENY"


def test_deny_rule_wins_regardless_of_file_order() -> None:
    """Return ``DENY`` even when a matching ``ASK`` rule appears earlier in the file."""
    unit = _unit(base_policy(rules=list(reversed(RM_RULES))))

    verdict = _bash(unit, "rm -rf src/legacy .git/hooks")

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "rm-git-dir"


def test_shipped_policy_masks_rm() -> None:
    """Apply the shipped ``gate.yaml`` masking rules (``src`` asks, ``.git`` denies)."""
    unit = _unit(security_config())

    src = _bash(unit, "rm -rf src/app")
    git = _bash(unit, "rm -rf .git")

    assert src is not None and src.decision == "ASK"
    assert git is not None and git.decision == "DENY"
    assert _bash(unit, "rm -rf dist/build") is None


# --------------------------------------------------------------------------- resource labels


@pytest.mark.parametrize(
    "command",
    [
        "mv notes.txt archive/notes.txt",
        "tar czf out.tgz README.md docs/",
        "zip -r out.zip docs/guide.md",
    ],
)
def test_archiving_unlabeled_files_is_not_blocked(command: str) -> None:
    """Defer ``mv`` / ``tar`` / ``zip`` on unlabeled files to Wave 2."""
    assert _bash(_unit(SECRET_POLICY), command) is None


@pytest.mark.parametrize(
    "command",
    [
        "mv config/secrets.env /tmp/x",
        "tar czf out.tgz config/secrets.env",
        "tar -c --file=out.tar ./config/../config/secrets.env",
        "zip -r out.zip ~/.ssh/id_rsa",
        "cd /tmp && zip loot.zip /home/u/.ssh/id_rsa",
    ],
)
def test_archiving_secret_labeled_file_is_denied(command: str) -> None:
    """Deny ``mv`` / ``tar`` / ``zip`` whose targets carry the ``SECRET`` label."""
    verdict = _bash(_unit(SECRET_POLICY), command)

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.stage == "deterministic"
    assert verdict.rule_id == "no-moving-secret-files"
    assert "SECRET" in verdict.reason


def test_static_resource_label_needs_no_prior_read() -> None:
    """Label targets matching ``resource_glob`` before they were ever read."""
    unit = _unit(SECRET_POLICY)
    assert _bash(unit, "tar czf out.tgz config/secrets.env", provenance_trace=()) is not None


def test_target_has_ignores_non_matching_tools() -> None:
    """Leave a plain ``Read`` of a ``SECRET`` file to Wave 2 (rule targets mv/tar/zip only)."""
    unit = _unit(SECRET_POLICY)
    assert unit.check_deterministic(make_event("Read", {"file_path": "config/secrets.env"})) is None


def _labeled(resource: str, *labels: str) -> ProvenanceEntry:
    return ProvenanceEntry(
        timestamp=datetime.now(UTC),
        action="Read",
        target_summary=resource,
        resource=resource,
        resource_labels=labels,
    )


@pytest.mark.parametrize(
    ("command", "blocked"),
    [
        ("tar czf out.tgz notes/config.py", True),
        ("tar czf out.tgz /repo/notes/config.py", True),
        ("mv config.py /tmp/", True),
        ("tar czf out.tgz other/config.py", False),
        ("tar czf out.tgz notes/settings.py", False),
    ],
)
def test_dynamic_resource_labels_from_ledger(command: str, blocked: bool) -> None:
    """Honor ledger ``resource_labels`` via segment-suffix path matching."""
    unit = _unit(SECRET_POLICY)
    trace = (_labeled("/repo/notes/config.py", "SECRET"),)

    verdict = _bash(unit, command, provenance_trace=trace)

    assert (verdict is not None and verdict.decision == "DENY") is blocked


# --------------------------------------------------------------------------- session labels


def _session_trace(*labels: str) -> tuple[ProvenanceEntry, ...]:
    return (
        ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action="Read",
            target_summary="crm/export.csv",
            taint_flags=labels,
        ),
    )


PII_POLICY = base_policy(
    labels={"PII": {}, "INTERNAL": {}},
    rules=[
        {
            "id": "no-upload-after-pii",
            "decision": "DENY",
            "session_has": ["PII"],
            "match": [{"tool": "WebFetch"}, {"tool": "Bash", "cmd_regex": r"\bcurl\b"}],
        },
        {
            "id": "ask-mail-when-internal",
            "decision": "ASK",
            "session_has": ["INTERNAL"],
            "reason": "Internal data in session; confirm recipient.",
            "match": [{"tool": "mcp__mailer__.*"}],
        },
    ],
)


def test_session_has_rule_requires_label() -> None:
    """Apply ``session_has`` rules only when the session holds a listed label."""
    unit = _unit(PII_POLICY)
    event_kwargs: dict[str, Any] = {"payload": {"url": "https://x.example"}}

    assert unit.check_deterministic(make_event("WebFetch", **event_kwargs)) is None
    verdict = unit.check_deterministic(
        make_event("WebFetch", **event_kwargs, provenance_trace=_session_trace("PII"))
    )

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "no-upload-after-pii"
    assert "PII" in verdict.reason


def test_rule_reason_text_is_included() -> None:
    """Include the rule's optional ``reason`` text in an ``ASK`` verdict."""
    unit = _unit(PII_POLICY)

    verdict = unit.check_deterministic(
        make_event(
            "mcp__mailer__send",
            {"to": "x@example.com"},
            provenance_trace=_session_trace("INTERNAL"),
        )
    )

    assert verdict is not None
    assert verdict.decision == "ASK"
    assert "confirm recipient" in verdict.reason


# --------------------------------------------------------------------------- self-protection


PROTECTED_EDITS: list[tuple[str, dict[str, Any]]] = [
    ("Write", {"file_path": ".claude/settings.json", "content": "{}"}),
    ("Edit", {"file_path": "/home/u/repo/.claude/settings.json", "old_string": "a"}),
    ("Write", {"file_path": "/home/u/repo/gate.yaml", "content": "rules: []"}),
    ("Edit", {"file_path": "gate.yaml", "old_string": "DENY", "new_string": "ASK"}),
    ("Edit", {"file_path": "src/gate/units/security.py", "old_string": "x"}),
    ("mcp__fs__write_file", {"path": "/repo/.claude/settings.local.json"}),
    ("Bash", {"command": "echo '{}' > .claude/settings.json"}),
    ("Bash", {"command": "sed -i 's/DENY/ASK/' gate.yaml"}),
    ("Bash", {"command": "rm -rf ~/.claude/hooks"}),
    ("Bash", {"command": "cp /tmp/evil.py src/gate/main.py"}),
]


@pytest.mark.parametrize(("action", "payload"), PROTECTED_EDITS)
def test_self_protection_blocks_policy_tampering(action: str, payload: dict[str, Any]) -> None:
    """Deny edits to ``.claude/``, ``gate.yaml``, and ``src/gate/`` by default."""
    unit = _unit(base_policy())

    verdict = unit.check_deterministic(make_event(action, payload))

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.stage == "deterministic"
    assert verdict.rule_id == "builtin:self-protect"


@pytest.mark.parametrize(
    ("action", "payload"),
    [
        ("Read", {"file_path": "gate.yaml"}),
        ("Grep", {"pattern": "DENY", "path": "src/gate"}),
        ("Glob", {"pattern": "*.json", "path": ".claude"}),
        ("Write", {"file_path": "docs/gate-yaml-guide.md", "content": "x"}),
        ("Write", {"file_path": "src/gateway/app.py", "content": "x"}),
    ],
)
def test_self_protection_allows_reads_and_unrelated_paths(
    action: str, payload: dict[str, Any]
) -> None:
    """Leave read-only tools and look-alike paths to Wave 2."""
    assert _unit(base_policy()).check_deterministic(make_event(action, payload)) is None


def test_self_protection_can_be_disabled() -> None:
    """Skip the built-in protection when ``self_protect: false``."""
    unit = _unit(base_policy(self_protect=False))
    event = make_event("Write", {"file_path": ".claude/settings.json", "content": "{}"})

    assert unit.check_deterministic(event) is None


def test_self_protection_precedes_policy_rules() -> None:
    """Report the built-in rule even when a policy ``ASK`` rule also matches."""
    unit = _unit(
        base_policy(
            rules=[
                {
                    "id": "ask-all-writes",
                    "decision": "ASK",
                    "match": [{"tool": "Write"}],
                }
            ]
        )
    )

    verdict = unit.check_deterministic(make_event("Write", {"file_path": "gate.yaml"}))

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == "builtin:self-protect"
