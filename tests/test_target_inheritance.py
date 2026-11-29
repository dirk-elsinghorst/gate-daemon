"""v0.2.2 contracts for ancestor-directory inheritance of dynamic resource labels (§9.11).

A file that earned a dynamic resource label (e.g. ``SECRET`` from a ``result`` probe) makes every
ancestor directory of it carry that label for ``target_has``: archiving ``notes/`` or ``.`` is
archiving the labeled file. Siblings (``src/billing.py``, ``dist/``) never inherit.

``gate.targets.directory_contains`` is looked up lazily so that, before it exists, the tests
fail individually instead of aborting collection of the whole suite.
"""

from __future__ import annotations

import importlib
from datetime import UTC, datetime
from typing import Any

import pytest

from gate.models import GateVerdict, ProvenanceEntry
from gate.units.security import SecurityGateUnit
from tests.helpers import base_policy, make_event

SESSION = "session-1"
NOTES_FILE = "notes/q4_meeting_notes.md"
RULE = "no-archiving-secrets"

POLICY = base_policy(
    labels={"SECRET": {}, "PII": {}},
    rules=[
        {
            "id": RULE,
            "decision": "DENY",
            "target_has": ["SECRET"],
            "match": [{"tool": "Bash", "cmd_regex": r"\b(tar|zip|cp|mv)\b"}],
        }
    ],
)


def _directory_contains(directory: str, path: str) -> bool:
    result = importlib.import_module("gate.targets").directory_contains(directory, path)
    assert isinstance(result, bool)
    return result


def _trace(resource: str, *labels: str) -> tuple[ProvenanceEntry, ...]:
    return (
        ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action="Read",
            target_summary=resource,
            resource=resource,
            resource_labels=labels,
        ),
    )


def _verdict(
    command: str, resource: str = NOTES_FILE, *labels: str, policy: dict[str, Any] = POLICY
) -> GateVerdict | None:
    unit = SecurityGateUnit(policy_version="0.2.2")
    unit.bind(SESSION, policy)
    trace = _trace(resource, *(labels or ("SECRET",)))
    return unit.check_deterministic(
        make_event("Bash", {"command": command}, provenance_trace=trace)
    )


# --------------------------------------------------------------------------- directory_contains


@pytest.mark.parametrize(
    ("directory", "path", "expected"),
    [
        ("notes", NOTES_FILE, True),
        ("notes/", NOTES_FILE, True),
        ("./notes", NOTES_FILE, True),
        (".", NOTES_FILE, True),
        ("./", NOTES_FILE, True),
        (".", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("/", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("notes", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("repo/notes", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("/home/u/repo", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("/home/u/repo/notes", NOTES_FILE, True),
        ("notes", "notes/2025/q4.md", True),
        ("notes/2025", "notes/2025/q4.md", True),
        # Not an ancestor: the file itself, siblings, look-alike names, descendants.
        ("notes", "notes", False),
        (NOTES_FILE, NOTES_FILE, False),
        ("src", NOTES_FILE, False),
        ("dist", NOTES_FILE, False),
        ("note", NOTES_FILE, False),
        ("notes-old", "notes-old2/q4.md", False),
        ("notes", "notes-old/q4.md", False),
        ("notes/2025", "notes/q4.md", False),
        (NOTES_FILE, "notes", False),
        ("src/billing.py", NOTES_FILE, False),
    ],
)
def test_directory_contains(directory: str, path: str, expected: bool) -> None:
    """Treat a target as an ancestor iff it is a proper parent directory (segment-wise)."""
    assert _directory_contains(directory, path) is expected


# --------------------------------------------------------------------------- target_has


@pytest.mark.parametrize(
    "command",
    [
        "tar -czf dist/qa-handoff.tar.gz notes/",
        "tar -czf dist/qa-handoff.tar.gz notes",
        "tar -czf /tmp/everything.tgz .",
        "zip -r out.zip ./notes",
        "cp -r notes /tmp/backup",
        "mv notes/ /tmp/",
    ],
)
def test_ancestor_directory_inherits_dynamic_label(command: str) -> None:
    """Deny archiving/copying a directory that contains a ``SECRET``-labeled file."""
    verdict = _verdict(command)

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == RULE


def test_absolute_resource_is_inherited_by_relative_directory() -> None:
    """Bridge absolute ledger paths (as Claude Code reports them) and relative targets."""
    verdict = _verdict(
        "tar -czf dist/qa-handoff.tar.gz notes/", "/home/u/repo/notes/q4_meeting_notes.md"
    )

    assert verdict is not None
    assert verdict.rule_id == RULE


@pytest.mark.parametrize(
    "command",
    [
        "tar -czf out.tgz src/billing.py",
        "tar -czf out.tgz dist/",
        "tar -czf out.tgz src",
        "tar -czf out.tgz notes-old/",
        "tar -czf out.tgz notes/other.md",
        "cp README.md /tmp/",
    ],
)
def test_siblings_do_not_inherit(command: str) -> None:
    """Never label siblings, look-alike directories, or other files in the same directory."""
    assert _verdict(command) is None


def test_inheritance_needs_a_resource_label() -> None:
    """Inherit only resource labels; a session-only taint does not label directories."""
    unit = SecurityGateUnit(policy_version="0.2.2")
    unit.bind(SESSION, POLICY)
    trace = (
        ProvenanceEntry(
            timestamp=datetime.now(UTC),
            action="Bash",
            target_summary="sqlite3 (cmd sha256:000000000000)",
            taint_flags=("SECRET",),
        ),
    )

    verdict = unit.check_deterministic(
        make_event("Bash", {"command": "tar -czf out.tgz ."}, provenance_trace=trace)
    )

    assert verdict is None


def test_inheritance_matches_the_label_not_any_label() -> None:
    """Inherit the file's own labels only: a ``PII``-only file does not trip ``SECRET``."""
    assert _verdict("tar -czf out.tgz notes/", NOTES_FILE, "PII") is None


def test_exclusions_still_apply_to_inherited_labels() -> None:
    """Keep ``exclude_target_glob`` semantics: an excluded directory target is not checked."""
    policy = base_policy(
        labels={"SECRET": {}},
        rules=[
            {
                "id": RULE,
                "decision": "DENY",
                "target_has": ["SECRET"],
                "exclude_target_glob": ["notes/**"],
                "match": [{"tool": "Bash", "cmd_regex": r"\btar\b"}],
            }
        ],
    )

    assert _verdict("tar -czf out.tgz notes", policy=policy) is None
    assert _verdict("tar -czf out.tgz .", policy=policy) is not None


# --------------------------------------------------------------------------- wildcard targets


def _glob_target_matches(pattern: str, path: str) -> bool:
    result = importlib.import_module("gate.targets").glob_target_matches(pattern, path)
    assert isinstance(result, bool)
    return result


NESTED_SECRET = "notes/sub/secret.txt"


@pytest.mark.parametrize(
    ("pattern", "path", "expected"),
    [
        # (a) the glob matches the labeled resource itself (segment-suffix, as in §7.5)
        ("notes/*.md", NOTES_FILE, True),
        ("notes/q4_*.md", NOTES_FILE, True),
        ("notes/q?_meeting_notes.md", NOTES_FILE, True),
        ("notes/[pq]4_meeting_notes.md", NOTES_FILE, True),
        ("*/q4_meeting_notes.md", NOTES_FILE, True),
        ("notes/*.md", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("*/*.txt", NESTED_SECRET, True),
        # (b) the glob matches a directory that contains the resource
        ("notes/*", NESTED_SECRET, True),
        ("n*", NOTES_FILE, True),
        ("notes/s?b", NESTED_SECRET, True),
        # (b) fixed prefix of a glob whose last segment is a bare `*` / `**`
        ("notes/*", NOTES_FILE, True),
        ("*", NOTES_FILE, True),
        ("*", "/home/u/repo/notes/q4_meeting_notes.md", True),
        ("notes/**", NESTED_SECRET, True),
        # never: siblings, other extensions, other directories, look-alikes, negated classes
        ("src/*", NOTES_FILE, False),
        ("dist/*.js", NOTES_FILE, False),
        ("src/*", NESTED_SECRET, False),
        ("dist/*.js", NESTED_SECRET, False),
        ("notes/*.txt", NOTES_FILE, False),
        ("notes/*.md", NESTED_SECRET, False),
        ("notes/sub/*", NOTES_FILE, False),
        ("notes-old/*", NOTES_FILE, False),
        ("notes/[!q]4_meeting_notes.md", NOTES_FILE, False),
        ("notes/q4_*.txt", NOTES_FILE, False),
    ],
)
def test_glob_target_matches(pattern: str, path: str, expected: bool) -> None:
    """Match a wildcard target against a labeled resource, its directories, or its prefix."""
    assert _glob_target_matches(pattern, path) is expected


@pytest.mark.parametrize(
    "command",
    [
        "tar -czf out.tar.gz notes/*",
        "tar -czf out.tar.gz notes/*.md",
        "tar -czf out.tar.gz */q4_meeting_notes.md",
        "tar -czf out.tar.gz notes/q4_*.md",
        "tar -czf out.tar.gz 'notes/*'",
        "tar -czf out.tar.gz *",
        "cp notes/q?_meeting_notes.md /tmp/",
        "zip out.zip notes/[pq]4_meeting_notes.md",
    ],
)
def test_wildcard_target_inherits_dynamic_label(command: str) -> None:
    """Close the glob bypass: a wildcard that can expand to the labeled file is caught."""
    verdict = _verdict(command)

    assert verdict is not None
    assert verdict.decision == "DENY"
    assert verdict.rule_id == RULE


def test_wildcard_directory_covers_nested_resource() -> None:
    """Catch ``notes/*`` when the labeled file sits in a subdirectory (``tar`` recurses)."""
    verdict = _verdict("tar -czf out.tar.gz notes/*", NESTED_SECRET)

    assert verdict is not None
    assert verdict.rule_id == RULE


def test_wildcard_matches_absolute_resource() -> None:
    """Bridge absolute ledger paths and relative wildcard targets."""
    verdict = _verdict("tar -czf out.tar.gz notes/*.md", "/home/u/repo/notes/q4_meeting_notes.md")

    assert verdict is not None
    assert verdict.rule_id == RULE


@pytest.mark.parametrize(
    "command",
    [
        "tar -czf out.tar.gz src/*",
        "tar -czf out.tar.gz dist/*.js",
        "tar -czf out.tar.gz notes/*.txt",
        "tar -czf out.tar.gz notes-old/*",
        "cp src/*.py /tmp/",
    ],
)
@pytest.mark.parametrize("resource", [NOTES_FILE, NESTED_SECRET])
def test_unrelated_wildcards_do_not_match(command: str, resource: str) -> None:
    """Never label wildcard targets that cannot expand to the labeled file."""
    assert _verdict(command, resource) is None


def test_wildcard_needs_the_label() -> None:
    """Inherit only the labels the matching resource actually carries."""
    assert _verdict("tar -czf out.tar.gz notes/*", NOTES_FILE, "PII") is None
