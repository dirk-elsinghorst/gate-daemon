"""Regression tests: a ``#`` must not hide the rest of a shell command from Wave 1 (§7.5.1).

Every command marked as executed below was checked against ``bash``, which runs its last part.
"""

from __future__ import annotations

from typing import Any

import pytest

from gate.models import GateVerdict
from gate.targets import compile_glob, event_targets, excluded_targets, remaining_targets
from gate.units.security import SecurityGateUnit
from tests.helpers import base_policy, make_event

SELF_PROTECT = "builtin:self-protect"
RM = "rm gate.yaml"
RULES = [
    {
        "id": "rm-migrations",
        "decision": "DENY",
        "match": [{"tool": "Bash", "target_glob": ["migrations/**"]}],
    },
    {
        "id": "rm-outside-build",
        "decision": "ASK",
        "match": [{"tool": "Bash", "cmd_regex": r"\brm\b"}],
        "exclude_target_glob": ["dist/**"],
    },
]


def _verdict(command: str, **policy: Any) -> GateVerdict | None:
    unit = SecurityGateUnit(policy_version="test")
    unit.bind("session-1", base_policy(**policy))
    return unit.check_deterministic(make_event("Bash", {"command": command}))


@pytest.mark.parametrize(
    "command",
    [
        f"echo a#b; {RM}",
        "curl https://example.com/#frag; rm .gate.lock",
        f"echo ok # harmless\n{RM}",
        f"echo a#b # c\n{RM}",
        f'echo "foo # bar"; {RM}',
        f"echo 'foo # bar'; {RM}",
        f"echo ok \\# x; {RM}",
        f"echo ''#; {RM}",
        f"echo a\r#b; {RM}",
        f"echo a\u00a0#b; {RM}",
        f"echo a\\\n#b; {RM}",
        f"echo $'a\\'b # '; {RM}",
        f"echo ${{x:- #}}; {RM}",
        f'echo "$(echo " # ")"; {RM}',
        f"echo `echo a #`; {RM}",
        "echo $(date); rm 'gate.yaml' # it's",
        "rm \\\ngate.yaml",
        "rm gate.\\\nyaml",
    ],
)
def test_a_hash_never_hides_an_executed_command(command: str) -> None:
    """Self-protection sees every part that a shell would run."""
    verdict = _verdict(command)
    assert verdict is not None
    assert (verdict.decision, verdict.rule_id) == ("DENY", SELF_PROTECT)


@pytest.mark.parametrize(
    "command",
    [
        f"echo ok # {RM}",
        f"# {RM}\necho ok",
        f"echo ok;# {RM}",
        f"echo ok &&\t# {RM}\n true",
        f"echo \\\n# {RM}",
        "echo ok # it's fine: gate.yaml",
    ],
)
def test_a_real_comment_is_still_ignored(command: str) -> None:
    """An unquoted ``#`` that starts a word hides the rest of its line, as in a shell."""
    assert _verdict(command) is None
    assert "gate.yaml" not in event_targets({"command": command})


def test_an_unclear_comment_is_kept() -> None:
    """After a construct the word splitter cannot follow, comment text counts as targets."""
    assert "gate.yaml" in event_targets({"command": f"echo $(date) # {RM}"})


def test_policy_rules_and_exclusions_see_past_a_hash() -> None:
    """Target globs match after a ``#``, and an exclusion cannot swallow the hidden part."""
    denied = _verdict("echo a#b; rm migrations/x.sql", rules=RULES)
    assert denied is not None and denied.rule_id == "rm-migrations"

    assert _verdict("rm dist/a.js", rules=RULES) is None
    assert _verdict("rm dist/a.js # clean up src", rules=RULES) is None
    asked = _verdict("rm dist/a#b src/app.py", rules=RULES)
    assert asked is not None and asked.rule_id == "rm-outside-build"

    globs = (compile_glob("dist/**"),)
    payload = {"command": "rm dist/a#b; rm src/app.py"}
    assert remaining_targets(payload, globs) == ("src/app.py",)
    assert excluded_targets(payload, globs) == {"dist/a#b"}


def test_control_commands_are_seen_beside_an_unbalanced_comment() -> None:
    """A quote inside a comment does not disturb the check of the kill-switch commands."""
    verdict = _verdict("gate re's'ume --reason x # it's")
    assert verdict is not None and verdict.rule_id == SELF_PROTECT
