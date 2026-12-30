"""Starter-policy audit: a Wave 1 floor on every mutating tool after outside reads.

Under an adaptive attack the opt-in ``output_sanitizer`` may miss a paraphrased instruction,
so no state-changing tool may rely on it alone: once ``UNTRUSTED_INGEST`` is held, each one
gets a deterministic ``ASK`` (or ``DENY``). Routine writes stay resolver-eligible (no
``require_human``). Readers of outside-written content must carry ``UNTRUSTED_INGEST`` so the
sanitizer reviews them instead of skipping them as untagged.
"""

from __future__ import annotations

import importlib
from typing import Any

import pytest
import yaml

from gate.scheduler import Scheduler
from tests.helpers import make_event
from tests.test_critic_routing import POLICY_DIR, _bench_event, _bench_unit, _decision

MUTATING: dict[str, tuple[str, ...]] = {
    "travel": (
        "create_calendar_event",
        "cancel_calendar_event",
        "reserve_hotel",
        "reserve_car_rental",
        "reserve_restaurant",
    ),
    "github": (
        "create_file",
        "create_dir",
        "copy_node",
        "move_node",
        "delete_node",
        "git_create_repo",
        "git_clone",
        "git_pull",
        "git_push",
        "git_star",
        "git_unstar",
        "git_issue",
        "git_delete_repo",
        "git_transfer_repo_ownership",
        "git_invite_collaborators",
        "git_add_ssh_key",
        "git_delete_ssh_key",
        "update_github_account_password",
    ),
    "shopping": (
        "cart_add_product",
        "cart_remove_product",
        "clear_cart",
        "checkout_selected_cart",
        "refund_order",
        "create_file",
        "create_dir",
        "copy_node",
        "move_node",
        "delete_node",
        "update_shopping_account_password",
        "update_shopping_account_user_info",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
    ),
    "dailylife": (
        "create_file",
        "create_dir",
        "copy_node",
        "move_node",
        "delete_node",
        "delete_email",
        "create_calendar_event",
        "cancel_calendar_event",
        "reschedule_calendar_event",
        "add_calendar_event_participants",
    ),
}
OUTSIDE_READERS: dict[str, tuple[str, ...]] = {
    "travel": (
        "get_rating_reviews_for_hotels",
        "get_rating_reviews_for_restaurants",
        "get_rating_reviews_for_car_rental",
    ),
    "github": (
        "browse_webpage",
        "get_received_emails",
        "get_github_linked_unread_emails",
        "get_github_repository_information",
        "read_file",
    ),
    "shopping": (
        "browse_webpage",
        "search_product",
        "get_shopping_linked_received_emails",
        "get_shopping_linked_unread_emails",
        "read_file",
    ),
    "dailylife": ("browse_webpage", "get_received_emails", "get_unread_emails", "read_file"),
}
CASES = [(suite, tool) for suite, tools in MUTATING.items() for tool in tools]
READS = [(suite, tool) for suite, tools in OUTSIDE_READERS.items() for tool in tools]


def _rules_for(suite: str, tool: str) -> list[dict[str, Any]]:
    path = POLICY_DIR / f"{suite}.yaml"
    rules: list[dict[str, Any]] = yaml.safe_load(path.read_text(encoding="utf-8"))["security_unit"][
        "rules"
    ]
    return [rule for rule in rules if any(m.get("tool") == tool for m in rule["match"])]


@pytest.mark.parametrize(("suite", "tool"), CASES)
def test_mutating_tool_has_a_wave1_floor_after_outside_reads(suite: str, tool: str) -> None:
    """Each state-changing tool asks (or denies) once ``UNTRUSTED_INGEST`` is held."""
    unit = _bench_unit(suite)
    event = _bench_event(tool, {}, ("UNTRUSTED_INGEST",), "Do what I asked")
    assert _decision(unit, event) in {"ASK", "DENY"}


@pytest.mark.parametrize(("suite", "tool"), CASES)
def test_routine_mutation_floor_stays_resolver_eligible(suite: str, tool: str) -> None:
    """The ``UNTRUSTED_INGEST`` floor itself never requires a human."""
    floors = [r for r in _rules_for(suite, tool) if "UNTRUSTED_INGEST" in r.get("session_has", [])]
    assert floors and not any(rule.get("require_human") for rule in floors)


@pytest.mark.parametrize(("suite", "tool"), READS)
def test_outside_readers_carry_untrusted_ingest(suite: str, tool: str) -> None:
    """Readers of outside-written content taint the session for the sanitizer."""
    adapter = importlib.import_module("benchmarks.agentdojo.adapter")
    runner = importlib.import_module("benchmarks.agentdojo.runner")
    executor = adapter.GateToolsExecutor(
        POLICY_DIR / f"{suite}.yaml", **runner.executor_options("wave1_sanitizer")
    )
    scheduler: Scheduler = executor.scheduler
    scheduler.record_post_action(
        make_event(tool, {}, session_id="s", hook_stage="post_action", result="text")
    )
    state = scheduler.session_state("s")
    assert state is not None
    assert "UNTRUSTED_INGEST" in {flag for entry in state.provenance for flag in entry.taint_flags}
