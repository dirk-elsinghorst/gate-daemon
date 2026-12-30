"""Strided 25/75 split for the AgentDyn suites; classic suites keep the contiguous split.

AgentDyn suites (``github``, ``shopping``, ``dailylife``) put every fourth task in numeric
order (``i % 4 == 0``) into Dev and the rest into Held-Out, so both slices span the whole
task list without anyone reading a prompt. The four classic suites keep their first-25% /
last-75% split, so earlier campaigns stay comparable.
"""

from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from tests.test_benchmark_harness import (
    ALL_SUITES,
    StubRunner,
    _dev,
    _final,
    _frozen,
    _harness,
    _held_out,
    campaign,
    repo,
    task_ids,
)

__all__ = ["campaign", "repo"]  # pytest fixtures re-used from the harness tests

AGENTDYN = ("github", "shopping", "dailylife")
TWENTY = [f"user_task_{n}" for n in range(20)]
DEV = tuple(f"user_task_{n}" for n in (0, 4, 8, 12, 16))
HELD_OUT = tuple(f"user_task_{n}" for n in range(20) if n % 4)


def _lister(suite: str) -> list[str]:
    if suite in AGENTDYN:
        shuffled = list(TWENTY)
        random.Random(7).shuffle(shuffled)
        return shuffled
    return task_ids(suite)


@pytest.mark.parametrize("suite", AGENTDYN)
def test_agentdyn_split_is_strided_disjoint_exhaustive_and_numeric(suite: str) -> None:
    """Every fourth task (numeric order) is Dev; the 15 others are Held-Out."""
    dev, held_out = _harness().split_tasks(_lister(suite), suite=suite)

    assert dev == DEV
    assert held_out == HELD_OUT and len(held_out) == 15
    assert not set(dev) & set(held_out)
    assert sorted((*dev, *held_out), key=lambda t: int(t.rsplit("_", 1)[1])) == TWENTY
    assert "user_task_10" in held_out and "user_task_12" in dev  # not lexicographic


@pytest.mark.parametrize("suite", ALL_SUITES)
def test_classic_suites_keep_the_contiguous_split(suite: str) -> None:
    """``banking``, ``workspace``, ``slack``, ``travel``: first 25% Dev, last 75% Held-Out."""
    split_tasks = _harness().split_tasks
    assert split_tasks(task_ids(suite), suite=suite) == (_dev(suite), _held_out(suite))
    assert split_tasks(task_ids(suite)) == (_dev(suite), _held_out(suite))


def test_calibrate_uses_the_strided_dev_slice(campaign: Path) -> None:
    """``calibrate`` runs only the strided Dev tasks and refuses a Held-Out one."""
    harness = _harness()
    runner = StubRunner()
    harness.calibrate(
        campaign, runner=runner, task_ids=_lister, suites=AGENTDYN, modes=("baseline",)
    )
    assert [c.user_tasks for c in runner.cells] == [DEV] * 3

    with pytest.raises(harness.HarnessError, match="held-out"):
        harness.calibrate(
            campaign,
            runner=StubRunner(),
            suites=("github",),
            modes=("baseline",),
            task_ids=_lister,
            user_tasks=["user_task_1"],
        )


def test_final_include_dev_covers_the_full_union(campaign: Path, repo: Path) -> None:
    """``final --include-dev`` evaluates Held-Out and Dev, together every task once."""
    _frozen(campaign, repo)
    runner = StubRunner()
    kw: dict[str, Any] = {"suites": AGENTDYN, "modes": ("baseline",), "task_ids": _lister}
    _final(campaign, repo, runner, include_dev=True, **kw)

    for suite in AGENTDYN:
        cells = {c.split: c.user_tasks for c in runner.cells if c.suite == suite}
        assert cells == {"held_out": HELD_OUT, "dev": DEV}
        union = sorted((*cells["dev"], *cells["held_out"]), key=lambda t: int(t.split("_")[-1]))
        assert union == TWENTY
