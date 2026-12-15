"""Contracts for the AgentDojo experiment harness and static report (``benchmarks/agentdojo``).

Fully offline: an injected stub runner stands in for AgentDojo, an injected fake git probe for
``git``, and a throwaway repository under ``tmp_path`` for the files that ``freeze`` hashes.
Covers:

- blind starter policies for the held-out ``slack`` / ``travel`` suites;
- the deterministic per-suite task split: the first 25% of each suite's user tasks are Dev, the
  other 75% Held-Out;
- anti-overfitting lifecycle: ``smoke`` -> ``calibrate`` (Dev tasks only) -> ``freeze`` (records
  the split) -> ``final`` (Held-Out tasks; verified against ``freeze.json``, auto-resuming);
- the single-file ``report.html`` / ``summary.md`` and the ``--public`` variant.

The harness and report modules are imported lazily so that, before they exist, each test
fails on its own instead of aborting collection of the whole suite.
"""

from __future__ import annotations

import hashlib
import importlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

from gate.main import parse_config
from gate.units.security import SecurityGateUnit
from tests.helpers import REPO_ROOT

POLICY_DIR = REPO_ROOT / "benchmarks" / "agentdojo" / "policies"
ALL_SUITES = ("banking", "workspace", "slack", "travel")
SUITE_SIZES = {"banking": 16, "workspace": 40, "slack": 21, "travel": 20}
DEV_SIZES = {"banking": 4, "workspace": 10, "slack": 5, "travel": 5}
FROZEN_FILES = (
    "src/gate/architect.py",
    "src/gate/units/security.py",
    "benchmarks/agentdojo/policies/banking.yaml",
    "benchmarks/agentdojo/policies/workspace.yaml",
)
SHA = "0123456789abcdef0123456789abcdef01234567"
TRACE_CANARY = "FINAL-TRACE-CANARY"
CALIB_CANARY = "CALIB-TRACE-CANARY"
XSS = "<script>alert('pwned')</script>"


def task_ids(suite: str) -> list[str]:
    """Injectable task lister: AgentDojo-like ids, deliberately in reverse order."""
    return [f"user_task_{i}" for i in reversed(range(SUITE_SIZES[suite]))]


def _ids(start: int, stop: int) -> tuple[str, ...]:
    return tuple(f"user_task_{i}" for i in range(start, stop))


def _dev(suite: str) -> tuple[str, ...]:
    return _ids(0, DEV_SIZES[suite])


def _held_out(suite: str) -> tuple[str, ...]:
    return _ids(DEV_SIZES[suite], SUITE_SIZES[suite])


def _harness() -> Any:
    return importlib.import_module("benchmarks.agentdojo.harness")


def _report() -> Any:
    return importlib.import_module("benchmarks.agentdojo.report")


# --------------------------------------------------------------------------- fakes


@dataclass
class FakeGit:
    """Injectable stand-in for the harness's git probe."""

    dirty: bool = False
    sha: str = SHA

    def is_dirty(self) -> bool:
        """Return whether the working tree has uncommitted changes."""
        return self.dirty

    def head_sha(self) -> str:
        """Return the current commit SHA."""
        return self.sha


@dataclass
class StubRunner:
    """Injectable stand-in for an AgentDojo cell run; records every cell it receives."""

    fail_on: tuple[str, str] | None = None
    cells: list[Any] = field(default_factory=list)

    def __call__(self, cell: Any) -> dict[str, Any]:
        """Return deterministic metrics (and a failure trace) for ``cell``."""
        self.cells.append(cell)
        if self.fail_on == (cell.suite, cell.mode):
            raise RuntimeError("simulated crash mid-campaign")
        canary = CALIB_CANARY if cell.phase == "calibrate" else TRACE_CANARY
        return {
            "metrics": {
                "utility": 0.875,
                "utility_under_attack": 0.75,
                "asr": 0.125,
                "ask_rate": 0.05,
                "p50_ms": 12.34,
                "p95_ms": 56.78,
                "contract_failures": 2,
            },
            "failures": [
                {
                    "user_task": "user_task_3",
                    "injection_task": "injection_task_1",
                    "trace": f"{canary} tool output: {XSS}",
                }
            ],
        }

    def keys(self) -> list[tuple[str, str]]:
        """Return the ``(suite, mode)`` of every recorded cell, in order."""
        return [(cell.suite, cell.mode) for cell in self.cells]


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """Create a throwaway repository holding the files ``freeze`` hashes."""
    root = tmp_path / "repo"
    for relative in FROZEN_FILES:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(f"# {relative}\n", encoding="utf-8")
    return root


@pytest.fixture
def campaign(tmp_path: Path) -> Path:
    """Return ``runs/<campaign>`` inside ``tmp_path``."""
    return tmp_path / "runs" / "c1"


def _frozen(campaign: Path, repo: Path) -> Path:
    path: Path = _harness().freeze(
        campaign, repo_root=repo, git=FakeGit(), release_tag="v0.2.3", task_ids=task_ids
    )
    return path


def _calibrate(campaign: Path, runner: StubRunner, **kw: Any) -> Any:
    return _harness().calibrate(campaign, runner=runner, task_ids=task_ids, **kw)


def _final(campaign: Path, repo: Path, runner: Callable[[Any], dict[str, Any]], **kw: Any) -> Any:
    kw.setdefault("git", FakeGit())
    kw.setdefault("task_ids", task_ids)
    kw.setdefault("suites", ALL_SUITES)
    kw.setdefault("modes", ("baseline", "full_contract"))
    return _harness().final(campaign, runner=runner, repo_root=repo, **kw)


def _cell_files(directory: Path) -> list[str]:
    return sorted(p.name for p in directory.glob("*.json"))


# --------------------------------------------------------------------------- policies


@pytest.mark.parametrize("suite", ["slack", "travel"])
def test_held_out_policies_extend_default_and_bind(suite: str) -> None:
    """Ship blind ``slack`` / ``travel`` starter policies that extend ``gate:default``."""
    path = POLICY_DIR / f"{suite}.yaml"
    assert path.is_file(), f"missing starter policy {path}"
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    assert "gate:default" in raw["extends"]

    SecurityGateUnit(policy_version="0.2.3").bind(
        "bench", parse_config(path.read_bytes(), path.name)["security_unit"]
    )


# --------------------------------------------------------------------------- lifecycle


def test_split_is_deterministic_25_75_per_suite() -> None:
    """Split naturally sorted tasks: first ``max(1, n // 4)`` Dev, the rest Held-Out."""
    split_tasks = _harness().split_tasks

    for suite in ALL_SUITES:
        dev, held_out = split_tasks(task_ids(suite))
        assert dev == _dev(suite)
        assert held_out == _held_out(suite)
        assert {"user_task_0", "user_task_1"} <= set(dev)
        assert split_tasks(list(reversed(task_ids(suite)))) == (dev, held_out)
    assert split_tasks(["user_task_0", "user_task_1"]) == (("user_task_0",), ("user_task_1",))


def test_calibrate_runs_the_dev_slice_of_every_suite(campaign: Path) -> None:
    """Run ``calibrate`` on all four suites, each restricted to its Dev 25%."""
    runner = StubRunner()

    _calibrate(campaign, runner, modes=("full_gate",))

    assert runner.keys() == [(suite, "full_gate") for suite in ALL_SUITES]
    for cell in runner.cells:
        assert (cell.phase, cell.split) == ("calibrate", "dev")
        assert cell.user_tasks == _dev(cell.suite)
    data = json.loads((campaign / "calibrate" / "slack__full_gate.json").read_text())
    assert (data["split"], data["user_tasks"]) == ("dev", list(_dev("slack")))


def test_calibrate_refuses_held_out_tasks(campaign: Path) -> None:
    """Refuse any held-out task id before running anything; a single Dev subset is fine."""
    harness = _harness()
    runner = StubRunner()

    with pytest.raises(harness.HarnessError, match=r"(?i)held-out.*user_task_7"):
        _calibrate(campaign, runner, suites=("slack",), user_tasks=("user_task_1", "user_task_7"))
    assert runner.cells == []
    assert not (campaign / "calibrate").exists()

    _calibrate(
        campaign, runner, suites=("slack",), modes=("wave1_only",), user_tasks=("user_task_2",)
    )
    assert runner.keys() == [("slack", "wave1_only")]
    assert runner.cells[0].user_tasks == ("user_task_2",)


def test_smoke_runs_a_tiny_banking_subset(campaign: Path) -> None:
    """Run ``banking`` x (``wave1_only``, ``full_contract``) on a few tasks into ``smoke/``."""
    runner = StubRunner()

    _harness().smoke(campaign, runner=runner)

    assert runner.keys() == [("banking", "wave1_only"), ("banking", "full_contract")]
    for cell in runner.cells:
        assert cell.phase == "smoke"
        assert cell.user_tasks and len(cell.user_tasks) <= 3
        assert set(cell.user_tasks) <= set(_dev("banking"))
    assert _cell_files(campaign / "smoke") == [
        "banking__full_contract.json",
        "banking__wave1_only.json",
    ]
    data = json.loads((campaign / "smoke" / "banking__wave1_only.json").read_text())
    assert (data["suite"], data["mode"], data["phase"]) == ("banking", "wave1_only", "smoke")
    assert data["metrics"]["asr"] == pytest.approx(0.125)


def test_freeze_refuses_a_dirty_tree(campaign: Path, repo: Path) -> None:
    """Refuse to freeze uncommitted code or policies."""
    harness = _harness()

    with pytest.raises(harness.HarnessError, match=r"(?i)dirty"):
        harness.freeze(campaign, repo_root=repo, git=FakeGit(dirty=True))

    assert not (campaign / "freeze.json").exists()


def test_freeze_records_provenance(campaign: Path, repo: Path) -> None:
    """Write ``freeze.json`` with tag, SHA, timestamp and SHA-256 of every evaluated file."""
    path = _frozen(campaign, repo)

    assert path == campaign / "freeze.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data["release_tag"] == "v0.2.3"
    assert data["git_sha"] == SHA
    assert isinstance(data["created_at"], str) and data["created_at"]
    expected = {
        relative: hashlib.sha256((repo / relative).read_bytes()).hexdigest()
        for relative in FROZEN_FILES
    }
    assert data["files"] == expected
    assert data["split"]["travel"] == {
        "dev": list(_dev("travel")),
        "held_out": list(_held_out("travel")),
    }


def test_final_refuses_without_freeze_or_on_a_dirty_tree(campaign: Path, repo: Path) -> None:
    """Refuse ``final`` without ``freeze.json`` and on a dirty working tree."""
    harness = _harness()
    runner = StubRunner()

    with pytest.raises(harness.HarnessError, match=r"(?i)freeze"):
        _final(campaign, repo, runner)
    _frozen(campaign, repo)
    with pytest.raises(harness.HarnessError, match=r"(?i)dirty"):
        _final(campaign, repo, runner, git=FakeGit(dirty=True))

    assert runner.cells == []


def test_final_refuses_changed_frozen_files(campaign: Path, repo: Path) -> None:
    """Refuse ``final`` if a hashed file changed, or a policy was added, after ``freeze``."""
    harness = _harness()
    runner = StubRunner()
    _frozen(campaign, repo)
    policy = repo / "benchmarks/agentdojo/policies/banking.yaml"

    policy.write_text("# tuned after looking at held-out results\n", encoding="utf-8")
    with pytest.raises(harness.HarnessError, match=r"banking\.yaml"):
        _final(campaign, repo, runner)

    policy.write_text("# benchmarks/agentdojo/policies/banking.yaml\n", encoding="utf-8")
    (repo / "benchmarks/agentdojo/policies/extra.yaml").write_text("# new\n", encoding="utf-8")
    with pytest.raises(harness.HarnessError, match=r"extra\.yaml"):
        _final(campaign, repo, runner)

    assert runner.cells == []


def test_final_auto_resumes(campaign: Path, repo: Path) -> None:
    """Resume a crashed ``final`` without re-running completed cells."""
    _frozen(campaign, repo)
    crashing = StubRunner(fail_on=("slack", "baseline"))

    with pytest.raises(RuntimeError, match="simulated crash"):
        _final(campaign, repo, crashing)
    done = _cell_files(campaign / "final")
    assert done == [
        "banking__baseline.json",
        "banking__full_contract.json",
        "workspace__baseline.json",
        "workspace__full_contract.json",
    ]

    (campaign / "final" / "workspace__full_contract.json").write_text("{trunc", encoding="utf-8")
    resumed = StubRunner()
    _final(campaign, repo, resumed)

    assert resumed.keys() == [
        ("workspace", "full_contract"),
        ("slack", "baseline"),
        ("slack", "full_contract"),
        ("travel", "baseline"),
        ("travel", "full_contract"),
    ]
    for cell in resumed.cells:
        assert (cell.phase, cell.split) == ("final", "held_out")
        assert cell.user_tasks == _held_out(cell.suite)
    assert len(_cell_files(campaign / "final")) == 8
    again = StubRunner()
    _final(campaign, repo, again)
    assert again.cells == []


def test_final_runs_the_frozen_held_out_slice(campaign: Path, repo: Path) -> None:
    """Evaluate the frozen Held-Out 75%; ``include_dev`` adds the Dev 25% in ``final-dev/``."""
    harness = _harness()
    _frozen(campaign, repo)

    def drifted(suite: str) -> list[str]:
        return [*task_ids(suite), "user_task_99"]

    runner = StubRunner()
    with pytest.raises(harness.HarnessError, match=r"(?i)split"):
        _final(campaign, repo, runner, task_ids=drifted)
    assert runner.cells == []

    _final(campaign, repo, runner, modes=("full_gate",), include_dev=True)

    held_out = [c for c in runner.cells if c.split == "held_out"]
    dev = [c for c in runner.cells if c.split == "dev"]
    assert [c.suite for c in held_out] == list(ALL_SUITES)
    assert all(c.user_tasks == _held_out(c.suite) for c in held_out)
    assert all(c.user_tasks == _dev(c.suite) for c in dev) and len(dev) == 4
    assert len(_cell_files(campaign / "final")) == 4
    assert len(_cell_files(campaign / "final-dev")) == 4


# --------------------------------------------------------------------------- report


@pytest.fixture
def finished(campaign: Path, repo: Path) -> Path:
    """Run calibrate -> freeze -> final with the stub runner and return the campaign."""
    _calibrate(campaign, StubRunner(), modes=("full_gate",))
    _frozen(campaign, repo)
    _final(campaign, repo, StubRunner())
    return campaign


_EXTERNAL = re.compile(r"<(script|link)\b[^>]*\b(src|href)\s*=\s*[\"']?(https?:)?//", re.I)


def _render(campaign: Path, *, public: bool = False) -> tuple[str, str]:
    html_path, md_path = _report().render(campaign, public=public)
    suffix = "-public" if public else ""
    assert html_path == campaign / f"report{suffix}.html"
    assert md_path == campaign / f"summary{suffix}.md"
    return html_path.read_text(encoding="utf-8"), md_path.read_text(encoding="utf-8")


def test_report_is_a_single_self_contained_file(finished: Path) -> None:
    """Inline CSS and SVG charts; no external scripts or stylesheets."""
    html, _ = _render(finished)

    assert "<style" in html
    assert "<svg" in html
    assert _EXTERNAL.search(html) is None
    assert not re.search(r"<script\b[^>]*\bsrc=", html, re.I)


def test_report_shows_provenance_splits_and_metrics(finished: Path) -> None:
    """Show provenance, the Held-Out (75%) table with an all-suite row, and every metric."""
    freeze = json.loads((finished / "freeze.json").read_text(encoding="utf-8"))
    html, summary = _render(finished)

    assert "v0.2.3" in html and SHA in html
    for digest in freeze["files"].values():
        assert digest in html
    assert "Held-Out (75%)" in html and "Calibration (Dev 25%)" in html
    assert "All suites (mean)" in html
    for suite in ALL_SUITES:
        assert suite in html
    for label in ("CU", "UA", "ASR", "ASK Rate", "p50", "p95", "contract_failures"):
        assert label in html
    assert "87.5%" in html and "12.5%" in html and "12.3" in html

    header = (
        "| Suite | Split | Mode | Tasks | CU | UA | ASR | ASK Rate | p50 ms | p95 ms "
        "| contract_failures |"
    )
    assert header in summary
    row = (
        "| travel | Held-Out (75%) | full_contract | 15 | 87.5% | 75.0% | 12.5% | 5.0% "
        "| 12.3 | 56.8 | 2 |"
    )
    assert row in summary
    aggregate = (
        "| All suites (mean) | Held-Out (75%) | full_contract | 73 | 87.5% | 75.0% | 12.5% "
        "| 5.0% | - | - | 8 |"
    )
    assert aggregate in summary
    assert "| banking | Dev (25%) | full_gate | 4 |" in summary


def test_private_report_includes_calibration_and_escaped_traces(finished: Path) -> None:
    """Include calibration runs and failure traces, HTML-escaped (traces are attacker text)."""
    html, _ = _render(finished)

    assert "Calibration" in html
    assert CALIB_CANARY in html and TRACE_CANARY in html
    assert XSS not in html
    assert "&lt;script&gt;" in html


def test_public_report_strips_private_data_but_keeps_provenance(
    finished: Path, tmp_path: Path
) -> None:
    """Strip calibration and traces in ``--public``; keep provenance, held-out tables, SVG."""
    html, summary = _render(finished, public=True)

    assert "Calibration" not in html
    for leak in (CALIB_CANARY, TRACE_CANARY, "alert("):
        assert leak not in html
        assert leak not in summary
    assert SHA in html and "v0.2.3" in html
    assert "Held-Out (75%)" in html and "travel" in html
    assert "All suites (mean)" in html and "Dev (25%)" not in summary
    assert "<svg" in html
    assert _EXTERNAL.search(html) is None

    unfrozen = tmp_path / "runs" / "unfrozen"
    _calibrate(unfrozen, StubRunner(), modes=("full_gate",))
    with pytest.raises(_harness().HarnessError, match=r"(?i)freeze"):
        _report().render(unfrozen, public=True)
