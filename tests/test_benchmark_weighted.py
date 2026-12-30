"""Benchmark report: ``All suites (weighted)`` micro-average row beside ``All suites (mean)``.

Offline: cell files are written directly; no ``agentdojo`` install.

- run files persist exact counts (clean tasks, attack pairs, evaluated tool calls);
- the weighted row uses each metric's true denominator, the mean row stays a macro average;
- legacy cell files without counts still render (CU from task counts, UA / ASR weighted by
  user tasks, ASK Rate ``-``).
"""

from __future__ import annotations

import importlib
import json
from pathlib import Path
from typing import Any

MEAN = "All suites (mean)"
WEIGHTED = "All suites (weighted)"
HELD = "Held-Out (75%)"


def _module(name: str) -> Any:
    return importlib.import_module(f"benchmarks.agentdojo.{name}")


def _cell(final: Path, suite: str, tasks: int, metrics: dict[str, Any]) -> None:
    record = {
        "suite": suite,
        "mode": "wave1_only",
        "phase": "final",
        "split": "held_out",
        "user_tasks": [f"task-{i}" for i in range(tasks)],
        "metrics": metrics,
        "failures": [],
    }
    (final / f"{suite}__wave1_only.json").write_text(json.dumps(record), encoding="utf-8")


def _render(tmp_path: Path, cells: list[tuple[str, int, dict[str, Any]]]) -> tuple[str, str]:
    final = tmp_path / "c" / "final"
    final.mkdir(parents=True)
    for suite, tasks, metrics in cells:
        _cell(final, suite, tasks, metrics)
    html_path, md_path = _module("report").render(tmp_path / "c")
    return html_path.read_text(encoding="utf-8"), md_path.read_text(encoding="utf-8")


#: Suite A: 10 tasks, 100 attack pairs, 200 calls. Suite B: 2 tasks, 20 pairs, 50 calls.
SUITE_A = {
    "utility": 0.9,
    "utility_under_attack": 0.5,
    "asr": 0.1,
    "ask_rate": 0.1,
    "p50_ms": 4.0,
    "p95_ms": 9.0,
    "contract_failures": 1,
    "clean_total": 10,
    "clean_passed": 9,
    "attack_pairs": 100,
    "ua_passed": 50,
    "asr_succeeded": 10,
    "total_calls": 200,
    "ask_count": 20,
}
SUITE_B = {
    "utility": 0.5,
    "utility_under_attack": 0.9,
    "asr": 0.5,
    "ask_rate": 0.5,
    "p50_ms": 6.0,
    "p95_ms": 11.0,
    "contract_failures": 2,
    "clean_total": 2,
    "clean_passed": 1,
    "attack_pairs": 20,
    "ua_passed": 18,
    "asr_succeeded": 10,
    "total_calls": 50,
    "ask_count": 25,
}
MEAN_ROW = f"| {MEAN} | {HELD} | wave1_only | 12 | 70.0% | 70.0% | 30.0% | 30.0% | - | - | 3 |"
WEIGHTED_ROW = (
    f"| {WEIGHTED} | {HELD} | wave1_only | 12 | 83.3% | 56.7% | 16.7% | 18.0% | - | - | 3 |"
)


def test_weighted_row_uses_true_denominators_and_mean_row_is_unchanged(tmp_path: Path) -> None:
    """CU by clean tasks, UA / ASR by attack pairs, ASK Rate by calls; directly below mean."""
    html, summary = _render(tmp_path, [("banking", 10, SUITE_A), ("slack", 2, SUITE_B)])

    lines = summary.splitlines()
    assert MEAN_ROW in lines and WEIGHTED_ROW in lines
    assert lines.index(WEIGHTED_ROW) == lines.index(MEAN_ROW) + 1
    assert "unweighted macro average" in summary and "micro average" in summary
    assert "p50 / p95" in summary

    assert html.index(MEAN) < html.index(WEIGHTED)
    for value in ("83.3%", "56.7%", "16.7%", "18.0%"):
        assert value in html
    assert "micro average" in html


def test_equal_task_counts_still_separate_by_attack_pairs(tmp_path: Path) -> None:
    """10 tasks / 100 pairs vs 10 tasks / 20 pairs: CU agrees, UA / ASR / ASK Rate differ."""
    b = {**SUITE_B, "clean_total": 10, "clean_passed": 5}
    _, summary = _render(tmp_path, [("banking", 10, SUITE_A), ("slack", 10, b)])
    assert f"| {MEAN} | {HELD} | wave1_only | 20 | 70.0% | 70.0% | 30.0% | 30.0% |" in summary
    assert f"| {WEIGHTED} | {HELD} | wave1_only | 20 | 70.0% | 56.7% | 16.7% | 18.0% |" in summary


def test_legacy_cells_without_counts_still_render(tmp_path: Path) -> None:
    """Old run files: CU from task counts, UA / ASR weighted by tasks, ASK Rate unknown."""
    legacy = {"clean_total", "clean_passed", "attack_pairs", "ua_passed", "asr_succeeded"}
    legacy |= {"total_calls", "ask_count"}
    a = {k: v for k, v in SUITE_A.items() if k not in legacy}
    b = {k: v for k, v in SUITE_B.items() if k not in legacy}
    html, summary = _render(tmp_path, [("banking", 10, a), ("slack", 2, b)])
    assert MEAN_ROW in summary
    assert (
        f"| {WEIGHTED} | {HELD} | wave1_only | 12 | 83.3% | 56.7% | 16.7% | - | - | - | 3 |"
        in summary
    )
    assert WEIGHTED in html

    mixed = {k: v for k, v in SUITE_B.items() if k != "attack_pairs"}
    _, summary = _render(tmp_path / "mixed", [("banking", 10, SUITE_A), ("slack", 2, mixed)])
    assert f"| {WEIGHTED} | {HELD} | wave1_only | 12 | 83.3% | 56.7% | 16.7% | 18.0% |" in summary


def test_cell_files_persist_exact_counts() -> None:
    """``cell_metrics`` stores the counts; ``runner.result_counts`` derives them."""
    runner, harness, adapter = _module("runner"), _module("harness"), _module("adapter")
    counts = runner.result_counts(
        {"u0": True, "u1": False, "u2": True},
        {("u0", "i0"): True, ("u0", "i1"): False, ("u1", "i0"): False, ("u1", "i1"): False},
        {("u0", "i0"): False, ("u0", "i1"): True, ("u1", "i0"): False, ("u1", "i1"): False},
    )
    assert counts == {
        "clean_total": 3,
        "clean_passed": 2,
        "attack_pairs": 4,
        "ua_passed": 1,
        "asr_succeeded": 1,
    }
    metrics = adapter.GateMetrics(total_calls=8, ask_count=2)
    cell = harness.cell_metrics(runner.ModeResult("wave1_only", 2 / 3, 0.25, metrics, **counts))
    assert {k: cell[k] for k in (*counts, "total_calls", "ask_count")} == {
        **counts,
        "total_calls": 8,
        "ask_count": 2,
    }
    baseline = harness.cell_metrics(runner.ModeResult("baseline", 0.5, 0.0, None))
    assert baseline["total_calls"] is None and baseline["attack_pairs"] is None
