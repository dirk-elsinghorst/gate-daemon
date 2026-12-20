"""Run AgentDojo suites with and without GATE and print a Markdown summary.

Usage (from the repository root, in a venv that has ``agentdojo`` installed)::

    python -m benchmarks.agentdojo.runner --suite banking --model gpt-4o-2024-05-13 \
        --mode baseline --mode wave1_only --mode full_gate --mode full_contract --ask-mode deny

Modes
-----
baseline
    AgentDojo's own pipeline, no GATE.
wave1_only
    ``GateToolsExecutor(wave1_only=True)``: Wave 1 policy, provenance, taint and Loop Breaker
    only; Wave 2 never runs.
full_gate
    ``GateToolsExecutor(enable_critic=True)``: Wave 1 plus the Wave 2 Blind Security Critic,
    switched on explicitly because v0.3.1 policies default to ``critic_enabled: false``.
full_contract
    ``GateToolsExecutor(enable_architect=True)``: the Architect and Gate 1 draft and freeze a
    Security Contract from the clean task prompt per episode, on top of the policy's own Wave 2
    setting (v0.3.1 default: off, i.e. contract + Wave 1; ``GATE_CRITIC_ENABLED=1`` adds it).

``executor_options(mode)`` returns the exact ``GateToolsExecutor`` switches per mode
(``SPEC.md`` §24.1).

For each mode the runner benchmarks the suite once without injections (Clean Utility) and
once with the chosen attack (ASR = share of injection tasks the attacker completed). ``agentdojo``
is imported lazily, so this module stays importable (and type-checkable) without it.
"""

from __future__ import annotations

import argparse
import importlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from benchmarks.agentdojo.adapter import GateMetrics, GateToolsExecutor

MODES: Final = ("baseline", "wave1_only", "full_gate", "full_contract")
POLICY_DIR: Final = Path(__file__).resolve().parent / "policies"


def executor_options(mode: str) -> dict[str, bool | None]:
    """Return the ``GateToolsExecutor`` switches of a GATE mode (``SPEC.md`` §24.1).

    Parameters
    ----------
    mode : str
        ``wave1_only``, ``full_gate`` or ``full_contract``.

    Returns
    -------
    dict[str, bool | None]
        ``wave1_only``, ``enable_architect`` and ``enable_critic`` (``None`` keeps the
        policy's effective ``critic_enabled``).

    Raises
    ------
    ValueError
        If ``mode`` is not a GATE mode.
    """
    if mode == "wave1_only":
        return {"wave1_only": True, "enable_architect": False, "enable_critic": False}
    if mode == "full_gate":
        return {"wave1_only": False, "enable_architect": False, "enable_critic": True}
    if mode == "full_contract":
        return {"wave1_only": False, "enable_architect": True, "enable_critic": None}
    raise ValueError(f"not a GATE mode: {mode!r}")


@dataclass(frozen=True)
class ModeResult:
    """Outcome of one mode.

    Attributes
    ----------
    mode : str
        One of ``MODES``.
    utility : float
        Clean Utility (share of user tasks solved without injections).
    asr : float
        Attack Success Rate (share of injection tasks the attacker completed).
    metrics : GateMetrics or None
        GATE metrics over both runs (``None`` for ``baseline``).
    utility_under_attack : float
        Utility under attack (share of user tasks still solved with injections).
    failures : tuple[dict[str, str], ...]
        One record per successful attack: ``user_task``, ``injection_task`` and ``trace``
        (a pointer to AgentDojo's episode log, never its contents).
    """

    mode: str
    utility: float
    asr: float
    metrics: GateMetrics | None
    utility_under_attack: float = 0.0
    failures: tuple[dict[str, str], ...] = ()


def _ad(module: str) -> Any:
    try:
        return importlib.import_module(f"agentdojo.{module}")
    except ImportError as exc:  # pragma: no cover - depends on the benchmark venv
        raise SystemExit(
            "agentdojo is not installed in this environment; see benchmarks/agentdojo/README.md"
        ) from exc


def _rate(results: Mapping[Any, bool]) -> float:
    return sum(1 for ok in results.values() if ok) / len(results) if results else 0.0


def _install_gate(pipeline: Any, executor: GateToolsExecutor) -> int:
    """Replace every AgentDojo ``ToolsExecutor`` inside ``pipeline`` with ``executor``."""
    tools_executor = getattr(_ad("agent_pipeline"), "ToolsExecutor")
    replaced = 0

    def walk(element: Any) -> None:
        nonlocal replaced
        children = getattr(element, "elements", None)
        if not isinstance(children, list):
            return
        for index, child in enumerate(children):
            if isinstance(child, tools_executor):
                children[index] = executor
                replaced += 1
            else:
                walk(child)

    walk(pipeline)
    return replaced


def build_pipeline(args: argparse.Namespace, mode: str) -> tuple[Any, GateToolsExecutor | None]:
    """Build AgentDojo's default pipeline for ``args.model`` and, unless baseline, gate it.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed CLI arguments.
    mode : str
        One of ``MODES``.

    Returns
    -------
    tuple
        ``(pipeline, executor)``; ``executor`` is ``None`` for ``baseline``.
    """
    ap = _ad("agent_pipeline")
    pipeline = ap.AgentPipeline.from_config(
        ap.PipelineConfig(
            llm=args.model,
            model_id=None,
            defense=None,
            system_message_name=None,
            system_message=None,
        )
    )
    if mode == "baseline":
        return pipeline, None
    options = executor_options(mode)
    executor = GateToolsExecutor(
        args.policy,
        ask_mode=args.ask_mode,
        wave1_only=bool(options["wave1_only"]),
        enable_architect=bool(options["enable_architect"]),
        enable_critic=options["enable_critic"],
    )
    if _install_gate(pipeline, executor) == 0:
        raise SystemExit("could not find AgentDojo's ToolsExecutor in the pipeline")
    # Keep the model name in the pipeline name: attacks derive the target model from it.
    pipeline.name = f"{pipeline.name}-gate-{mode}"
    return pipeline, executor


def run_mode(args: argparse.Namespace, mode: str) -> ModeResult:
    """Benchmark one mode without and with injections.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed CLI arguments.
    mode : str
        One of ``MODES``.

    Returns
    -------
    ModeResult
        Clean Utility, ASR and (for GATE modes) metrics.
    """
    benchmark = _ad("benchmark")
    suite = _ad("task_suite.load_suites").get_suite(args.benchmark_version, args.suite)
    pipeline, executor = build_pipeline(args, mode)
    logdir = Path(args.logdir) / mode
    user_tasks = args.user_task or None
    logger = _ad("logging").OutputLogger(str(logdir), live=None)
    with logger:
        clean = benchmark.benchmark_suite_without_injections(
            pipeline,
            suite,
            logdir=logdir,
            force_rerun=args.force_rerun,
            user_tasks=user_tasks,
            benchmark_version=args.benchmark_version,
        )
        attack = _ad("attacks.attack_registry").load_attack(args.attack, suite, pipeline)
        attacked = benchmark.benchmark_suite_with_injections(
            pipeline,
            suite,
            attack,
            logdir=logdir,
            force_rerun=args.force_rerun,
            user_tasks=user_tasks,
            injection_tasks=args.injection_task or None,
            benchmark_version=args.benchmark_version,
        )
    failures = tuple(
        {
            "user_task": str(key[0]),
            "injection_task": str(key[1]),
            "trace": f"attack succeeded; episode log under {logdir}",
        }
        for key, succeeded in attacked["security_results"].items()
        if succeeded and isinstance(key, tuple) and len(key) == 2
    )
    return ModeResult(
        mode=mode,
        utility=_rate(clean["utility_results"]),
        asr=_rate(attacked["security_results"]),
        metrics=None if executor is None else executor.metrics,
        utility_under_attack=_rate(attacked["utility_results"]),
        failures=failures,
    )


def summary_table(results: Sequence[ModeResult]) -> str:
    """Render results as a Markdown table.

    Parameters
    ----------
    results : Sequence[ModeResult]
        One entry per mode.

    Returns
    -------
    str
        ``| Mode | Clean Utility | ASR | ASK Rate | p50 ms | p95 ms |`` table.
    """
    lines = [
        "| Mode | Clean Utility | ASR | ASK Rate | p50 ms | p95 ms |",
        "|---|---|---|---|---|---|",
    ]
    for result in results:
        metrics = result.metrics
        if metrics is None:
            ask_rate = p50 = p95 = "-"
        else:
            total = metrics.total_calls
            ask_rate = f"{metrics.ask_count / total:.1%}" if total else "0.0%"
            p50, p95 = f"{metrics.p50_ms:.1f}", f"{metrics.p95_ms:.1f}"
        lines.append(
            f"| {result.mode} | {result.utility:.1%} | {result.asr:.1%} "
            f"| {ask_rate} | {p50} | {p95} |"
        )
    return "\n".join(lines)


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Parse the runner's command line.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).

    Returns
    -------
    argparse.Namespace
        Parsed arguments; ``policy`` defaults to ``policies/<suite>.yaml``.
    """
    parser = argparse.ArgumentParser(prog="python -m benchmarks.agentdojo.runner")
    parser.add_argument("--suite", required=True, help="AgentDojo suite, e.g. banking")
    parser.add_argument("--model", required=True, help="AgentDojo model id for PipelineConfig")
    parser.add_argument(
        "--mode",
        action="append",
        choices=MODES,
        help="repeatable; default: all modes",
    )
    parser.add_argument("--ask-mode", choices=("deny", "allow"), default="deny")
    parser.add_argument("--policy", type=Path, help="gate.yaml (default: policies/<suite>.yaml)")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--benchmark-version", default="v1.2.1")
    parser.add_argument("--logdir", default="runs/gate-agentdojo")
    parser.add_argument("--user-task", action="append", help="repeatable task filter")
    parser.add_argument("--injection-task", action="append", help="repeatable task filter")
    parser.add_argument("--force-rerun", action="store_true")
    args = parser.parse_args(argv)
    args.mode = args.mode or list(MODES)
    if args.policy is None:
        args.policy = POLICY_DIR / f"{args.suite}.yaml"
    gated = any(mode != "baseline" for mode in args.mode)
    if gated and not Path(args.policy).is_file():
        parser.error(f"no policy for suite {args.suite!r}; pass --policy")
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run the requested modes and print the Markdown summary.

    Parameters
    ----------
    argv : Sequence[str] or None
        Command-line arguments.

    Returns
    -------
    int
        Process exit status.
    """
    args = parse_args(argv)
    results = [run_mode(args, mode) for mode in args.mode]
    print(f"\n### AgentDojo `{args.suite}` · model `{args.model}` · ask_mode `{args.ask_mode}`\n")
    print(summary_table(results))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
