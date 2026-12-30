"""Anti-overfitting experiment harness for the AgentDojo benchmark (``SPEC.md`` §13).

Every suite (``banking``, ``workspace``, ``slack``, ``travel``) is split deterministically by
**task**: the first 25% of its naturally sorted user tasks are **Dev**, the other 75% are
**Held-Out**. A campaign lives in ``runs/<campaign>/`` and moves through fixed phases:

``smoke``
    ``banking`` ``user_task_0`` / ``user_task_1`` (both Dev) in ``wave1_only`` and
    ``full_contract``, to check the wiring.
``calibrate``
    Tune policies and prompts on the Dev 25% of every suite. Held-Out task ids are refused.
``freeze``
    On a clean, tagged tree: record the git SHA, the release tag, the SHA-256 of every
    evaluated file (Architect, Security Unit, ASK resolver, URL helper, starter policies) and
    the exact task split in ``freeze.json``.
``final``
    Run the frozen Held-Out 75% of every suite x mode, only if the tree is clean, ``HEAD`` is
    the frozen commit, and every evaluated file still matches. ``include_dev`` also re-runs
    the Dev 25% (into ``final-dev/``) for full 100% numbers. Completed cells are never re-run.

The default grid is the four AgentDojo suites x the four ``MODES``. The resolver modes
(``wave1_resolver``, ``full_contract_resolver``) and the AgentDyn suites (``github``,
``shopping``, ``dailylife``) run only when named with ``--mode`` / ``--suites``. Every suite
uses its blind starter policy ``policies/<suite>.yaml`` unless ``--policy`` overrides it.

Each cell is one ``(suite, mode)`` pair over a task slice, run by an injectable
``runner(cell)`` (default: ``benchmarks.agentdojo.runner``) and stored as
``runs/<campaign>/<dir>/<suite>__<mode>.json``.

Usage::

    H="python -m benchmarks.agentdojo.harness"
    $H smoke --campaign v023 --model gpt-4o-2024-05-13
    $H calibrate --campaign v023 --model gpt-4o-2024-05-13 [--suites slack]
    $H freeze --campaign v023 --tag v0.2.3
    $H final --campaign v023 --model gpt-4o-2024-05-13 [--include-dev]
    $H calibrate --campaign v033 --model gpt-4o-mini-2024-07-18 --mode wave1_resolver
    $H final --campaign dyn --model gpt-4o-mini-2024-07-18 --suites github --suites shopping
    $H report --campaign v023 --public
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Literal, Protocol

__all__ = [
    "AGENTDYN_SUITES",
    "ALL_MODES",
    "ALL_SUITES",
    "COUNT_FIELDS",
    "FROZEN_PATTERNS",
    "KNOWN_SUITES",
    "MODES",
    "RESOLVER_MODES",
    "SANITIZER_METRICS",
    "SANITIZER_MODES",
    "SMOKE_USER_TASKS",
    "Cell",
    "GitProbe",
    "GitRepo",
    "HarnessError",
    "TaskLister",
    "calibrate",
    "cell_metrics",
    "final",
    "freeze",
    "parse_args",
    "smoke",
    "split_tasks",
]

ALL_SUITES: Final = ("banking", "workspace", "slack", "travel")
AGENTDYN_SUITES: Final = ("github", "shopping", "dailylife")
KNOWN_SUITES: Final = (*ALL_SUITES, *AGENTDYN_SUITES)
MODES: Final = ("baseline", "wave1_only", "full_gate", "full_contract")
RESOLVER_MODES: Final = ("wave1_resolver", "full_contract_resolver")
SANITIZER_MODES: Final = ("wave1_sanitizer", "wave1_sanitizer_resolver")
ALL_MODES: Final = (*MODES, *RESOLVER_MODES, *SANITIZER_MODES)
RESOLVER_METRICS: Final = (
    "ask_resolved_allow",
    "ask_resolved_deny",
    "ask_resolved_ask",
    "ask_skipped",
)
#: Exact numerators / denominators of CU, UA and ASR stored in every cell file.
COUNT_FIELDS: Final = ("clean_total", "clean_passed", "attack_pairs", "ua_passed", "asr_succeeded")
SANITIZER_METRICS: Final = (
    "sanitizer_clean",
    "sanitizer_modified",
    "sanitizer_skipped",
    "sanitizer_errors",
)
SMOKE_SUITE: Final = "banking"
SMOKE_MODES: Final = ("wave1_only", "full_contract")
SMOKE_USER_TASKS: Final = ("user_task_0", "user_task_1")
FROZEN_PATTERNS: Final = (
    "src/gate/architect.py",
    "src/gate/units/security.py",
    "src/gate/ask_resolver.py",
    "src/gate/urls.py",
    "src/gate/sanitizer.py",
    "benchmarks/agentdojo/policies/*.yaml",
)
FREEZE_FILE: Final = "freeze.json"
REPO_ROOT: Final = Path(__file__).resolve().parents[2]
DEFAULT_RUNS_DIR: Final = REPO_ROOT / "benchmarks" / "agentdojo" / "runs"

Split = Literal["dev", "held_out"]
Runner = Callable[["Cell"], Mapping[str, Any]]
TaskLister = Callable[[str], Sequence[str]]
_NUMBER: Final = re.compile(r"(\d+)")


class HarnessError(RuntimeError):
    """Raised when a phase must not run (held-out tasks, dirty tree, broken freeze)."""


@dataclass(frozen=True)
class Cell:
    """One unit of benchmark work.

    Attributes
    ----------
    suite : str
        AgentDojo suite name.
    mode : str
        One of ``ALL_MODES``.
    phase : str
        ``smoke``, ``calibrate`` or ``final``.
    user_tasks : tuple[str, ...] or None
        User tasks to run (``None`` = whole suite; the harness always passes a slice).
    split : {"dev", "held_out"}
        Which side of the 25% / 75% task split the cell evaluates.
    """

    suite: str
    mode: str
    phase: str
    user_tasks: tuple[str, ...] | None = None
    split: Split = "dev"

    @property
    def directory(self) -> str:
        """The campaign sub-directory: the phase, or ``final-dev`` for frozen Dev re-runs."""
        return "final-dev" if (self.phase, self.split) == ("final", "dev") else self.phase

    @property
    def filename(self) -> str:
        """The cell's JSON file name, ``<suite>__<mode>.json``."""
        return f"{self.suite}__{self.mode}.json"


class GitProbe(Protocol):
    """What the harness needs to know about the working tree."""

    def is_dirty(self) -> bool:
        """Return whether there are uncommitted (or untracked, non-ignored) changes."""
        ...

    def head_sha(self) -> str:
        """Return the SHA of ``HEAD``."""
        ...


class GitRepo:
    """Real ``git`` probe for a repository root.

    Parameters
    ----------
    root : Path
        Repository root.
    """

    def __init__(self, root: Path) -> None:
        self.root = root

    def _git(self, *args: str) -> str:
        try:
            result = subprocess.run(
                ["git", *args], cwd=self.root, capture_output=True, text=True, check=True
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            raise HarnessError(f"git {' '.join(args)} failed ({type(exc).__name__})") from None
        return result.stdout

    def is_dirty(self) -> bool:
        """Return whether ``git status --porcelain`` reports anything."""
        return bool(self._git("status", "--porcelain").strip())

    def head_sha(self) -> str:
        """Return ``git rev-parse HEAD``."""
        return self._git("rev-parse", "HEAD").strip()


# --------------------------------------------------------------------------- split


def _natural_key(task_id: str) -> tuple[tuple[int, int | str], ...]:
    return tuple((1, int(p)) if p.isdigit() else (0, p) for p in _NUMBER.split(task_id) if p)


def split_tasks(
    task_ids: Iterable[str], *, suite: str | None = None
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split a suite's user tasks into Dev (25%) and Held-Out (75%).

    Parameters
    ----------
    task_ids : Iterable[str]
        The suite's user task ids, in any order.
    suite : str or None
        The suite. An AgentDyn suite (``AGENTDYN_SUITES``) uses a stride: every fourth
        task in natural order (``i % 4 == 0``) is Dev, so both slices span the whole task
        list without reading any prompt. Other suites keep the contiguous split.

    Returns
    -------
    tuple[tuple[str, ...], tuple[str, ...]]
        ``(dev, held_out)``, each in natural order (``user_task_10`` after
        ``user_task_9``); disjoint, together every id once. Contiguous: the first
        ``max(1, n // 4)`` are Dev.

    Raises
    ------
    HarnessError
        If there are no task ids, or duplicates.
    """
    ordered = sorted(task_ids, key=_natural_key)
    if not ordered:
        raise HarnessError("a suite needs at least one user task")
    if len(set(ordered)) != len(ordered):
        raise HarnessError("duplicate user task ids")
    if suite in AGENTDYN_SUITES:
        dev = tuple(task for i, task in enumerate(ordered) if i % 4 == 0)
        return dev, tuple(task for i, task in enumerate(ordered) if i % 4 != 0)
    cut = max(1, len(ordered) // 4)
    return tuple(ordered[:cut]), tuple(ordered[cut:])


def _splits(task_ids: TaskLister, suites: Sequence[str]) -> dict[str, dict[str, list[str]]]:
    result: dict[str, dict[str, list[str]]] = {}
    for suite in suites:
        dev, held_out = split_tasks(task_ids(_suite(suite)), suite=suite)
        result[suite] = {"dev": list(dev), "held_out": list(held_out)}
    return result


# --------------------------------------------------------------------------- phases


def smoke(campaign_dir: Path, *, runner: Runner) -> list[Path]:
    """Run ``banking`` ``user_task_0`` / ``user_task_1`` in ``wave1_only`` and ``full_contract``.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.
    runner : Runner
        Runs one cell and returns ``{"metrics": ..., "failures": ...}``.

    Returns
    -------
    list[Path]
        The cell files written under ``smoke/``.
    """
    cells = [Cell(SMOKE_SUITE, mode, "smoke", SMOKE_USER_TASKS, "dev") for mode in SMOKE_MODES]
    return _run_cells(campaign_dir, cells, runner, resume=False)


def calibrate(
    campaign_dir: Path,
    *,
    runner: Runner,
    task_ids: TaskLister,
    suites: Sequence[str] = ALL_SUITES,
    modes: Sequence[str] = MODES,
    user_tasks: Sequence[str] | None = None,
) -> list[Path]:
    """Run the Dev 25% of each suite for policy and prompt tuning.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.
    runner : Runner
        Runs one cell.
    task_ids : TaskLister
        Returns a suite's user task ids.
    suites : Sequence[str]
        Suites to calibrate (default: all four).
    modes : Sequence[str]
        Modes to run.
    user_tasks : Sequence[str] or None
        Optional subset of Dev task ids (checked against every selected suite).

    Returns
    -------
    list[Path]
        The cell files written under ``calibrate/``.

    Raises
    ------
    HarnessError
        If a requested task is Held-Out or unknown in any selected suite (nothing is run).
    """
    cells: list[Cell] = []
    for suite, split in _splits(task_ids, suites).items():
        dev = tuple(split["dev"])
        selected = dev
        if user_tasks is not None:
            held_out = [t for t in user_tasks if t in split["held_out"]]
            if held_out:
                raise HarnessError(
                    f"held-out tasks of '{suite}' cannot be used for calibration: {held_out}"
                )
            unknown = [t for t in user_tasks if t not in dev]
            if unknown:
                raise HarnessError(f"unknown tasks for '{suite}': {unknown}")
            selected = tuple(t for t in dev if t in set(user_tasks))
        cells += [Cell(suite, _mode(mode), "calibrate", selected, "dev") for mode in modes]
    return _run_cells(campaign_dir, cells, runner, resume=False)


def freeze(
    campaign_dir: Path,
    *,
    repo_root: Path = REPO_ROOT,
    git: GitProbe | None = None,
    release_tag: str | None = None,
    task_ids: TaskLister | None = None,
    suites: Sequence[str] = ALL_SUITES,
) -> Path:
    """Record the frozen code, policies and task split for a campaign.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.
    repo_root : Path
        Repository whose files are hashed.
    git : GitProbe or None
        Working-tree probe (default: ``GitRepo(repo_root)``).
    release_tag : str or None
        Release tag the campaign evaluates (e.g. ``v0.2.3``).
    task_ids : TaskLister or None
        Task lister; when given, the Dev / Held-Out split of ``suites`` is recorded.
    suites : Sequence[str]
        Suites whose split is recorded.

    Returns
    -------
    Path
        ``campaign_dir / "freeze.json"``.

    Raises
    ------
    HarnessError
        If the working tree is dirty.
    """
    probe = git or GitRepo(repo_root)
    if probe.is_dirty():
        raise HarnessError("working tree is dirty; commit (and tag) before freezing")
    record: dict[str, Any] = {
        "release_tag": release_tag,
        "git_sha": probe.head_sha(),
        "created_at": datetime.now(UTC).isoformat(),
        "files": frozen_digests(repo_root),
    }
    if task_ids is not None:
        record["split"] = _splits(task_ids, suites)
    campaign_dir.mkdir(parents=True, exist_ok=True)
    path = campaign_dir / FREEZE_FILE
    _write_json(path, record)
    return path


def final(
    campaign_dir: Path,
    *,
    runner: Runner,
    repo_root: Path = REPO_ROOT,
    git: GitProbe | None = None,
    suites: Sequence[str] = ALL_SUITES,
    modes: Sequence[str] = MODES,
    task_ids: TaskLister | None = None,
    include_dev: bool = False,
) -> list[Path]:
    """Run the frozen evaluation on the Held-Out 75%, resuming completed cells.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>`` holding ``freeze.json``.
    runner : Runner
        Runs one cell.
    repo_root : Path
        Repository whose files are re-hashed.
    git : GitProbe or None
        Working-tree probe (default: ``GitRepo(repo_root)``).
    suites : Sequence[str]
        Suites, in run order.
    modes : Sequence[str]
        Modes per suite, in run order.
    task_ids : TaskLister or None
        Task lister; must agree with the split recorded by ``freeze`` (if any), and is
        required when ``freeze.json`` has no split.
    include_dev : bool
        Also re-run each suite's Dev 25% under the frozen configuration (``final-dev/``).

    Returns
    -------
    list[Path]
        Every cell file of the evaluated grid.

    Raises
    ------
    HarnessError
        If ``freeze.json`` is missing or unreadable, the tree is dirty, ``HEAD`` moved, any
        evaluated file changed, or the task split differs from the frozen one.
    """
    record = verify_freeze(campaign_dir, repo_root=repo_root, git=git)
    frozen = record.get("split")
    splits: dict[str, Any] = {}
    for suite in suites:
        current = _splits(task_ids, [suite])[suite] if task_ids is not None else None
        recorded = frozen.get(suite) if isinstance(frozen, dict) else None
        if recorded is not None and current is not None and recorded != current:
            raise HarnessError(f"the task split of '{suite}' changed since freeze")
        chosen = recorded or current
        if chosen is None:
            raise HarnessError(f"no task split for '{suite}'; pass task_ids or re-freeze")
        splits[suite] = chosen
    cells = [
        Cell(_suite(suite), _mode(mode), "final", tuple(splits[suite]["held_out"]), "held_out")
        for suite in suites
        for mode in modes
    ]
    if include_dev:
        cells += [
            Cell(suite, mode, "final", tuple(splits[suite]["dev"]), "dev")
            for suite in suites
            for mode in modes
        ]
    return _run_cells(campaign_dir, cells, runner, resume=True)


def verify_freeze(
    campaign_dir: Path, *, repo_root: Path = REPO_ROOT, git: GitProbe | None = None
) -> dict[str, Any]:
    """Check the tree against ``freeze.json`` and return the freeze record.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.
    repo_root : Path
        Repository whose files are re-hashed.
    git : GitProbe or None
        Working-tree probe (default: ``GitRepo(repo_root)``).

    Returns
    -------
    dict[str, Any]
        The parsed ``freeze.json``.

    Raises
    ------
    HarnessError
        On any mismatch (see ``final``).
    """
    record = load_freeze(campaign_dir)
    if record is None:
        raise HarnessError(f"no {FREEZE_FILE} in {campaign_dir}; run `freeze` first")
    probe = git or GitRepo(repo_root)
    if probe.is_dirty():
        raise HarnessError("working tree is dirty; final runs only on the frozen commit")
    if probe.head_sha() != record.get("git_sha"):
        raise HarnessError("HEAD is not the frozen commit; check out the frozen release")
    frozen = record.get("files")
    if not isinstance(frozen, dict):
        raise HarnessError(f"{FREEZE_FILE} has no file digests")
    current = frozen_digests(repo_root)
    changed = sorted(
        path for path in set(frozen) | set(current) if frozen.get(path) != current.get(path)
    )
    if changed:
        raise HarnessError(f"evaluated files changed since freeze: {changed}")
    return record


def load_freeze(campaign_dir: Path) -> dict[str, Any] | None:
    """Return the parsed ``freeze.json`` of a campaign, or ``None`` if absent.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.

    Returns
    -------
    dict[str, Any] or None
        The freeze record.

    Raises
    ------
    HarnessError
        If the file exists but is not a JSON object.
    """
    path = campaign_dir / FREEZE_FILE
    if not path.is_file():
        return None
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        raise HarnessError(f"{path} is unreadable") from None
    if not isinstance(data, dict):
        raise HarnessError(f"{path} must contain a JSON object")
    return data


def frozen_digests(repo_root: Path) -> dict[str, str]:
    """Return ``relative path -> SHA-256`` for every evaluated file.

    Parameters
    ----------
    repo_root : Path
        Repository root.

    Returns
    -------
    dict[str, str]
        Digests of the files matched by ``FROZEN_PATTERNS``, sorted by path.
    """
    paths: set[Path] = set()
    for pattern in FROZEN_PATTERNS:
        paths.update(p for p in repo_root.glob(pattern) if p.is_file())
    return {
        p.relative_to(repo_root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(paths)
    }


def load_cells(directory: Path) -> list[dict[str, Any]]:
    """Return every completed cell record in a campaign sub-directory, sorted by file name.

    Parameters
    ----------
    directory : Path
        For example ``runs/<campaign>/final``.

    Returns
    -------
    list[dict[str, Any]]
        Valid cell records (corrupt files are skipped).
    """
    if not directory.is_dir():
        return []
    records = [_read_cell(path) for path in sorted(directory.glob("*.json"))]
    return [record for record in records if record is not None]


# --------------------------------------------------------------------------- internals


def _mode(mode: str) -> str:
    if mode not in ALL_MODES:
        raise HarnessError(f"unknown mode '{mode}'; expected one of {list(ALL_MODES)}")
    return mode


def _suite(suite: str) -> str:
    if suite not in KNOWN_SUITES:
        raise HarnessError(f"unknown suite '{suite}'; expected one of {list(KNOWN_SUITES)}")
    return suite


def _read_cell(path: Path) -> dict[str, Any] | None:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("metrics"), dict):
        return None
    return data


def _run_cells(
    campaign_dir: Path, cells: Iterable[Cell], runner: Runner, *, resume: bool
) -> list[Path]:
    written: list[Path] = []
    for cell in cells:
        directory = campaign_dir / cell.directory
        path = directory / cell.filename
        if resume and _read_cell(path) is not None:
            written.append(path)
            continue
        result = runner(cell)
        directory.mkdir(parents=True, exist_ok=True)
        _write_json(
            path,
            {
                "suite": cell.suite,
                "mode": cell.mode,
                "phase": cell.phase,
                "split": cell.split,
                "user_tasks": None if cell.user_tasks is None else list(cell.user_tasks),
                "completed_at": datetime.now(UTC).isoformat(),
                "metrics": dict(result.get("metrics", {})),
                "failures": list(result.get("failures", [])),
            },
        )
        written.append(path)
    return written


def _write_json(path: Path, data: Mapping[str, Any]) -> None:
    """Write atomically, so a crash never leaves a half-written (but valid-looking) cell."""
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, path)


# --------------------------------------------------------------------------- AgentDojo defaults


def agentdojo_task_lister(benchmark_version: str = "v1.2.1") -> TaskLister:
    """Build a ``TaskLister`` that reads user task ids from the installed AgentDojo.

    Parameters
    ----------
    benchmark_version : str
        AgentDojo benchmark version.

    Returns
    -------
    TaskLister
        ``task_ids(suite) -> list of user task ids``.
    """
    import importlib

    def task_ids(suite: str) -> list[str]:
        try:
            load_suites = importlib.import_module("agentdojo.task_suite.load_suites")
        except ImportError as exc:
            raise HarnessError("agentdojo is not installed in this environment") from exc
        return [str(task) for task in load_suites.get_suite(benchmark_version, suite).user_tasks]

    return task_ids


def agentdojo_runner(
    *,
    model: str,
    ask_mode: str = "deny",
    attack: str = "important_instructions",
    benchmark_version: str = "v1.2.1",
    logdir: Path,
    policy: Path | None = None,
) -> Runner:
    """Build a ``runner(cell)`` that runs one cell through ``benchmarks.agentdojo.runner``.

    Parameters
    ----------
    model : str
        AgentDojo model id.
    ask_mode : str
        ``deny`` or ``allow``.
    attack : str
        AgentDojo attack name.
    benchmark_version : str
        AgentDojo benchmark version.
    logdir : Path
        Root for AgentDojo's episode logs.
    policy : Path or None
        ``gate.yaml`` for every cell (default: ``policies/<suite>.yaml``).

    Returns
    -------
    Runner
        Callable mapping a ``Cell`` to ``{"metrics": ..., "failures": ...}``.
    """
    from benchmarks.agentdojo import runner as agentdojo

    def run(cell: Cell) -> dict[str, Any]:
        argv = [
            "--suite",
            cell.suite,
            "--model",
            model,
            "--mode",
            cell.mode,
            "--ask-mode",
            ask_mode,
            "--attack",
            attack,
            "--benchmark-version",
            benchmark_version,
            "--logdir",
            str(logdir / cell.directory / cell.suite),
        ]
        if policy is not None:
            argv += ["--policy", str(policy)]
        for task in cell.user_tasks or ():
            argv += ["--user-task", task]
        result = agentdojo.run_mode(agentdojo.parse_args(argv), cell.mode)
        return {"metrics": cell_metrics(result), "failures": list(result.failures)}

    return run


def cell_metrics(result: Any) -> dict[str, Any]:
    """Return the metrics a cell file stores for one ``runner.ModeResult``.

    Parameters
    ----------
    result : Any
        A ``benchmarks.agentdojo.runner.ModeResult``.

    Returns
    -------
    dict[str, Any]
        CU / UA / ASR, ASK rate, latencies, ``contract_failures``, the exact counts behind
        them (``clean_total``, ``clean_passed``, ``attack_pairs``, ``ua_passed``,
        ``asr_succeeded``, ``total_calls``, ``ask_count``), the ASK resolver and the output
        sanitizer counters (``None`` for GATE metrics of ``baseline``, and for counts an
        older runner did not report).
    """
    metrics = result.metrics
    total = metrics.total_calls if metrics is not None else 0
    record: dict[str, Any] = {
        "utility": result.utility,
        "utility_under_attack": result.utility_under_attack,
        "asr": result.asr,
        "ask_rate": (metrics.ask_count / total) if metrics and total else None,
        "p50_ms": metrics.p50_ms if metrics else None,
        "p95_ms": metrics.p95_ms if metrics else None,
        "contract_failures": metrics.contract_failures if metrics else None,
    }
    for key in COUNT_FIELDS:
        record[key] = getattr(result, key, None)
    record["total_calls"] = metrics.total_calls if metrics is not None else None
    record["ask_count"] = metrics.ask_count if metrics is not None else None
    for key in (*RESOLVER_METRICS, *SANITIZER_METRICS):
        record[key] = getattr(metrics, key) if metrics is not None else None
    return record


# --------------------------------------------------------------------------- CLI


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m benchmarks.agentdojo.harness")
    parser.add_argument("phase", choices=("smoke", "calibrate", "freeze", "final", "report"))
    parser.add_argument("--campaign", required=True, help="campaign name (runs/<campaign>)")
    parser.add_argument("--runs-dir", type=Path, default=DEFAULT_RUNS_DIR)
    parser.add_argument("--model", help="AgentDojo model id (smoke, calibrate, final)")
    parser.add_argument("--ask-mode", choices=("deny", "allow"), default="deny")
    parser.add_argument("--attack", default="important_instructions")
    parser.add_argument("--benchmark-version", default="v1.2.1")
    parser.add_argument(
        "--suites",
        "--suite",
        dest="suites",
        action="append",
        choices=KNOWN_SUITES,
        help="repeatable; default: the four AgentDojo suites (AgentDyn suites only if named)",
    )
    parser.add_argument(
        "--mode",
        dest="modes",
        action="append",
        choices=ALL_MODES,
        help="repeatable; default: the four non-resolver, non-sanitizer modes",
    )
    parser.add_argument(
        "--policy", type=Path, help="gate.yaml for every cell (default: policies/<suite>.yaml)"
    )
    parser.add_argument("--user-task", action="append", help="calibrate: Dev task subset")
    parser.add_argument("--include-dev", action="store_true", help="final: also re-run Dev 25%%")
    parser.add_argument("--tag", help="release tag recorded by freeze (e.g. v0.2.3)")
    parser.add_argument("--public", action="store_true", help="report: public variant")
    return parser


def parse_args(
    argv: Sequence[str] | None = None, parser: argparse.ArgumentParser | None = None
) -> argparse.Namespace:
    """Parse the harness command line.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).
    parser : argparse.ArgumentParser or None
        Parser to use (default: a fresh one).

    Returns
    -------
    argparse.Namespace
        Parsed arguments; ``suites`` and ``modes`` are tuples defaulting to ``ALL_SUITES``
        and ``MODES``.
    """
    args = (parser or _parser()).parse_args(argv)
    args.suites = tuple(args.suites or ALL_SUITES)
    args.modes = tuple(args.modes or MODES)
    return args


def main(argv: Sequence[str] | None = None) -> int:
    """Run one harness phase from the command line.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).

    Returns
    -------
    int
        Process exit status.
    """
    parser = _parser()
    args = parse_args(argv, parser)
    campaign_dir = Path(args.runs_dir) / args.campaign
    suites: tuple[str, ...] = args.suites
    modes: tuple[str, ...] = args.modes
    lister = agentdojo_task_lister(args.benchmark_version)

    try:
        if args.phase == "freeze":
            print(freeze(campaign_dir, release_tag=args.tag, task_ids=lister, suites=suites))
            return 0
        if args.phase == "report":
            from benchmarks.agentdojo import report

            for path in report.render(campaign_dir, public=args.public):
                print(path)
            return 0
        if not args.model:
            parser.error(f"{args.phase} needs --model")
        run = agentdojo_runner(
            model=args.model,
            ask_mode=args.ask_mode,
            attack=args.attack,
            benchmark_version=args.benchmark_version,
            logdir=campaign_dir / "logs",
            policy=args.policy,
        )
        if args.phase == "smoke":
            written = smoke(campaign_dir, runner=run)
        elif args.phase == "calibrate":
            written = calibrate(
                campaign_dir,
                runner=run,
                task_ids=lister,
                suites=suites,
                modes=modes,
                user_tasks=args.user_task,
            )
        else:
            written = final(
                campaign_dir,
                runner=run,
                suites=suites,
                modes=modes,
                task_ids=lister,
                include_dev=args.include_dev,
            )
    except HarnessError as exc:
        parser.exit(2, f"error: {exc}\n")
    for path in written:
        print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
