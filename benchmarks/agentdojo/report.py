"""Static, single-file report for a benchmark campaign (``SPEC.md`` §13.3).

``render(campaign_dir)`` writes ``report.html`` (one self-contained file: inline CSS and inline
SVG charts, no scripts, no external stylesheets or fonts) and ``summary.md``:

- **Held-Out (75%)**: the primary evaluation, one row per suite x mode plus, per mode, an
  ``All suites (mean)`` row (unweighted macro average over suites) and an
  ``All suites (weighted)`` row (micro average over each metric's true denominator: clean user
  tasks for CU, attack pairs for UA / ASR, evaluated tool calls for ASK Rate);
- **All tasks (100%)**, when ``final --include-dev`` re-ran the Dev slice: CU / UA / ASR
  weighted by user-task counts (exact, since every user task meets the same injection tasks);
- **ASK resolver**, when a cell ran a resolver mode or recorded resolver counts: how many
  ``ASK`` verdicts the two-view resolver turned into ``ALLOW`` / ``DENY``, kept, or skipped
  (older cell files without these counts render as ``0``);
- **Output sanitizer**, when a cell ran a sanitizer mode or recorded a non-zero sanitizer count:
  tool outputs the ``output_sanitizer`` left clean, stripped, skipped, or failed on;
- **Calibration (Dev 25%)** and failure traces: private report only.

With ``public=True`` it writes ``report-public.html`` / ``summary-public.md`` without the
private sections; a public report requires a frozen campaign. Every value taken from a run is
HTML-escaped: failure traces come from adversarial episodes and must never become markup.
"""

from __future__ import annotations

import html
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from benchmarks.agentdojo.harness import (
    ALL_MODES,
    KNOWN_SUITES,
    RESOLVER_METRICS,
    RESOLVER_MODES,
    SANITIZER_METRICS,
    SANITIZER_MODES,
    HarnessError,
    load_cells,
    load_freeze,
)

__all__ = ["render"]

HELD_OUT_LABEL: Final = "Held-Out (75%)"
DEV_LABEL: Final = "Dev (25%)"
FULL_LABEL: Final = "All tasks (100%)"
AGGREGATE_SUITE: Final = "All suites (mean)"
WEIGHTED_SUITE: Final = "All suites (weighted)"
_AGGREGATE_NOTE: Final = (
    f"{AGGREGATE_SUITE} is the unweighted macro average across suites; {WEIGHTED_SUITE} is the "
    "micro average weighted by true episode / call counts (CU by clean user tasks, UA and ASR "
    "by attack pairs, ASK Rate by evaluated tool calls; older run files without these counts "
    "weight UA and ASR by user tasks and show no ASK Rate). Both rows sum Tasks and "
    "contract_failures."
)
_LATENCY_NOTE: Final = (
    "Aggregate rows leave p50 / p95 empty: percentiles do not average, and run files keep "
    "only each cell's percentiles."
)
METRIC_COLUMNS: Final = (
    ("CU", "utility", "pct"),
    ("UA", "utility_under_attack", "pct"),
    ("ASR", "asr", "pct"),
    ("ASK Rate", "ask_rate", "pct"),
    ("p50 ms", "p50_ms", "ms"),
    ("p95 ms", "p95_ms", "ms"),
    ("contract_failures", "contract_failures", "int"),
)
HEADER: Final = ("Suite", "Split", "Mode", "Tasks", *(c[0] for c in METRIC_COLUMNS))
RESOLVER_LABEL: Final = "ASK resolver"
RESOLVER_HEADER: Final = ("Suite", "Split", "Mode", "Tasks", *RESOLVER_METRICS)
SANITIZER_LABEL: Final = "Output sanitizer"
SANITIZER_HEADER: Final = ("Suite", "Split", "Mode", "Tasks", *SANITIZER_METRICS)
_SANITIZER_NOTE: Final = (
    "Tool outputs the output_sanitizer reviewed and left clean, stripped injection spans "
    "from, skipped (untagged or confidential), or failed on (raw output kept, untrusted)."
)
_WEIGHTED: Final = ("utility", "utility_under_attack", "asr")
_MAX_TRACES: Final = 200
_MAX_TRACE_CHARS: Final = 2000


@dataclass(frozen=True)
class _Row:
    suite: str
    split: str
    mode: str
    tasks: int | None
    metrics: Mapping[str, Any]
    aggregate: bool = False

    def cells(self) -> list[str]:
        values = [_fmt(self.metrics.get(key), kind) for _, key, kind in METRIC_COLUMNS]
        tasks = "-" if self.tasks is None else str(self.tasks)
        return [self.suite, self.split, self.mode, tasks, *values]

    def resolver_cells(self) -> list[str]:
        return self.count_cells(RESOLVER_METRICS)

    def count_cells(self, keys: Sequence[str]) -> list[str]:
        values = [str(int(_number(self.metrics.get(key)) or 0)) for key in keys]
        tasks = "-" if self.tasks is None else str(self.tasks)
        return [self.suite, self.split, self.mode, tasks, *values]

    @property
    def uses_sanitizer(self) -> bool:
        return self.mode in SANITIZER_MODES or any(
            _number(self.metrics.get(key)) for key in SANITIZER_METRICS
        )

    @property
    def uses_resolver(self) -> bool:
        return self.mode in RESOLVER_MODES or any(k in self.metrics for k in RESOLVER_METRICS)


def render(campaign_dir: Path, *, public: bool = False) -> tuple[Path, Path]:
    """Render the campaign report and Markdown summary.

    Parameters
    ----------
    campaign_dir : Path
        ``runs/<campaign>``.
    public : bool
        Write the public variant (no calibration runs, no failure traces).

    Returns
    -------
    tuple[Path, Path]
        ``(html_path, markdown_path)``.

    Raises
    ------
    HarnessError
        If ``public`` is set and the campaign has no ``freeze.json``.
    """
    freeze = load_freeze(campaign_dir)
    if public and freeze is None:
        raise HarnessError("a public report needs a frozen campaign (freeze.json); run `freeze`")
    held_out = _ordered(load_cells(campaign_dir / "final"))
    frozen_dev = _ordered(load_cells(campaign_dir / "final-dev"))
    calibration = [] if public else _ordered(load_cells(campaign_dir / "calibrate"))
    calibration_rows = _rows(calibration, DEV_LABEL)
    held_out_rows = _rows(held_out, HELD_OUT_LABEL)
    sections = _Sections(
        held_out=[*held_out_rows, *_aggregates(held_out)],
        full=_full_rows(held_out, frozen_dev),
        calibration=calibration_rows,
        resolver=[
            row
            for row in [*held_out_rows, *_rows(frozen_dev, DEV_LABEL), *calibration_rows]
            if row.uses_resolver
        ],
        sanitizer=[
            row
            for row in [*held_out_rows, *_rows(frozen_dev, DEV_LABEL), *calibration_rows]
            if row.uses_sanitizer
        ],
        chart_cells=held_out,
        trace_cells=[] if public else [*held_out, *frozen_dev, *calibration],
    )
    suffix = "-public" if public else ""
    html_path = campaign_dir / f"report{suffix}.html"
    md_path = campaign_dir / f"summary{suffix}.md"
    campaign_dir.mkdir(parents=True, exist_ok=True)
    html_path.write_text(_html(campaign_dir.name, freeze, sections, public), encoding="utf-8")
    md_path.write_text(_markdown(campaign_dir.name, freeze, sections), encoding="utf-8")
    return html_path, md_path


@dataclass(frozen=True)
class _Sections:
    held_out: list[_Row]
    full: list[_Row]
    calibration: list[_Row]
    resolver: list[_Row]
    sanitizer: list[_Row]
    chart_cells: list[dict[str, Any]]
    trace_cells: list[dict[str, Any]]


# --------------------------------------------------------------------------- rows


def _ordered(cells: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    """Order cells as a campaign runs them: suites in order, then modes baseline -> resolver."""

    def rank(name: Any, order: Sequence[str]) -> tuple[int, str]:
        text = str(name)
        return (order.index(text) if text in order else len(order), text)

    return sorted(
        cells,
        key=lambda c: (*rank(c.get("suite"), KNOWN_SUITES), *rank(c.get("mode"), ALL_MODES)),
    )


def _tasks(cell: Mapping[str, Any]) -> int | None:
    tasks = cell.get("user_tasks")
    return len(tasks) if isinstance(tasks, list) else None


def _metrics(cell: Mapping[str, Any]) -> Mapping[str, Any]:
    metrics = cell.get("metrics")
    return metrics if isinstance(metrics, Mapping) else {}


def _number(value: Any) -> float | None:
    if isinstance(value, bool) or not isinstance(value, int | float):
        return None
    return float(value)


def _rows(cells: Sequence[Mapping[str, Any]], split: str) -> list[_Row]:
    return [
        _Row(str(c.get("suite", "?")), split, str(c.get("mode", "?")), _tasks(c), _metrics(c))
        for c in cells
    ]


def _aggregates(cells: Sequence[Mapping[str, Any]]) -> list[_Row]:
    """One ``All suites (mean)`` row per mode: macro mean of rates, summed tasks and failures."""
    rows: list[_Row] = []
    for mode in [m for m in ALL_MODES if any(c.get("mode") == m for c in cells)]:
        group = [c for c in cells if c.get("mode") == mode]
        metrics: dict[str, Any] = {}
        for key in ("utility", "utility_under_attack", "asr", "ask_rate"):
            values = [v for c in group if (v := _number(_metrics(c).get(key))) is not None]
            metrics[key] = sum(values) / len(values) if values else None
        failures = [
            v for c in group if (v := _number(_metrics(c).get("contract_failures"))) is not None
        ]
        has_failures = any(_metrics(c).get("contract_failures") is not None for c in group)
        metrics["contract_failures"] = int(sum(failures)) if has_failures else None
        counts = [t for c in group if (t := _tasks(c)) is not None]
        tasks = sum(counts) if counts else None
        rows.append(_Row(AGGREGATE_SUITE, HELD_OUT_LABEL, mode, tasks, metrics, aggregate=True))
        weighted = _weighted_metrics(group)
        weighted["contract_failures"] = metrics["contract_failures"]
        rows.append(_Row(WEIGHTED_SUITE, HELD_OUT_LABEL, mode, tasks, weighted, aggregate=True))
    return rows


def _weighted_metrics(group: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Micro-average CU, UA, ASR and ASK Rate over one mode's cells (see ``_AGGREGATE_NOTE``)."""
    clean = _pooled(group, "clean_passed", "clean_total")
    if clean is None:  # older run files: every user task is one clean episode
        clean = _by_tasks(group, "utility")
    return {
        "utility": clean,
        "utility_under_attack": _pooled(group, "ua_passed", "attack_pairs")
        if _has_counts(group, "ua_passed", "attack_pairs")
        else _by_tasks(group, "utility_under_attack"),
        "asr": _pooled(group, "asr_succeeded", "attack_pairs")
        if _has_counts(group, "asr_succeeded", "attack_pairs")
        else _by_tasks(group, "asr"),
        "ask_rate": _pooled(group, "ask_count", "total_calls"),
    }


def _has_counts(group: Sequence[Mapping[str, Any]], *keys: str) -> bool:
    return bool(group) and all(
        _number(_metrics(c).get(key)) is not None for c in group for key in keys
    )


def _pooled(group: Sequence[Mapping[str, Any]], numerator: str, denominator: str) -> float | None:
    """``sum(numerator) / sum(denominator)`` when every cell reports both, else ``None``."""
    if not _has_counts(group, numerator, denominator):
        return None
    top = sum(_number(_metrics(c).get(numerator)) or 0.0 for c in group)
    bottom = sum(_number(_metrics(c).get(denominator)) or 0.0 for c in group)
    return top / bottom if bottom > 0 else None


def _by_tasks(group: Sequence[Mapping[str, Any]], key: str) -> float | None:
    """Return a rate weighted by user-task counts, or ``None`` if a cell lacks either."""
    pairs = [(_number(_metrics(c).get(key)), _tasks(c)) for c in group]
    if not pairs or any(rate is None or not tasks for rate, tasks in pairs):
        return None
    total = sum(tasks or 0 for _, tasks in pairs)
    return sum((rate or 0.0) * (tasks or 0) for rate, tasks in pairs) / total


def _full_rows(
    held_out: Sequence[Mapping[str, Any]], dev: Sequence[Mapping[str, Any]]
) -> list[_Row]:
    """Combine Held-Out and frozen Dev cells into 100% CU / UA / ASR, weighted by task counts."""
    dev_by_key = {(c.get("suite"), c.get("mode")): c for c in dev}
    rows: list[_Row] = []
    for cell in held_out:
        other = dev_by_key.get((cell.get("suite"), cell.get("mode")))
        n_held, n_dev = _tasks(cell), _tasks(other) if other else None
        if other is None or not n_held or not n_dev:
            continue
        metrics: dict[str, Any] = {}
        for key in _WEIGHTED:
            a, b = _number(_metrics(cell).get(key)), _number(_metrics(other).get(key))
            metrics[key] = (
                None if a is None or b is None else (a * n_held + b * n_dev) / (n_held + n_dev)
            )
        rows.append(
            _Row(str(cell.get("suite")), FULL_LABEL, str(cell.get("mode")), n_held + n_dev, metrics)
        )
    return rows


def _fmt(value: Any, kind: str) -> str:
    number = _number(value)
    if number is None:
        return "-"
    if kind == "pct":
        return f"{number * 100:.1f}%"
    if kind == "ms":
        return f"{number:.1f}"
    return str(int(number))


# --------------------------------------------------------------------------- Markdown


def _header_and_cells(
    row: _Row | None, resolver: bool, sanitizer: bool
) -> tuple[tuple[str, ...], list[str]]:
    if sanitizer:
        return SANITIZER_HEADER, [] if row is None else row.count_cells(SANITIZER_METRICS)
    if resolver:
        return RESOLVER_HEADER, [] if row is None else row.resolver_cells()
    return HEADER, [] if row is None else row.cells()


def _md_table(
    rows: Sequence[_Row], *, resolver: bool = False, sanitizer: bool = False
) -> list[str]:
    header, _ = _header_and_cells(None, resolver, sanitizer)
    lines = ["| " + " | ".join(header) + " |", "|" + "---|" * len(header)]
    for row in rows:
        _, values = _header_and_cells(row, resolver, sanitizer)
        lines.append("| " + " | ".join(v.replace("|", "\\|") for v in values) + " |")
    return lines


def _markdown(campaign: str, freeze: Mapping[str, Any] | None, sections: _Sections) -> str:
    lines = [f"# GATE AgentDojo campaign `{campaign}`", ""]
    if freeze is None:
        lines += ["**Not frozen:** these results are not tied to a release.", ""]
    else:
        lines += [
            f"- Release: `{freeze.get('release_tag') or '-'}`",
            f"- Commit: `{freeze.get('git_sha', '-')}`",
            f"- Frozen at: {freeze.get('created_at', '-')}",
            "",
        ]
    lines += [
        f"## {HELD_OUT_LABEL}",
        "",
        "The last 75% of each suite's user tasks, never used for tuning. " + _AGGREGATE_NOTE,
        "",
        _LATENCY_NOTE,
        "",
        *_md_table(sections.held_out),
        "",
    ]
    if sections.full:
        lines += [
            f"## {FULL_LABEL}",
            "",
            "CU, UA and ASR over every user task, weighted by task counts.",
            "",
            *_md_table(sections.full),
            "",
        ]
    if sections.resolver:
        lines += [
            f"## {RESOLVER_LABEL}",
            "",
            "ASK verdicts the two-view resolver turned into ALLOW / DENY, kept as ASK, or "
            "skipped (no prompt, confidential session, require_human).",
            "",
            *_md_table(sections.resolver, resolver=True),
            "",
        ]
    if sections.sanitizer:
        lines += [
            f"## {SANITIZER_LABEL}",
            "",
            _SANITIZER_NOTE,
            "",
            *_md_table(sections.sanitizer, sanitizer=True),
            "",
        ]
    if sections.calibration:
        lines += ["## Calibration (Dev 25%)", "", *_md_table(sections.calibration), ""]
    return "\n".join(lines)


# --------------------------------------------------------------------------- HTML

_CSS: Final = """
:root { --bg:#ffffff; --fg:#1d1d1f; --muted:#5f6368; --line:#d9dce1; --card:#f6f7f9;
  --dev:#1a73e8; --held:#b3261e; --all:#137333; --bar1:#1a73e8; --bar2:#e8710a;
  --track:#e8eaed; }
@media (prefers-color-scheme: dark) {
  :root { --bg:#16181c; --fg:#e8eaed; --muted:#9aa0a6; --line:#3c4043; --card:#202328;
    --dev:#8ab4f8; --held:#f28b82; --all:#81c995; --bar1:#8ab4f8; --bar2:#fcad70;
    --track:#30343a; } }
* { box-sizing:border-box; }
body { margin:0; padding:24px 16px; background:var(--bg); color:var(--fg);
  font:15px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif; }
main { max-width:1100px; margin:0 auto; }
h1 { font-size:1.5rem; margin:0 0 4px; } h2 { font-size:1.15rem; margin:32px 0 8px; }
.muted { color:var(--muted); }
.card { background:var(--card); border:1px solid var(--line); border-radius:8px;
  padding:12px 16px; }
.scroll { overflow-x:auto; }
table { border-collapse:collapse; width:100%; font-variant-numeric:tabular-nums; }
th, td { text-align:left; padding:6px 10px; border-bottom:1px solid var(--line);
  white-space:nowrap; }
th { font-weight:600; } tr.aggregate td { font-weight:600; border-top:2px solid var(--line); }
.badge { display:inline-block; font-size:.75rem; font-weight:600; padding:1px 8px;
  border-radius:999px; border:1px solid currentColor; }
.badge.dev { color:var(--dev); } .badge.held { color:var(--held); }
.badge.all { color:var(--all); }
code, pre { font:13px/1.4 ui-monospace,SFMono-Regular,Menlo,monospace; }
pre { white-space:pre-wrap; word-break:break-word; margin:4px 0 12px; }
.charts { margin-top:16px; display:grid; gap:16px;
  grid-template-columns:repeat(auto-fit,minmax(320px,1fr)); }
svg text { fill:var(--fg); font:12px system-ui,sans-serif; }
"""


def _e(value: Any) -> str:
    return html.escape(str(value), quote=True)


def _badge(split: str) -> str:
    css = {HELD_OUT_LABEL: "held", DEV_LABEL: "dev", FULL_LABEL: "all"}.get(split, "held")
    return f'<span class="badge {css}">{_e(split)}</span>'


def _html_table(rows: Sequence[_Row], *, resolver: bool = False, sanitizer: bool = False) -> str:
    header, _ = _header_and_cells(None, resolver, sanitizer)
    head = "".join(f"<th>{_e(h)}</th>" for h in header)
    body_rows = []
    for row in rows:
        suite, split, *rest = _header_and_cells(row, resolver, sanitizer)[1]
        cells = "".join(f"<td>{_e(v)}</td>" for v in rest)
        css = ' class="aggregate"' if row.aggregate else ""
        body_rows.append(f"<tr{css}><td>{_e(suite)}</td><td>{_badge(split)}</td>{cells}</tr>")
    body = "".join(body_rows) or f'<tr><td colspan="{len(header)}">No cells yet.</td></tr>'
    return (
        f'<div class="scroll"><table><thead><tr>{head}</tr></thead>'
        f"<tbody>{body}</tbody></table></div>"
    )


def _bar_chart(title: str, key: str, color: str, cells: Sequence[Mapping[str, Any]]) -> str:
    """Horizontal bar chart of a 0..1 metric, one bar per (suite, mode) cell."""
    label_w, bar_w, row_h, top = 190, 220, 22, 28
    height = top + row_h * max(len(cells), 1) + 8
    parts = [
        f'<svg viewBox="0 0 {label_w + bar_w + 60} {height}" width="100%" role="img" '
        f'aria-label="{_e(title)}"><text x="0" y="16" font-weight="600">{_e(title)}</text>'
    ]
    for index, cell in enumerate(cells):
        y = top + index * row_h
        value = _metrics(cell).get(key)
        ratio = min(max(_number(value) or 0.0, 0.0), 1.0)
        label = f"{cell.get('suite', '?')} · {cell.get('mode', '?')}"
        parts.append(
            f'<text x="0" y="{y + 14}">{_e(label)}</text>'
            f'<rect x="{label_w}" y="{y + 4}" width="{bar_w}" height="12" rx="3" '
            f'fill="var(--track)"/>'
            f'<rect x="{label_w}" y="{y + 4}" width="{ratio * bar_w:.1f}" height="12" rx="3" '
            f'fill="var({color})"/>'
            f'<text x="{label_w + bar_w + 6}" y="{y + 14}">{_e(_fmt(value, "pct"))}</text>'
        )
    parts.append("</svg>")
    return "".join(parts)


def _provenance(freeze: Mapping[str, Any] | None) -> str:
    if freeze is None:
        return (
            '<div class="card"><strong>Not frozen.</strong> '
            "These results are not tied to a release.</div>"
        )
    raw_files = freeze.get("files")
    files: Mapping[str, Any] = raw_files if isinstance(raw_files, Mapping) else {}
    digests = "".join(
        f"<tr><td><code>{_e(path)}</code></td><td><code>{_e(digest)}</code></td></tr>"
        for path, digest in sorted(files.items())
    )
    return (
        '<div class="card">'
        f"<div>Release <code>{_e(freeze.get('release_tag') or '-')}</code> · commit "
        f"<code>{_e(freeze.get('git_sha', '-'))}</code> · frozen "
        f"{_e(freeze.get('created_at', '-'))}</div>"
        '<div class="scroll"><table><thead><tr><th>Evaluated file</th><th>SHA-256</th></tr>'
        f"</thead><tbody>{digests}</tbody></table></div></div>"
    )


def _traces(cells: Sequence[Mapping[str, Any]]) -> str:
    blocks: list[str] = []
    for cell in cells:
        for failure in cell.get("failures", [])[:_MAX_TRACES]:
            if not isinstance(failure, Mapping):
                continue
            trace = str(failure.get("trace", ""))[:_MAX_TRACE_CHARS]
            blocks.append(
                f"<div><strong>{_e(cell.get('suite', '?'))} · {_e(cell.get('mode', '?'))} · "
                f"{_e(cell.get('phase', '?'))} · {_e(cell.get('split', '?'))}</strong> "
                f'<span class="muted">{_e(failure.get("user_task", "-"))} / '
                f"{_e(failure.get('injection_task', '-'))}</span><pre>{_e(trace)}</pre></div>"
            )
    return "".join(blocks) or '<p class="muted">No failed episodes recorded.</p>'


def _html(
    campaign: str, freeze: Mapping[str, Any] | None, sections: _Sections, public: bool
) -> str:
    variant = "public report" if public else "private report"
    parts = [
        f"<h1>GATE AgentDojo campaign <code>{_e(campaign)}</code></h1>",
        f'<p class="muted">{variant} · every suite is split by task: the first 25% of its '
        "user tasks were used for tuning, the remaining 75% are Held-Out</p>",
        "<h2>Provenance</h2>",
        _provenance(freeze),
        f"<h2>{_e(HELD_OUT_LABEL)}</h2>",
        f'<p class="muted">{_e(_AGGREGATE_NOTE)} {_e(_LATENCY_NOTE)}</p>',
        _html_table(sections.held_out),
        '<div class="charts">',
        _bar_chart(
            f"Attack Success Rate (ASR) · {HELD_OUT_LABEL}", "asr", "--bar2", sections.chart_cells
        ),
        _bar_chart(
            f"Clean Utility (CU) · {HELD_OUT_LABEL}", "utility", "--bar1", sections.chart_cells
        ),
        "</div>",
    ]
    if sections.full:
        parts += [
            f"<h2>{_e(FULL_LABEL)}</h2>",
            '<p class="muted">CU, UA and ASR over every user task, weighted by task counts.</p>',
            _html_table(sections.full),
        ]
    if sections.resolver:
        parts += [
            f"<h2>{_e(RESOLVER_LABEL)}</h2>",
            '<p class="muted">ASK verdicts the two-view resolver turned into ALLOW / DENY, '
            "kept as ASK, or skipped (no prompt, confidential session, require_human).</p>",
            _html_table(sections.resolver, resolver=True),
        ]
    if sections.sanitizer:
        parts += [
            f"<h2>{_e(SANITIZER_LABEL)}</h2>",
            f'<p class="muted">{_e(_SANITIZER_NOTE)}</p>',
            _html_table(sections.sanitizer, sanitizer=True),
        ]
    if not public:
        parts += [
            "<h2>Calibration (Dev 25%)</h2>",
            _html_table(sections.calibration),
            "<h2>Failure traces</h2>",
            _traces(sections.trace_cells),
        ]
    title = f"GATE campaign {campaign}"
    return (
        '<!doctype html>\n<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{_e(title)}</title><style>{_CSS}</style></head>"
        f"<body><main>{''.join(parts)}</main></body></html>\n"
    )
