"""Operator subcommands of the ``gate`` CLI (``SPEC.md`` §21.2-§21.5).

- ``gate explain``: offline dry run of one call or a JSONL scenario (no daemon, no network,
  no keyring, no audit log, never the Blind Critic).
- ``gate policy show``: the effective merged policy, probe header values redacted.
- ``gate audit``: offline summary (or ``--shadow-report``) of an ``audit.jsonl``.
- ``gate trace``: the daemon's live metadata-only decision trace.

Nothing here prints a raw prompt, argument value, result, URL, command, secret or raw
session id: explain reports tiers and node summaries only, and errors name line numbers only.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import binascii
import json
import math
import os
import sys
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final

import httpx
import yaml

from gate.adapters.harness import HOOK_CONFIG_GLOBS
from gate.audit import AuditConfig
from gate.identity import INDIRECT_SOURCE, INDIRECT_SOURCE_DESCRIPTION
from gate.main import parse_config
from gate.models import GateEvent, GateVerdict, ProvenanceEntry, SystemMetadata
from gate.scheduler import Scheduler, _identity_context
from gate.telemetry import TelemetryConfig
from gate.units.security import (
    SecurityGateUnit,
    SecurityPolicy,
    _critic_enabled,
    argument_origins,
)

__all__ = ["cmd_audit", "cmd_explain", "cmd_policy_show", "cmd_trace"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
EXPLAIN_SESSION: Final = "gate-explain"
EXPLAIN_ACTOR: Final = "gate-explain"
UNTRUSTED_READ_ACTION: Final = "untrusted_read"
LABELS_ACTION: Final = "simulated_labels"
REDACTED: Final = "[REDACTED]"
DECISIONS: Final = ("ALLOW", "ASK", "DENY", "ESCALATE")
TOP_RULES: Final = 10
TRACE_TIMEOUT_S: Final = 5.0
DSSE_KEYS: Final = frozenset({"payloadType", "payload"})


class CliError(Exception):
    """A user-facing error whose message holds no raw value."""


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _policy_path(value: str | None) -> Path:
    return Path(value or os.environ.get("GATE_CONFIG") or "gate.yaml")


def _load_policy(path: Path) -> tuple[dict[str, Any], SecurityPolicy]:
    """Read, parse and validate a policy (raises ``CliError`` without values)."""
    try:
        raw = path.read_bytes()
    except OSError as exc:
        raise CliError(f"cannot read policy {path} ({type(exc).__name__})") from None
    try:
        config = parse_config(raw, str(path))
        policy = SecurityPolicy.from_config(config["security_unit"])
    except yaml.YAMLError as exc:
        raise CliError(f"{path} is not valid YAML ({type(exc).__name__})") from None
    except (ValueError, TypeError) as exc:
        raise CliError(f"invalid policy {path}: {exc}") from None
    return config, policy


# --------------------------------------------------------------------------- gate explain


class _OfflineSecurityGateUnit(SecurityGateUnit):
    """``SecurityGateUnit`` whose Wave 2 never runs (``gate explain`` is offline)."""

    def __init__(self, *, policy_version: str, critic_enabled: bool) -> None:
        super().__init__(policy_version=policy_version, protected_globs=HOOK_CONFIG_GLOBS)
        self._critic_on = critic_enabled

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Return ``ALLOW`` without resolving or calling any critic.

        Parameters
        ----------
        event : GateEvent
            Sanitized event (unused).

        Returns
        -------
        GateVerdict
            A probabilistic-stage ``ALLOW`` explaining that Wave 2 did not run.
        """
        reason = (
            "Blind Critic skipped (gate explain never calls the critic)."
            if self._critic_on
            else "Blind Critic disabled (critic_enabled: false)."
        )
        return GateVerdict(
            gate_name=self.name,
            decision="ALLOW",
            stage="probabilistic",
            reason=reason,
            policy_version=self.policy_version,
        )


@dataclass(frozen=True)
class _Step:
    kind: str
    line: int | None
    tool: str = ""
    payload: Mapping[str, Any] | None = None
    prompt: str | None = None
    result: Any = None


def _payload_arg(text: str | None) -> dict[str, Any]:
    if text is None:
        return {}
    try:
        value = json.loads(text)
    except ValueError:
        raise CliError("--payload is not valid JSON") from None
    if not isinstance(value, dict):
        raise CliError("--payload must be a JSON object")
    return value


def _event_steps(path: Path) -> list[_Step]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError(f"cannot read events file {path} ({type(exc).__name__})") from None
    steps: list[_Step] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        steps.append(_event_step(line, number))
    return steps


def _event_step(line: str, number: int) -> _Step:
    where = f"events line {number}"
    try:
        record = json.loads(line)
    except ValueError:
        raise CliError(f"{where}: not valid JSON") from None
    if not isinstance(record, dict):
        raise CliError(f"{where}: must be a JSON object")
    kind = record.get("type")
    if kind == "prompt":
        prompt = record.get("prompt")
        if not isinstance(prompt, str):
            raise CliError(f"{where}: 'prompt' must be a string")
        return _Step("prompt", number, prompt=prompt)
    if kind not in ("result", "call"):
        raise CliError(f"{where}: 'type' must be one of prompt, result, call")
    tool = record.get("tool")
    if not isinstance(tool, str) or not tool:
        raise CliError(f"{where}: 'tool' must be a non-empty string")
    payload = record.get("payload", {})
    if not isinstance(payload, dict):
        raise CliError(f"{where}: 'payload' must be a JSON object")
    if kind == "result":
        if "result" not in record:
            raise CliError(f"{where}: 'result' is required")
        return _Step("result", number, tool=tool, payload=payload, result=record["result"])
    return _Step("call", number, tool=tool, payload=payload)


def _event(tool: str, payload: Mapping[str, Any], *, result: Any = None) -> GateEvent:
    return GateEvent(
        session_id=EXPLAIN_SESSION,
        hook_stage="post_action" if result is not None else "pre_action",
        actor=EXPLAIN_ACTOR,
        action=tool,
        payload=dict(payload),
        result=result,
    )


def _labels_arg(text: str | None, policy: SecurityPolicy) -> list[str]:
    if not text:
        return []
    labels = sorted({name.strip() for name in text.split(",") if name.strip()})
    unknown = [name for name in labels if name not in policy.labels]
    if unknown:
        raise CliError(f"--labels: not declared by the policy: {', '.join(unknown)}")
    return labels


def _explain_step(
    scheduler: Scheduler,
    policy: SecurityPolicy,
    verdict: GateVerdict,
    event: GateEvent,
    line: int | None,
) -> dict[str, Any]:
    state = scheduler.session_state(EXPLAIN_SESSION)
    entries = () if state is None else tuple(state.provenance)
    labels = sorted({flag for entry in entries for flag in entry.taint_flags})
    step: dict[str, Any] = {
        "line": line,
        "tool": event.action,
        "decision": verdict.decision,
        "stage": verdict.stage,
        "rule_id": verdict.rule_id,
        "reason": verdict.reason,
        "labels": labels,
    }
    if policy.admission.enabled and state is not None:
        enriched = event.model_copy(update=_identity_context(state))
        step["origins"] = argument_origins(enriched, policy)
    return step


async def _explain(
    args: argparse.Namespace, config: Mapping[str, Any], policy: SecurityPolicy
) -> list[dict[str, Any]]:
    labels = _labels_arg(args.labels, policy)
    if args.events is not None:
        steps = _event_steps(Path(args.events))
    else:
        steps = [_Step("call", None, tool=args.tool, payload=_payload_arg(args.payload))]

    unit = _OfflineSecurityGateUnit(
        policy_version=str(config["policy_version"]), critic_enabled=_critic_enabled(policy)
    )
    max_denials = config.get("loop_breaker", {}).get("max_denials", 3)
    scheduler = Scheduler(
        units=[unit],
        unit_configs={unit.name: config["security_unit"]},
        max_denials=max_denials,
        policy_version=str(config["policy_version"]),
    )
    scheduler.admit_prompt_turn(EXPLAIN_SESSION, args.prompt)  # also binds the session
    state = scheduler.session_state(EXPLAIN_SESSION)
    if labels and state is not None:
        state.provenance.append(
            ProvenanceEntry(
                timestamp=datetime.now(UTC),
                action=LABELS_ACTION,
                target_summary="",
                taint_flags=tuple(labels),
                node_id=len(state.provenance) + 1,
            )
        )
    for text in args.untrusted_read or ():
        scheduler.record_post_action(_event(UNTRUSTED_READ_ACTION, {}, result=text))

    report: list[dict[str, Any]] = []
    for step in steps:
        if step.kind == "prompt":
            scheduler.admit_prompt_turn(EXPLAIN_SESSION, step.prompt)
        elif step.kind == "result":
            result = "" if step.result is None else step.result
            scheduler.record_post_action(_event(step.tool, step.payload or {}, result=result))
        else:
            event = _event(step.tool, step.payload or {})
            verdict = await scheduler.evaluate(event)
            report.append(_explain_step(scheduler, policy, verdict, event, step.line))
    return report


def _print_explain(report: Mapping[str, Any]) -> None:
    print(f"policy: {report['policy']}")
    print(f"critic: {report['critic']}")
    for step in report["steps"]:
        where = "" if step["line"] is None else f" (line {step['line']})"
        print(f"\nstep{where}: {step['tool']}")
        print(f"  decision: {step['decision']}")
        print(f"  stage: {step['stage']}")
        print(f"  rule_id: {step['rule_id'] or '-'}")
        print(f"  reason: {step['reason']}")
        print(f"  labels: {', '.join(step['labels']) or '-'}")
        if "origins" in step:
            origins = " ".join(f"{key}={tier}" for key, tier in sorted(step["origins"].items()))
            print(f"  origins: {origins or '-'}")


def cmd_explain(args: argparse.Namespace) -> int:
    """Run ``gate explain`` (``SPEC.md`` §21.2).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` whatever the decision; ``1`` on an invalid policy, payload, events file or label.
    """
    path = _policy_path(args.policy)
    try:
        config, policy = _load_policy(path)
        steps = asyncio.run(_explain(args, config, policy))
    except CliError as exc:
        _err(str(exc))
        return EXIT_ERROR
    critic = "skipped" if _critic_enabled(policy) else "disabled"
    report = {"policy": str(path), "critic": critic, "steps": steps}
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        _print_explain(report)
    return EXIT_OK


# --------------------------------------------------------------------------- gate policy show


def _redact_probe(probe: Any) -> Any:
    if not isinstance(probe, Mapping):
        return probe
    shown = dict(probe)
    headers = shown.get("headers")
    if isinstance(headers, Mapping):
        shown["headers"] = {str(name): REDACTED for name in headers}
    return shown


def _items(section: Mapping[str, Any], key: str) -> list[Any]:
    value = section.get(key)
    return list(value) if isinstance(value, list | tuple) else []


def effective_policy(config: Mapping[str, Any], policy: SecurityPolicy) -> dict[str, Any]:
    """Return the effective merged policy document with defaults filled in (§21.3).

    Parameters
    ----------
    config : Mapping[str, Any]
        Parsed document (``extends`` resolved).
    policy : SecurityPolicy
        The validated security policy.

    Returns
    -------
    dict[str, Any]
        JSON-compatible document; every probe ``headers`` value is ``"[REDACTED]"``.
    """
    section: Mapping[str, Any] = config["security_unit"]
    written_read_only = section.get("read_only_tools")
    if isinstance(written_read_only, list | tuple):
        read_only = list(dict.fromkeys(str(tool) for tool in written_read_only))
    else:
        read_only = sorted(policy.read_only_tools)
    labels_section = section.get("labels")
    labels: dict[str, Any] = dict(labels_section) if isinstance(labels_section, Mapping) else {}
    if policy.admission.enabled and INDIRECT_SOURCE not in labels:
        labels[INDIRECT_SOURCE] = {"description": INDIRECT_SOURCE_DESCRIPTION}
    admission = policy.admission
    loop_breaker = config.get("loop_breaker") or {}
    document: dict[str, Any] = {
        "policy_version": config["policy_version"],
        "allow_mode": config.get("allow_mode", "passthrough"),
        "loop_breaker": {"max_denials": loop_breaker.get("max_denials", 3)},
        "security_unit": {
            "context_mode": section.get("context_mode", "BLIND"),
            "self_protect": policy.self_protect,
            "critic_enabled": policy.critic_enabled,
            "critic_tools": list(policy.critic_tools),
            "critic_model": policy.critic_model,
            "read_only_tools": read_only,
            "include_arg_lineage": policy.include_arg_lineage,
            "identity_admission": {
                "enabled": admission.enabled,
                "read_only_tools": sorted(admission.read_only_tools),
                "identity_keys": list(admission.identity_keys),
                "free_text_keys": sorted(admission.free_text_keys),
                "max_tokens_per_node": admission.max_tokens_per_node,
            },
            "labels": labels,
            "taggers": _items(section, "taggers"),
            "rules": _items(section, "rules"),
            "probes": [_redact_probe(probe) for probe in _items(section, "probes")],
        },
        "audit": AuditConfig.from_config(config.get("audit")).model_dump(mode="json"),
        "telemetry": TelemetryConfig.from_config(config.get("telemetry")).model_dump(mode="json"),
    }
    system = SystemMetadata.from_config(config.get("system"))
    if system is not None:
        document["system"] = system.model_dump(exclude_none=True)
    normalized: dict[str, Any] = json.loads(json.dumps(document, default=str))
    return normalized


def cmd_policy_show(args: argparse.Namespace) -> int:
    """Run ``gate policy show`` (``SPEC.md`` §21.3).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` on success, ``1`` on an invalid policy.
    """
    try:
        config, policy = _load_policy(_policy_path(args.policy))
    except CliError as exc:
        _err(str(exc))
        return EXIT_ERROR
    document = effective_policy(config, policy)
    if args.format == "json":
        print(json.dumps(document, indent=2))
    else:
        print(yaml.safe_dump(document, sort_keys=False), end="")
    return EXIT_OK


# --------------------------------------------------------------------------- gate audit


def _decode_line(line: str, number: int) -> tuple[dict[str, Any], bool]:
    """Return ``(predicate, signed)`` of one audit line, never verifying signatures."""
    where = f"line {number}"
    try:
        record = json.loads(line)
        signed = isinstance(record, dict) and DSSE_KEYS <= record.keys()
        if signed:
            payload = record["payload"]
            if not isinstance(payload, str):
                raise ValueError("payload is not a string")
            record = json.loads(base64.b64decode(payload, validate=True))
    except (ValueError, binascii.Error, UnicodeDecodeError):
        raise CliError(f"{where}: not a decodable audit statement") from None
    predicate = record.get("predicate") if isinstance(record, dict) else None
    if not isinstance(predicate, dict):
        raise CliError(f"{where}: not an in-toto statement")
    return predicate, signed


def _read_audit(path: Path) -> list[tuple[dict[str, Any], bool]]:
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise CliError(f"cannot read audit log {path} ({type(exc).__name__})") from None
    return [
        _decode_line(line, number)
        for number, line in enumerate(text.splitlines(), start=1)
        if line.strip()
    ]


def _nearest_rank(values: Sequence[float], percent: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(math.ceil(percent / 100 * len(ordered)) - 1, 0)]


def _ranked(counter: Counter[Any]) -> list[tuple[Any, int]]:
    return sorted(counter.items(), key=lambda item: (-item[1], str(item[0])))


def _decision_records(
    records: Sequence[tuple[Mapping[str, Any], bool]],
) -> list[tuple[Mapping[str, Any], bool]]:
    """Drop sanitizer reviews (§26.7) and human control receipts (§29.5): no decision."""
    return [
        (p, signed)
        for p, signed in records
        if "output_sanitizer" not in p and "human_control" not in p
    ]


def audit_summary(records: Sequence[tuple[Mapping[str, Any], bool]]) -> dict[str, Any]:
    """Summarize decoded audit lines (``SPEC.md`` §21.4).

    Parameters
    ----------
    records : Sequence[tuple[Mapping[str, Any], bool]]
        ``(predicate, signed)`` per line.

    Returns
    -------
    dict[str, Any]
        Totals, decision counts, top rules and nearest-rank latency percentiles.
    """
    records = _decision_records(records)
    decisions = dict.fromkeys(DECISIONS, 0)
    rules: Counter[str] = Counter()
    durations: list[float] = []
    shadow = 0
    for predicate, _ in records:
        decision = predicate.get("decision")
        if isinstance(decision, str) and decision in decisions:
            decisions[decision] += 1
        if predicate.get("shadow") is True:
            shadow += 1
        rule_id = predicate.get("rule_id")
        if isinstance(rule_id, str):
            rules[rule_id] += 1
        duration = predicate.get("duration_ms")
        if isinstance(duration, int | float) and not isinstance(duration, bool):
            durations.append(float(duration))
    return {
        "total": len(records),
        "signed": sum(1 for _, signed in records if signed),
        "enforced": len(records) - shadow,
        "shadow": shadow,
        "decisions": decisions,
        "top_rules": [
            {"rule_id": rule_id, "count": count} for rule_id, count in _ranked(rules)[:TOP_RULES]
        ],
        "duration_ms": {"p50": _nearest_rank(durations, 50), "p95": _nearest_rank(durations, 95)},
    }


def shadow_report(records: Sequence[tuple[Mapping[str, Any], bool]]) -> dict[str, Any]:
    """Summarize the shadowed (would-be enforced) lines (``SPEC.md`` §21.4).

    Parameters
    ----------
    records : Sequence[tuple[Mapping[str, Any], bool]]
        ``(predicate, signed)`` per line.

    Returns
    -------
    dict[str, Any]
        Shadow count, would-block / would-ask counts, and per-rule and per-action counts.
    """
    shadowed = [
        predicate for predicate, _ in _decision_records(records) if predicate.get("shadow") is True
    ]
    rules: Counter[tuple[str, str]] = Counter()
    actions: Counter[str] = Counter()
    for predicate in shadowed:
        rule_id, decision = predicate.get("rule_id"), predicate.get("decision")
        if isinstance(rule_id, str) and isinstance(decision, str):
            rules[(rule_id, decision)] += 1
        action = predicate.get("action")
        if isinstance(action, str):
            actions[action] += 1
    ranked_rules = sorted(rules.items(), key=lambda item: (-item[1], item[0]))
    return {
        "shadow": len(shadowed),
        "would_block": sum(1 for p in shadowed if p.get("decision") in ("DENY", "ESCALATE")),
        "would_ask": sum(1 for p in shadowed if p.get("decision") == "ASK"),
        "rules": [
            {"rule_id": rule_id, "decision": decision, "count": count}
            for (rule_id, decision), count in ranked_rules
        ],
        "actions": [{"action": action, "count": count} for action, count in _ranked(actions)],
    }


def _print_pairs(pairs: Sequence[tuple[str, Any]]) -> None:
    width = max(len(key) for key, _ in pairs)
    for key, value in pairs:
        print(f"{key.rjust(width)}: {value}")


def cmd_audit(args: argparse.Namespace) -> int:
    """Run ``gate audit`` (``SPEC.md`` §21.4).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` on success (empty logs included), ``1`` on a missing or corrupt log.
    """
    try:
        records = _read_audit(Path(args.audit_log))
    except CliError as exc:
        _err(str(exc))
        return EXIT_ERROR
    if not records:
        print("no decisions recorded")
        return EXIT_OK
    if args.shadow_report:
        report = shadow_report(records)
        if not report["shadow"]:
            print("no shadow-mode decisions recorded")
            return EXIT_OK
        if args.json:
            print(json.dumps(report, indent=2))
            return EXIT_OK
        pairs: list[tuple[str, Any]] = [
            ("shadow", report["shadow"]),
            ("would_block", report["would_block"]),
            ("would_ask", report["would_ask"]),
        ]
        pairs += [(f"rule {r['rule_id']} ({r['decision']})", r["count"]) for r in report["rules"]]
        pairs += [(f"action {a['action']}", a["count"]) for a in report["actions"]]
        _print_pairs(pairs)
        return EXIT_OK
    summary = audit_summary(records)
    if args.json:
        print(json.dumps(summary, indent=2))
        return EXIT_OK
    pairs = [(key, summary[key]) for key in ("total", "signed", "enforced", "shadow")]
    pairs += list(summary["decisions"].items())
    pairs += [(f"rule {r['rule_id']}", r["count"]) for r in summary["top_rules"]]
    pairs += [(f"duration_ms {p}", v) for p, v in summary["duration_ms"].items()]
    _print_pairs(pairs)
    return EXIT_OK


# --------------------------------------------------------------------------- gate trace


def format_trace_record(record: Mapping[str, Any]) -> str:
    """Render one trace record as a line plus one indented line per lineage key.

    Parameters
    ----------
    record : Mapping[str, Any]
        A ``/trace`` record (metadata only).

    Returns
    -------
    str
        Human-readable rendering.
    """
    stamp = str(record.get("ts", ""))
    try:
        stamp = datetime.fromisoformat(stamp).strftime("%H:%M:%S")
    except ValueError:
        pass
    parts = [stamp, str(record.get("decision", "?"))]
    if record.get("shadow"):
        parts.append("[shadow]")
    parts.append(str(record.get("action", "?")))
    parts.append(f"rule={record.get('rule_id') or '-'}")
    duration = record.get("duration_ms")
    if isinstance(duration, int | float):
        parts.append(f"{duration:.2f}ms")
    labels = record.get("labels")
    if isinstance(labels, list):
        parts.extend(f"[{label}]" for label in labels)
    lines = [" ".join(parts)]
    lineage = record.get("arg_lineage")
    if isinstance(lineage, Mapping):
        for key, nodes in lineage.items():
            if isinstance(nodes, list):
                lines.append(f"  {key} <- {', '.join(str(node) for node in nodes)}")
    return "\n".join(lines)


def _emit(record: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(record), flush=True)
    elif isinstance(record, Mapping):
        print(format_trace_record(record), flush=True)


def _follow(client: Any, url: str, limit: int, as_json: bool) -> int:
    params = {"limit": limit, "follow": "true"}
    with client.stream("GET", f"{url}/trace/stream", params=params) as response:
        if response.status_code != 200:
            _err(f"daemon answered HTTP {response.status_code}")
            return EXIT_ERROR
        for line in response.iter_lines():
            if line.startswith("data: "):
                _emit(json.loads(line.removeprefix("data: ")), as_json)
    return EXIT_OK


def cmd_trace(args: argparse.Namespace, http_client: Any = None) -> int:
    """Run ``gate trace`` (``SPEC.md`` §21.5).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.
    http_client : Any
        Duck-typed client (``get(url, params=...)``); default ``httpx.Client`` with a 5 s
        timeout.

    Returns
    -------
    int
        ``0`` on success; ``1`` if the daemon is unreachable or answers non-``200``.
    """
    client: Any = http_client
    if client is None:  # follow mode reads indefinitely; only connecting is bounded there
        read = TRACE_TIMEOUT_S if args.once else None
        client = httpx.Client(timeout=httpx.Timeout(TRACE_TIMEOUT_S, read=read))
    try:
        if not args.once:
            try:
                return _follow(client, args.daemon_url, args.limit, args.json)
            except KeyboardInterrupt:
                return EXIT_OK
        response = client.get(f"{args.daemon_url}/trace/recent", params={"limit": args.limit})
        if response.status_code != 200:
            _err(f"daemon answered HTTP {response.status_code}")
            return EXIT_ERROR
        records = response.json()
    except Exception as exc:  # any transport or decoding failure: daemon unreachable
        _err(f"cannot reach the daemon at {args.daemon_url} ({type(exc).__name__})")
        return EXIT_ERROR
    finally:
        if http_client is None:
            client.close()
    if not isinstance(records, list):
        _err("unexpected /trace/recent answer")
        return EXIT_ERROR
    if args.json:
        print(json.dumps(records, indent=2))
    else:
        for record in records:
            _emit(record, False)
    return EXIT_OK
