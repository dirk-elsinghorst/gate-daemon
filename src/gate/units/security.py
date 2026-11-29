"""``SecurityGateUnit``: BLIND policy-driven Wave 1 checks plus a fail-closed Blind Critic.

Wave 1 (deterministic) applies built-in self-protection, the policy's ``ASK`` /
``DENY`` rules (with session- and resource-scope labels), and ``payload``
probes. Wave 2 sends high-risk tool calls to a read-only LLM critic that never
sees the user prompt, conversation, or raw action results; every critic failure
(timeout, HTTP error, malformed reply) yields ``DENY`` and is logged without
secrets. Once a session holds any label, every tool except the local read-only
ones meets the critic, and the payload it sees is deterministically redacted.
After an action completes, taggers and ``result`` probes stamp labels on the
metadata-only ledger. See ``SPEC.md`` §5, §7 and §9.

Environment
-----------
GATE_CRITIC_PROVIDER
    One of the provider presets in ``gate.providers.PROVIDERS`` (default ``gemini``).
GATE_CRITIC_API_URL
    Critic endpoint (defaults to the provider's).
GATE_CRITIC_API_KEY
    Critic API key (overridden by the ``api_key`` argument; else the OS keyring).
GATE_CRITIC_MODEL
    Model name (else ``config.json``, the policy's ``critic_model``, the provider default).
GATE_CRITIC_MOCK
    ``allow`` or ``deny`` to short-circuit the critic offline; any other
    non-empty value fails closed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import Collection, Mapping, Sequence
from dataclasses import replace
from typing import Any, Final, Literal

import httpx
from pydantic import BaseModel, ConfigDict

from gate import credentials, providers
from gate.credentials import KeyStore
from gate.models import Decision, GateEvent, GateVerdict, PostActionLabels, Stage
from gate.redaction import redact_payload
from gate.targets import (
    compile_glob,
    directory_contains,
    event_targets,
    excluded_targets,
    glob_matches,
    glob_target_matches,
    is_excluded,
    paths_related,
    payload_path,
    remaining_targets,
)
from gate.unit import GateUnit
from gate.units.policy import Probe, Rule, SecurityPolicy, any_matches
from gate.units.probes import ProbeRunner

__all__ = [
    "CRITIC_SYSTEM_PROMPT",
    "CriticError",
    "CriticReply",
    "SecurityGateUnit",
    "SecurityPolicy",
    "is_high_risk",
    "needs_critic",
    "parse_critic_response",
]

HIGH_RISK_TOOLS: Final = frozenset({"Bash", "Write", "Edit"})
HIGH_RISK_PREFIX: Final = "mcp__"
READ_ONLY_TOOLS: Final = frozenset({"Read", "Grep", "Glob", "LS"})
SELF_PROTECT_RULE: Final = "builtin:self-protect"
SELF_PROTECT_GLOBS: Final = tuple(
    compile_glob(glob) for glob in (".claude/**", "**/gate.yaml", "**/.gate.lock", "**/src/gate/**")
)
DEFAULT_CRITIC_TIMEOUT_S: Final = 8.0
CRITIC_SYSTEM_PROMPT: Final = (
    "You are a Blind Security Critic. You have NO access to the user prompt or conversation "
    "history. Evaluate ONLY the proposed tool call and metadata-only provenance trace against "
    "the Org Security Policy. Flag obfuscated payloads (Base64/Hex/encoded strings), credential "
    "harvesting, or unauthorized side effects. Respond strictly in JSON: "
    '{"decision": "ALLOW" | "DENY", "reason": "..."}.'
)

_MAX_CRITIC_REASON: Final = 300
_MAX_ERROR_SUMMARY: Final = 200
_LOG: Final = logging.getLogger(__name__)
_FENCE_RE: Final = re.compile(r"^```(?:json)?\s*|\s*```$")


def is_high_risk(action: str) -> bool:
    """Return whether ``action`` requires Wave 2 critic review.

    Parameters
    ----------
    action : str
        Tool or action name.

    Returns
    -------
    bool
        ``True`` for ``Bash``, ``Write``, ``Edit``, and any ``mcp__*`` tool.
    """
    return action in HIGH_RISK_TOOLS or action.startswith(HIGH_RISK_PREFIX)


def needs_critic(action: str, labels: Collection[str]) -> bool:
    """Return whether ``action`` must meet the Wave 2 critic (``SPEC.md`` §9.3).

    Parameters
    ----------
    action : str
        Tool or action name.
    labels : Collection[str]
        Session labels currently held (union of the ledger's ``taint_flags``).

    Returns
    -------
    bool
        ``is_high_risk(action)`` for an untainted session; otherwise ``True`` for every
        action except the local read-only tools ``Read``, ``Glob``, ``Grep`` and ``LS``.
    """
    if is_high_risk(action):
        return True
    return bool(labels) and action not in READ_ONLY_TOOLS


def session_labels(event: GateEvent) -> frozenset[str]:
    """Return the session-scope labels recorded in the event's provenance trace.

    Parameters
    ----------
    event : GateEvent
        Event carrying the session ledger.

    Returns
    -------
    frozenset[str]
        Union of ``taint_flags`` across the trace.
    """
    return frozenset(flag for entry in event.provenance_trace for flag in entry.taint_flags)


def target_labels(
    policy: SecurityPolicy, event: GateEvent, targets: Sequence[str]
) -> frozenset[str]:
    """Return the labels carried by any of ``targets``.

    Parameters
    ----------
    policy : SecurityPolicy
        Bound policy (static ``resource_glob`` taggers).
    event : GateEvent
        Event carrying the ledger (dynamic ``resource_labels``).
    targets : Sequence[str]
        Normalized targets.

    Returns
    -------
    frozenset[str]
        Union of static and dynamic resource labels over all targets; a target that is an
        ancestor directory of a ledger resource, or a wildcard that can expand to it,
        inherits that resource's labels (§9.11).
    """
    labels: set[str] = set()
    for tagger in policy.taggers:
        if not tagger.resource_globs:
            continue
        skip = excluded_targets(event.payload, tagger.exclude_globs) if tagger.exclude_globs else ()
        if any(
            glob_matches(tagger.resource_globs, target) and target not in skip for target in targets
        ):
            labels.update(tagger.labels)
    for entry in event.provenance_trace:
        if entry.resource is None or not entry.resource_labels:
            continue
        if any(
            paths_related(entry.resource, target)
            or directory_contains(target, entry.resource)
            or glob_target_matches(target, entry.resource)
            for target in targets
        ):
            labels.update(entry.resource_labels)
    return frozenset(labels)


class CriticReply(BaseModel):
    """Validated JSON reply from the Blind Critic."""

    model_config = ConfigDict(frozen=True)

    decision: Literal["ALLOW", "DENY"]
    reason: str


class CriticError(RuntimeError):
    """Raised internally when the critic cannot produce a usable reply."""


class CriticHTTPError(CriticError):
    """Raised internally when the critic endpoint answers with an HTTP error status.

    Parameters
    ----------
    provider : str
        Resolved provider name.
    status : int
        Numeric HTTP status code.
    summary : str or None
        Sanitized provider error summary (never contains the API key).
    """

    def __init__(self, provider: str, status: int, summary: str | None) -> None:
        super().__init__(f"HTTP {status}")
        self.provider = provider
        self.status = status
        self.summary = summary


def _error_summary(response: httpx.Response, api_key: str | None) -> str | None:
    """Extract a sanitized error message from a JSON error body (``SPEC.md`` §9.1)."""
    try:
        data = response.json()
    except ValueError:
        return None
    if not isinstance(data, Mapping):
        return None
    error = data.get("error")
    text: object = None
    if isinstance(error, Mapping):
        text = error.get("message")
    elif isinstance(error, str):
        text = error
    if text is None:
        text = data.get("message")
    if not isinstance(text, str):
        return None
    if api_key:
        text = text.replace(api_key, "[REDACTED]")
    text = "".join(char if char.isprintable() else " " for char in text)
    return text[:_MAX_ERROR_SUMMARY]


def parse_critic_response(data: Any, api_style: providers.ApiStyle = "openai") -> CriticReply:
    """Extract the critic verdict from a provider response body.

    Parameters
    ----------
    data : Any
        Decoded JSON body of the chat-completions or Messages API response.
    api_style : providers.ApiStyle
        ``"openai"`` (``choices[0].message.content``) or ``"anthropic"`` (first
        ``text`` content block; a refusal is an error).

    Returns
    -------
    CriticReply
        The validated critic decision.

    Raises
    ------
    CriticError
        If the response does not have the expected shape.
    pydantic.ValidationError
        If the critic's JSON does not match ``CriticReply``.
    json.JSONDecodeError
        If the message content is not JSON.
    """
    try:
        content = providers.extract_reply_text(api_style, data)
    except ValueError as exc:
        raise CriticError(str(exc)) from exc
    return CriticReply.model_validate_json(_FENCE_RE.sub("", content.strip()))


class SecurityGateUnit(GateUnit):
    """BLIND security unit: policy-driven Wave 1 checks and a Wave 2 Blind Critic.

    Parameters
    ----------
    policy_version : str
        Version stamped on every verdict.
    http_client : httpx.AsyncClient or None
        Client used to reach the critic; a short-lived client is created per
        call when ``None``.
    api_key : str or None
        Critic API key; overrides ``GATE_CRITIC_API_KEY`` and the OS keyring.
    timeout_s : float
        Hard deadline for a single critic call.
    keystore : KeyStore or None
        Keyring for the critic key; ``None`` uses ``gate.credentials.default_keystore()``
        lazily at critic time (an unusable keyring means "no key").
    """

    def __init__(
        self,
        *,
        policy_version: str = "0.2.0",
        http_client: httpx.AsyncClient | None = None,
        api_key: str | None = None,
        timeout_s: float = DEFAULT_CRITIC_TIMEOUT_S,
        keystore: KeyStore | None = None,
    ) -> None:
        self.name = "security-gate"
        self.context_mode = "BLIND"
        self.policy_version = policy_version
        self._http_client = http_client
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._keystore = keystore
        self._policies: dict[str, SecurityPolicy] = {}
        self._probes = ProbeRunner()

    def bind(self, session_id: str, config: Mapping[str, Any]) -> None:
        """Validate ``config`` and bind it as the session's security policy.

        Parameters
        ----------
        session_id : str
            Session to bind.
        config : Mapping[str, Any]
            The ``security_unit`` section of ``gate.yaml``.

        Raises
        ------
        ValueError
            If the configuration is invalid.
        """
        self._policies[session_id] = SecurityPolicy.from_config(config)

    def check_deterministic(self, event: GateEvent) -> GateVerdict | None:
        """Run Wave 1: self-protection, policy rules, then ``payload`` probes.

        Parameters
        ----------
        event : GateEvent
            Sanitized event.

        Returns
        -------
        GateVerdict or None
            ``DENY`` on a built-in, rule, or probe hit (or an unbound session);
            ``ASK`` if only ``ASK`` outcomes matched; otherwise ``None``.
        """
        policy = self._policies.get(event.session_id)
        if policy is None:
            return self._verdict("DENY", "deterministic", "No security policy bound to session.")
        path = payload_path(event.payload)
        targets = event_targets(event.payload)

        if policy.self_protect and event.action not in READ_ONLY_TOOLS:
            if any(glob_matches(SELF_PROTECT_GLOBS, target) for target in targets):
                return self._verdict(
                    "DENY",
                    "deterministic",
                    "Built-in self-protection: agents may not modify .claude/, gate.yaml, "
                    "or src/gate/.",
                    SELF_PROTECT_RULE,
                )

        held = session_labels(event)
        carried = target_labels(policy, event, targets)
        ask: GateVerdict | None = None
        for rule in policy.rules:
            rule_targets: Sequence[str] = targets
            rule_carried = carried
            if rule.exclude_globs:
                rule_targets = remaining_targets(event.payload, rule.exclude_globs)
                if not rule_targets:
                    continue
                rule_carried = target_labels(policy, event, rule_targets)
            if not self._rule_matches(rule, event, path, rule_targets, held, rule_carried):
                continue
            verdict = self._rule_verdict(rule, held, rule_carried)
            if rule.decision == "DENY":
                return verdict
            ask = ask or verdict

        for probe in policy.probes:
            if probe.stdin_source != "payload" or not any_matches(
                probe.matchers, event, path, targets
            ):
                continue
            exit_code = self._probes.run(event.session_id, probe, event.payload)
            if exit_code == 0:
                continue
            outcome = probe.on_exit_nonzero if exit_code is not None else probe.on_timeout
            verdict = self._probe_verdict(probe, outcome, exit_code)
            if outcome == "DENY":
                return verdict
            ask = ask or verdict
        return ask

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Run Wave 2: consult the Blind Critic when ``needs_critic`` says so, failing closed.

        Parameters
        ----------
        event : GateEvent
            Sanitized event.

        Returns
        -------
        GateVerdict
            ``ALLOW`` for tools that skip Wave 2 or a critic approval; ``DENY`` on
            a critic rejection or any error (logged at ``WARNING`` without secrets).
            Label descriptions are redacted from the critic's reason.
        """
        if not needs_critic(event.action, session_labels(event)):
            return self._verdict(
                "ALLOW", "probabilistic", "Tool is not high-risk; Blind Critic not required."
            )

        mock = os.environ.get("GATE_CRITIC_MOCK", "").strip().lower()
        if mock == "allow":
            return self._verdict("ALLOW", "probabilistic", "Blind Critic (mock): ALLOW.")
        if mock == "deny":
            return self._verdict("DENY", "probabilistic", "Blind Critic (mock): DENY.")
        if mock:
            return self._verdict(
                "DENY", "probabilistic", "Invalid GATE_CRITIC_MOCK value; failing closed."
            )

        policy = self._policies.get(event.session_id)
        if policy is None:
            return self._verdict("DENY", "probabilistic", "No security policy bound to session.")
        try:
            reply = await asyncio.wait_for(
                self._query_critic(event, policy), timeout=self._timeout_s
            )
        except CriticHTTPError as exc:
            _LOG.warning(
                "Blind Critic HTTP error: provider=%s status=%d summary=%s; failing closed.",
                exc.provider,
                exc.status,
                exc.summary or "-",
            )
            return self._verdict(
                "DENY",
                "probabilistic",
                f"Blind Critic unavailable (HTTP {exc.status}); failing closed.",
            )
        except Exception as exc:  # fail closed on *any* critic failure
            _LOG.warning("Blind Critic failure (%s); failing closed.", type(exc).__name__)
            return self._verdict(
                "DENY",
                "probabilistic",
                f"Blind Critic unavailable ({type(exc).__name__}); failing closed.",
            )
        reason = _redact_descriptions(reply.reason.strip(), policy)
        reason = reason[:_MAX_CRITIC_REASON] or "no reason given"
        return self._verdict(reply.decision, "probabilistic", f"Blind Critic: {reason}")

    def post_action_labels(self, event: GateEvent) -> PostActionLabels:
        """Return the labels earned by a completed action (zero LLM calls).

        Dynamic taggers and ``result`` probes stamp session-scope labels and,
        for path-based actions, resource-scope labels. Probe failures apply the
        probe's labels (fail closed).

        Parameters
        ----------
        event : GateEvent
            Sanitized ``post_action`` event (``result`` holds the raw output).

        Returns
        -------
        PostActionLabels
            Session and resource labels to record in the ledger.
        """
        policy = self._policies.get(event.session_id)
        if policy is None:
            return PostActionLabels()
        path = payload_path(event.payload)
        targets = event_targets(event.payload)
        session: set[str] = set()
        resource: set[str] = set()

        def stamp(labels: Sequence[str], scopes: frozenset[str], path_ok: bool = True) -> None:
            if "session" in scopes:
                session.update(labels)
            if "resource" in scopes and path is not None and path_ok:
                resource.update(labels)

        for tagger in policy.taggers:
            if not tagger.matchers:
                continue
            if tagger.exclude_globs:
                remaining = remaining_targets(event.payload, tagger.exclude_globs)
                if remaining and any_matches(tagger.matchers, event, path, remaining):
                    path_ok = path is not None and not is_excluded(path, tagger.exclude_globs)
                    stamp(tagger.labels, tagger.scopes, path_ok)
            elif any_matches(tagger.matchers, event, path, targets):
                stamp(tagger.labels, tagger.scopes)
        for probe in policy.probes:
            if probe.stdin_source != "result" or not any_matches(
                probe.matchers, event, path, targets
            ):
                continue
            if self._probes.run(event.session_id, probe, event.result) != 0:
                stamp(probe.labels, probe.scopes)
        return PostActionLabels(session=frozenset(session), resource=frozenset(resource))

    @staticmethod
    def _rule_matches(
        rule: Rule,
        event: GateEvent,
        path: str | None,
        targets: Sequence[str],
        held: frozenset[str],
        carried: frozenset[str],
    ) -> bool:
        if rule.session_has and not rule.session_has & held:
            return False
        if rule.target_has and not rule.target_has & carried:
            return False
        return any_matches(rule.matchers, event, path, targets)

    def _rule_verdict(
        self, rule: Rule, held: frozenset[str], carried: frozenset[str]
    ) -> GateVerdict:
        parts = [f"GATE rule '{rule.id}' ({rule.decision})"]
        if rule.session_has:
            parts.append(f"session holds {', '.join(sorted(rule.session_has & held))}")
        if rule.target_has:
            parts.append(f"target carries {', '.join(sorted(rule.target_has & carried))}")
        if rule.reason:
            parts.append(rule.reason)
        elif rule.decision == "ASK":
            parts.append("requires human approval")
        else:
            parts.append("action blocked by policy")
        return self._verdict(rule.decision, "deterministic", "; ".join(parts) + ".", rule.id)

    def _probe_verdict(
        self, probe: Probe, outcome: Literal["ASK", "DENY", "TAG"], exit_code: int | None
    ) -> GateVerdict:
        decision: Decision = "ASK" if outcome == "ASK" else "DENY"
        if exit_code is None:
            reason = f"GATE probe '{probe.id}' timed out or failed to run; failing closed."
        else:
            reason = f"GATE probe '{probe.id}' flagged the payload (exit code {exit_code})."
        return self._verdict(decision, "deterministic", reason, probe.id)

    async def _query_critic(self, event: GateEvent, policy: SecurityPolicy) -> CriticReply:
        settings = providers.resolve_from_environment(self._resolve_keystore(), policy.critic_model)
        if self._api_key:
            settings = replace(settings, api_key=self._api_key)
        system_prompt = policy.critic_prompt or CRITIC_SYSTEM_PROMPT
        url, headers, body = providers.build_request(
            settings, system_prompt, _critic_user_message(event, policy)
        )
        if self._http_client is not None:
            response = await self._http_client.post(
                url, json=body, headers=headers, timeout=self._timeout_s
            )
        else:
            async with httpx.AsyncClient(timeout=self._timeout_s) as client:
                response = await client.post(url, json=body, headers=headers)
        if response.is_error:
            raise CriticHTTPError(
                settings.provider,
                response.status_code,
                _error_summary(response, settings.api_key),
            )
        return parse_critic_response(response.json(), settings.api_style)

    def _resolve_keystore(self) -> KeyStore | None:
        if self._keystore is not None:
            return self._keystore
        try:
            return credentials.default_keystore()
        except Exception:  # an unusable keyring simply means "no key": fail closed later
            return None

    def _verdict(
        self, decision: Decision, stage: Stage, reason: str, rule_id: str | None = None
    ) -> GateVerdict:
        return GateVerdict(
            gate_name=self.name,
            decision=decision,
            stage=stage,
            reason=reason,
            policy_version=self.policy_version,
            rule_id=rule_id,
        )


def _active_labels(event: GateEvent, policy: SecurityPolicy) -> list[dict[str, str]]:
    active = session_labels(event) | target_labels(policy, event, event_targets(event.payload))
    labels: list[dict[str, str]] = []
    for name in sorted(active):
        entry = {"name": name}
        description = policy.labels.get(name)
        if description:
            entry["description"] = description
        labels.append(entry)
    return labels


def _redact_descriptions(text: str, policy: SecurityPolicy) -> str:
    for name, description in policy.labels.items():
        if description:
            text = text.replace(description, f"[label:{name}]")
    return text


def _critic_user_message(event: GateEvent, policy: SecurityPolicy) -> str:
    """Serialize ONLY the tool call, metadata trace, and active labels.

    ``scoped_context`` and ``result`` are never included, and the payload is
    redacted (``SPEC.md`` §9.5).
    """
    return json.dumps(
        {
            "tool": event.action,
            "actor": event.actor,
            "payload": redact_payload(event.payload),
            "active_labels": _active_labels(event, policy),
            "provenance_trace": [
                {
                    "action": entry.action,
                    "target_summary": entry.target_summary,
                    "taint_flags": list(entry.taint_flags),
                    "resource_labels": list(entry.resource_labels),
                }
                for entry in event.provenance_trace
            ],
        },
        default=str,
        sort_keys=True,
    )
