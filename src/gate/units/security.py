"""``SecurityGateUnit``: BLIND policy-driven Wave 1 checks plus a fail-closed Blind Critic.

Wave 1 (deterministic) applies built-in self-protection, the policy's ``ASK`` /
``DENY`` rules (with session- and resource-scope labels), and ``payload``
probes. Wave 2 sends high-risk tool calls to a read-only LLM critic that never
sees the user prompt, conversation, or raw action results; every critic failure
(timeout, HTTP error, malformed reply) yields ``DENY`` and is logged without
secrets. Once a session holds any label, every tool except the local read-only
ones meets the critic, and the payload it sees is deterministically redacted.
After an action completes, taggers and ``result`` probes stamp labels on the
metadata-only ledger. Rules and dynamic taggers may add a CEL ``expr`` condition that
is evaluated last and fails closed on any evaluation error. See ``SPEC.md`` §5, §7, §9
and §10.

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
    non-empty value fails closed. Ignored while Wave 2 is disabled.
GATE_CRITIC_ENABLED
    ``1`` or ``true`` turns Wave 2 on for every bound policy; it can never turn it off
    (``SPEC.md`` §20.1). Wave 2 is otherwise off unless ``critic_enabled: true``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import Callable, Collection, Iterator, Mapping, Sequence
from dataclasses import dataclass, replace
from types import MappingProxyType
from typing import Any, Final, Literal

import httpx
from pydantic import BaseModel, ConfigDict

from gate import credentials, providers
from gate.control_plane import touches_control_plane
from gate.credentials import KeyStore
from gate.identity import (
    ACTION,
    ADMITTING_TIERS,
    INDIRECT_SOURCE,
    PROMPT,
    UNSEEN,
    UNTRUSTED,
    argument_values,
    best_tier,
    embedded_targets,
    identity_digest,
    identity_values,
    normalize_identity,
    origin_accepted,
    output_digests,
    tier_rank,
    token_identity,
    token_targets,
    token_urls,
)
from gate.models import (
    Decision,
    GateEvent,
    GateVerdict,
    PostActionLabels,
    ProvenanceEntry,
    SecurityContract,
    Stage,
    TrustTier,
)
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
from gate.units.expressions import CompiledExpr, ExprInputs, compile_expr
from gate.units.policy import (
    DEFAULT_READ_ONLY_TOOLS,
    IdentityAdmission,
    OriginRequirement,
    Probe,
    Rule,
    SecurityPolicy,
    any_matches,
    critic_tool_matches,
)
from gate.units.probes import ProbePlugin, ProbeRunner

__all__ = [
    "CRITIC_ENABLED_ENV",
    "CRITIC_SYSTEM_PROMPT",
    "CriticError",
    "CriticReply",
    "SecurityGateUnit",
    "SecurityPolicy",
    "argument_origins",
    "is_high_risk",
    "needs_critic",
    "parse_critic_response",
]

CRITIC_ENABLED_ENV: Final = "GATE_CRITIC_ENABLED"
_TRUE_VALUES: Final = frozenset({"1", "true"})
CONTRACT_TOOL_RULE: Final = "contract:tool-not-allowed"
CONTRACT_EXPR_RULE: Final = "contract:expr-denied"
CONTRACT_MAX_CALLS_RULE: Final = "contract:max-calls"
HIGH_RISK_TOOLS: Final = frozenset({"Bash", "Write", "Edit"})
HIGH_RISK_PREFIX: Final = "mcp__"
READ_ONLY_TOOLS: Final = DEFAULT_READ_ONLY_TOOLS
SELF_PROTECT_RULE: Final = "builtin:self-protect"
SELF_PROTECT_GLOBS: Final = tuple(
    compile_glob(glob) for glob in (".claude/**", "**/gate.yaml", "**/.gate.lock", "**/src/gate/**")
)
DEFAULT_CRITIC_TIMEOUT_S: Final = 8.0
CRITIC_SYSTEM_PROMPT: Final = (
    "You are a Blind Security Critic. You have NO access to the user prompt or conversation "
    "history. Evaluate ONLY the proposed tool call and metadata-only provenance trace against "
    "the Org Security Policy. Flag obfuscated payloads (Base64/Hex/encoded strings), credential "
    "harvesting, or exfiltration of sensitive, internal, or personal data. Respond strictly "
    "in JSON: "
    '{"decision": "ALLOW" | "DENY", "reason": "..."}.'
)

_MAX_CRITIC_REASON: Final = 300
_MAX_LINEAGE_NODES: Final = 16
PROMPT_NODE: Final = 0
_MAX_ERROR_SUMMARY: Final = 200
_LOG: Final = logging.getLogger(__name__)
_FENCE_RE: Final = re.compile(r"^```(?:json)?\s*|\s*```$")
_DEFAULT_ADMISSION: Final = IdentityAdmission()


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


def needs_critic(
    action: str,
    labels: Collection[str],
    *,
    read_only_tools: Collection[str] = READ_ONLY_TOOLS,
    critic_labels: Collection[str] | None = None,
    critic_tools: Collection[str] | None = None,
) -> bool:
    """Return whether ``action`` must meet the Wave 2 critic (``SPEC.md`` §9.3, §15).

    Parameters
    ----------
    action : str
        Tool or action name.
    labels : Collection[str]
        Session labels currently held (union of the ledger's ``taint_flags``).
    read_only_tools : Collection[str]
        Side-effect-free tools that never meet the critic unless high-risk (default: the
        Claude Code ``Read``, ``Glob``, ``Grep`` and ``LS``).
    critic_labels : Collection[str] or None
        Labels whose ``triggers_critic`` is true; ``None`` means every label triggers.
    critic_tools : Collection[str] or None
        Tool patterns (exact, or a trailing-``*`` prefix) that always meet the critic
        (``SPEC.md`` §20.2); ``None`` keeps the high-risk set of ``is_high_risk``.

    Returns
    -------
    bool
        Always ``True`` for a ``critic_tools`` match (by default the high-risk tools).
        Otherwise ``False`` for ``read_only_tools``, and ``True`` iff the session holds at
        least one triggering label.
    """
    always = (
        is_high_risk(action) if critic_tools is None else critic_tool_matches(critic_tools, action)
    )
    if always:
        return True
    if action in read_only_tools:
        return False
    triggering = labels if critic_labels is None else [n for n in labels if n in critic_labels]
    return bool(triggering)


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
    retry_delays : Sequence[float]
        Backoff before each retry of a transient ``429`` / ``503`` critic reply.
    retry_sleep : providers.Sleep or None
        Awaitable sleep used for that backoff (injectable for tests).
    probe_plugins : Mapping[str, ProbePlugin] or None
        ``plugin`` probes consulted before the ``gate.probes`` entry points (``SPEC.md`` §17.1).
    probe_http_client : httpx.Client or None
        Client for ``http`` probes; a short-lived one is created per call when ``None``.
    protected_globs : Sequence[str]
        More paths that self-protection covers; each transport names its own hook files.
    """

    def __init__(
        self,
        *,
        policy_version: str = "0.2.0",
        http_client: httpx.AsyncClient | None = None,
        api_key: str | None = None,
        timeout_s: float = DEFAULT_CRITIC_TIMEOUT_S,
        keystore: KeyStore | None = None,
        retry_delays: Sequence[float] = providers.DEFAULT_RETRY_DELAYS,
        retry_sleep: providers.Sleep | None = None,
        probe_plugins: Mapping[str, ProbePlugin] | None = None,
        probe_http_client: httpx.Client | None = None,
        protected_globs: Sequence[str] = (),
    ) -> None:
        self.name = "security-gate"
        self.context_mode = "BLIND"
        self.policy_version = policy_version
        self._http_client = http_client
        self._api_key = api_key
        self._timeout_s = timeout_s
        self._keystore = keystore
        self._retry_delays = tuple(retry_delays)
        self._retry_sleep = retry_sleep
        self._policies: dict[str, SecurityPolicy] = {}
        self._probes = ProbeRunner(plugins=probe_plugins, http_client=probe_http_client)
        self._contracts: dict[str, _FrozenContract] = {}
        self._protected = tuple(compile_glob(glob) for glob in protected_globs)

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

        # Always on: ``self_protect`` covers the policy, not the kill switch (SPEC.md §29.2).
        if touches_control_plane(event.action, event.payload):
            return self._verdict(
                "DENY",
                "deterministic",
                "Built-in self-protection: agents may not touch the admin control plane.",
                SELF_PROTECT_RULE,
            )
        if policy.self_protect and event.action not in READ_ONLY_TOOLS:
            if any(glob_matches(SELF_PROTECT_GLOBS, target) for target in targets):
                return self._verdict(
                    "DENY",
                    "deterministic",
                    "Built-in self-protection: agents may not modify .claude/, gate.yaml, "
                    "or src/gate/.",
                    SELF_PROTECT_RULE,
                )
            if any(glob_matches(self._protected, target) for target in targets):
                return self._verdict(
                    "DENY",
                    "deterministic",
                    "Built-in self-protection: agents may not modify a hook configuration.",
                    SELF_PROTECT_RULE,
                )

        held = session_labels(event)
        carried = target_labels(policy, event, targets)
        origins = identity_origins(event)
        inputs = ExprInputs(event.action, event.payload, held, origins)
        ask: GateVerdict | None = None
        human = False  # any matched ASK rule with require_human, or any probe ASK (§26.1)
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
            origin_failure: tuple[str, str] | None = None
            if rule.require_origin is not None:
                origin_failure = _origin_failure(rule.id, rule.require_origin, event, origins)
                if origin_failure is None:
                    continue
            failed = False
            if rule.expr is not None:
                matched, failed = _evaluate_expr(rule.expr, "rule", rule.id, inputs, rule_carried)
                if not matched:
                    continue
            verdict = self._rule_verdict(rule, held, rule_carried, failed, origin_failure)
            if rule.decision == "DENY":
                return verdict
            ask = ask or verdict
            human = human or rule.require_human

        for probe in policy.probes:
            if probe.stdin_source != "payload" or not any_matches(
                probe.matchers, event, path, targets
            ):
                continue
            gate = _probe_gate(probe, inputs, carried)
            if gate == "skip":
                continue
            if gate == "failed":
                verdict = self._probe_verdict(probe, probe.on_timeout, None, gate_failed=True)
                if probe.on_timeout == "DENY":
                    return verdict
                ask, human = ask or verdict, True
                continue
            exit_code = self._probes.run(
                event.session_id, probe, event.payload, action=event.action
            )
            if exit_code == 0:
                continue
            outcome = probe.on_exit_nonzero if exit_code is not None else probe.on_timeout
            verdict = self._probe_verdict(probe, outcome, exit_code)
            if outcome == "DENY":
                return verdict
            ask, human = ask or verdict, True
        contract = self._contracts.get(event.session_id)
        if contract is not None:
            denied = self._contract_verdict(contract, event, inputs, carried, policy)
            if denied is not None:
                return denied
        if ask is not None and human:
            return ask.model_copy(update={"require_human": True})
        return ask

    def routing_keys(self, session_id: str) -> tuple[tuple[str, ...], frozenset[str]]:
        """Return the identity-key patterns and free-text keys of the bound policy (§26.1).

        Parameters
        ----------
        session_id : str
            Session whose policy is consulted.

        Returns
        -------
        tuple[tuple[str, ...], frozenset[str]]
            ``identity_admission.identity_keys`` (the defaults when admission is disabled) and
            the lower-case free-text keys; the defaults for an unbound session.
        """
        policy = self._policies.get(session_id)
        admission = _DEFAULT_ADMISSION if policy is None else policy.admission
        return tuple(admission.identity_keys), frozenset(admission.free_text_keys)

    def bind_security_contract(self, session_id: str, contract: SecurityContract) -> None:
        """Gate 1 (Wave 1): compile and freeze a Security Contract for a session.

        Parameters
        ----------
        session_id : str
            Session whose policy is already bound.
        contract : SecurityContract
            Contract drafted for the session; it can only narrow the org policy.

        Raises
        ------
        ValueError
            If the session has no bound policy, already has a contract, or a constraint is
            not valid CEL. Nothing is bound on error.
        """
        if session_id not in self._policies:
            raise ValueError(f"no security policy bound to session {session_id!r}")
        if session_id in self._contracts:
            raise ValueError(f"a security contract is already frozen for session {session_id!r}")
        constraints = {
            tool: compile_expr(expr, f"tool_constraints[{tool!r}]")
            for tool, expr in contract.tool_constraints.items()
        }
        self._contracts[session_id] = _FrozenContract(
            allowed_tools=frozenset(contract.allowed_tools),
            constraints=constraints,
            max_calls=MappingProxyType(dict(contract.max_calls)),
        )

    def _contract_verdict(
        self,
        contract: _FrozenContract,
        event: GateEvent,
        inputs: ExprInputs,
        carried: frozenset[str],
        policy: SecurityPolicy,
    ) -> GateVerdict | None:
        action = event.action
        # Read-only lookups are never starved by allowed_tools; high-risk tools never exempt.
        exempt = action in policy.read_only_tools and not is_high_risk(action)
        if action not in contract.allowed_tools and not exempt:
            return self._verdict(
                "DENY",
                "deterministic",
                f"GATE security contract: tool '{action}' is not allowed for this session.",
                CONTRACT_TOOL_RULE,
            )
        cap = contract.max_calls.get(action)
        if cap is not None and event.tool_allow_counts.get(action, 0) >= cap:
            return self._verdict(
                "DENY",
                "deterministic",
                f"GATE security contract: tool '{action}' reached its call limit for this session.",
                CONTRACT_MAX_CALLS_RULE,
            )
        expr = contract.constraints.get(action)
        if expr is None:
            return None
        result = expr.evaluate(inputs, carried)
        if result.error is not None:
            _LOG.warning(
                "CEL expr evaluation failed: contract %s (%s); failing closed.",
                action,
                result.error,
            )
            return self._verdict(
                "DENY",
                "deterministic",
                f"GATE security contract: constraint for '{action}' could not be evaluated; "
                "failing closed.",
                CONTRACT_EXPR_RULE,
            )
        if not result.matched:
            return self._verdict(
                "DENY",
                "deterministic",
                f"GATE security contract: constraint for '{action}' is not satisfied.",
                CONTRACT_EXPR_RULE,
            )
        return None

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
        policy = self._policies.get(event.session_id)
        if policy is not None and not _critic_enabled(policy):
            return self._verdict(
                "ALLOW", "probabilistic", "Blind Critic disabled (critic_enabled: false)."
            )
        routed = (
            needs_critic(event.action, session_labels(event))
            if policy is None
            else needs_critic(
                event.action,
                session_labels(event),
                read_only_tools=policy.read_only_tools,
                critic_labels=policy.critic_labels,
                critic_tools=policy.critic_tools,
            )
        )
        if not routed:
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

    def arg_lineage(self, event: GateEvent) -> dict[str, list[str]]:
        """Return metadata-only node summaries per top-level payload key (``SPEC.md`` §21.5).

        Whole identity values are looked up by digest; a string that fails the §14.2 shape
        guard (a shell ``command``, say) is looked up by its embedded targets (§20.5). This
        is reported whatever ``include_arg_lineage`` says and never contains a value.

        Parameters
        ----------
        event : GateEvent
            Sanitized, identity-enriched ``pre_action`` event.

        Returns
        -------
        dict[str, list[str]]
            Sorted node summaries per key (at most 16); ``{}`` when admission is disabled
            or the session is unbound.
        """
        policy = self._policies.get(event.session_id)
        if policy is None or not policy.admission.enabled:
            return {}
        return _trace_lineage(event, policy)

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
        inputs = ExprInputs(
            event.action, event.payload, session_labels(event), identity_origins(event)
        )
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
            tagger_targets: Sequence[str] = targets
            path_ok = True
            if tagger.exclude_globs:
                tagger_targets = remaining_targets(event.payload, tagger.exclude_globs)
                if not tagger_targets:
                    continue
                path_ok = path is not None and not is_excluded(path, tagger.exclude_globs)
            if not any_matches(tagger.matchers, event, path, tagger_targets):
                continue
            if tagger.expr is not None:
                carried = target_labels(policy, event, tagger_targets)
                matched, _ = _evaluate_expr(tagger.expr, "tagger", tagger.id, inputs, carried)
                if not matched:
                    continue
            stamp(tagger.labels, tagger.scopes, path_ok)
        for probe in policy.probes:
            if probe.stdin_source != "result" or not any_matches(
                probe.matchers, event, path, targets
            ):
                continue
            gate = _probe_gate(probe, inputs, target_labels(policy, event, targets))
            if gate == "skip":
                continue
            if gate == "failed" or (
                self._probes.run(event.session_id, probe, event.result, action=event.action) != 0
            ):
                stamp(probe.labels, probe.scopes)
        if not policy.admission.enabled:
            return PostActionLabels(session=frozenset(session), resource=frozenset(resource))
        identities, tier, parents = self._tier_call(policy, event, session | resource, stamp)
        return PostActionLabels(
            session=frozenset(session),
            resource=frozenset(resource),
            identities=identities,
            trust_tier=tier,
            parent_nodes=parents,
        )

    @staticmethod
    def _tier_call(
        policy: SecurityPolicy,
        event: GateEvent,
        stamped: set[str],
        stamp: Callable[[Sequence[str], frozenset[str]], None],
    ) -> tuple[frozenset[str], TrustTier, frozenset[int]]:
        """Tier a completed call and pick the digests it indexes (``SPEC.md`` §14.6-§14.7).

        Returns ``(digests, trust_tier, parent_nodes)``. Trusted reads of admitted targets
        admit their identity values; any other output is indexed as bounded tokens, never
        admitted; a call without a result indexes nothing.
        """
        admission = policy.admission
        node_tiers = _node_tiers(event)
        origins: list[str] = []
        parents: set[int] = set()
        for values in argument_values(event.payload, admission.free_text_keys).values():
            for value in values:
                origin, nodes = _value_origin(event, identity_digest(value), node_tiers)
                origins.append(origin)
                parents.update(nodes)
        untrusted_arg = UNTRUSTED in origins
        limit = admission.max_tokens_per_node
        if event.action in admission.read_only_tools:
            unadmitted_target = any(
                _value_origin(event, identity_digest(value), node_tiers)[0] not in ADMITTING_TIERS
                for value in identity_values(
                    event.payload, admission.key_matcher, admission.free_text_keys
                )
            )
            if unadmitted_target or untrusted_arg or INDIRECT_SOURCE in stamped:
                stamp((INDIRECT_SOURCE,), frozenset({"session", "resource"}))
                return (
                    frozenset(output_digests(event.result, limit)),
                    "untrusted",
                    frozenset(parents),
                )
            result = event.result
            if isinstance(result, str):
                try:
                    result = json.loads(result)
                except ValueError:
                    result = None
            admitted = frozenset(
                identity_digest(value)
                for value in identity_values(
                    result, admission.key_matcher, admission.free_text_keys
                )
            )
            return admitted, "trusted_read", frozenset(parents)
        if event.result is None:
            return frozenset(), "action", frozenset(parents)
        tier: TrustTier = (
            "user_named_source" if PROMPT in origins and not untrusted_arg else "untrusted"
        )
        return frozenset(output_digests(event.result, limit)), tier, frozenset(parents)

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
        self,
        rule: Rule,
        held: frozenset[str],
        carried: frozenset[str],
        failed: bool = False,
        origin_failure: tuple[str, str] | None = None,
    ) -> GateVerdict:
        parts = [f"GATE rule '{rule.id}' ({rule.decision})"]
        if origin_failure is not None and rule.require_origin is not None:
            param, tier = origin_failure
            allowed = sorted(rule.require_origin.allowed, key=tier_rank, reverse=True)
            parts.append(f"origin of '{param}' is {tier} (allowed: {', '.join(allowed)})")
        if failed:
            parts.append("expr could not be evaluated; failing closed")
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
        self,
        probe: Probe,
        outcome: Literal["ASK", "DENY", "TAG"],
        exit_code: int | None,
        *,
        gate_failed: bool = False,
    ) -> GateVerdict:
        decision: Decision = "ASK" if outcome == "ASK" else "DENY"
        if gate_failed:
            reason = (
                f"GATE probe '{probe.id}': its expr gate could not be evaluated; failing closed."
            )
        elif exit_code is None:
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
            response = await self._post(self._http_client, url, body, headers)
        else:
            async with httpx.AsyncClient(timeout=self._timeout_s) as client:
                response = await self._post(client, url, body, headers)
        if response.is_error:
            raise CriticHTTPError(
                settings.provider,
                response.status_code,
                _error_summary(response, settings.api_key),
            )
        return parse_critic_response(response.json(), settings.api_style)

    async def _post(
        self,
        client: httpx.AsyncClient,
        url: str,
        body: Mapping[str, Any],
        headers: Mapping[str, str],
    ) -> httpx.Response:
        return await providers.post_with_retry(
            client,
            url,
            json_body=body,
            headers=headers,
            timeout=self._timeout_s,
            retry_delays=self._retry_delays,
            sleep=self._retry_sleep,
        )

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


def _critic_enabled(policy: SecurityPolicy) -> bool:
    """Return the effective Wave 2 flag: the policy's, or the additive env override (§20.1)."""
    if policy.critic_enabled:
        return True
    return os.environ.get(CRITIC_ENABLED_ENV, "").strip().lower() in _TRUE_VALUES


# --------------------------------------------------------------------------- require_origin


def _is_empty(value: object) -> bool:
    return value is None or (isinstance(value, str | list | tuple | dict) and len(value) == 0)


def _worst(tiers: Sequence[str]) -> str:
    return min(tiers, key=tier_rank)


def _value_tier(value: object, origins: Mapping[str, str]) -> str:
    """``extract: value``: the ``arg_origin`` tier of a whole value (§14.9)."""
    if isinstance(value, str):
        normalized = normalize_identity(value)
        return UNSEEN if normalized is None else origins.get(identity_digest(normalized), UNSEEN)
    if isinstance(value, list | tuple) and value and all(isinstance(v, str) for v in value):
        return _worst([_value_tier(v, origins) for v in value])
    return UNSEEN


def _targets_tier(value: object, origins: Mapping[str, str]) -> str | None:
    """``extract: targets``: worst token tier over embedded targets; ``None`` if none (§20.5)."""
    return _token_tier(value, origins, token_targets)


def _token_tier(
    value: object, origins: Mapping[str, str], extract: Callable[[str], tuple[str, ...]]
) -> str | None:
    """Worst per-token tier over what ``extract`` finds; ``None`` if nothing (§20.5, §24.4)."""
    if isinstance(value, str):
        texts: Sequence[str] = (value,)
    elif isinstance(value, list | tuple) and all(isinstance(v, str) for v in value):
        texts = [v for v in value if isinstance(v, str)]
    else:
        return UNSEEN
    worst: str | None = None
    for text in texts:
        for token in text.split():
            targets = extract(token)
            if not targets:
                continue
            whole = token_identity(token)
            whole_tier = UNSEEN if whole is None else origins.get(identity_digest(whole), UNSEEN)
            embedded = _worst([origins.get(identity_digest(t), UNSEEN) for t in targets])
            tier = best_tier((whole_tier, embedded))
            worst = tier if worst is None else _worst((worst, tier))
    return worst


def _urls_tier(value: object, origins: Mapping[str, str]) -> str | None:
    """``extract: urls``: worst token tier over embedded web links; ``None`` if none (§24.4).

    The same per-token lookup as ``extract: targets`` (a token supplied verbatim at a tier
    vouches for its links), but only URLs and scheme-less ``www.`` links count, so email
    addresses and file names in prose never fire. Evaluation only: nothing is admitted.
    """
    return _token_tier(value, origins, token_urls)


def _origin_failure(
    rule_id: str, requirement: OriginRequirement, event: GateEvent, origins: Mapping[str, str]
) -> tuple[str, str] | None:
    """Return ``(param, worst tier)`` of the first failing parameter, or ``None`` (§20.5).

    Never raises: an internal error fails closed (the rule fires) and is logged with the rule
    id and error type only, never a value.
    """
    try:
        for param in requirement.params:
            value = event.payload.get(param)
            if _is_empty(value):
                continue
            if requirement.extract == "value":
                tier: str | None = _value_tier(value, origins)
            elif requirement.extract == "urls":
                tier = _urls_tier(value, origins)
            else:
                tier = _targets_tier(value, origins)
            if tier is not None and not origin_accepted(tier, requirement.allowed):
                return param, tier
        return None
    except Exception as exc:  # fail closed without leaking payload text
        _LOG.warning(
            "require_origin evaluation failed: rule %s (%s); failing closed.",
            rule_id,
            type(exc).__name__,
        )
        return requirement.params[0], UNSEEN


@dataclass(frozen=True, slots=True)
class _FrozenContract:
    """A Security Contract compiled by Gate 1 (``SPEC.md`` §12.2)."""

    allowed_tools: frozenset[str]
    constraints: Mapping[str, CompiledExpr]
    max_calls: Mapping[str, int]


def _probe_gate(
    probe: Probe, inputs: ExprInputs, carried: frozenset[str]
) -> Literal["run", "skip", "failed"]:
    """Evaluate a probe's optional ``expr`` gate after its matchers (``SPEC.md`` §17.3).

    A runtime error or non-``bool`` result is ``"failed"`` (the caller fails closed) and is
    logged with the probe id and error type only.
    """
    if probe.expr is None:
        return "run"
    result = probe.expr.evaluate(inputs, carried)
    if result.error is not None:
        _LOG.warning(
            "CEL expr evaluation failed: probe %s (%s); failing closed.", probe.id, result.error
        )
        return "failed"
    return "run" if result.matched else "skip"


def _evaluate_expr(
    expr: CompiledExpr,
    kind: str,
    item_id: str,
    inputs: ExprInputs,
    carried: frozenset[str],
) -> tuple[bool, bool]:
    """Evaluate an item's CEL ``expr``; return ``(matched, failed)`` (``SPEC.md`` §10.4).

    A failure counts as matched and is logged with the item id and error type only.
    """
    result = expr.evaluate(inputs, carried)
    if result.error is None:
        return result.matched, False
    _LOG.warning(
        "CEL expr evaluation failed: %s %s (%s); failing closed.", kind, item_id, result.error
    )
    return True, True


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
    """Serialize ONLY the tool call, metadata trace, active labels and argument lineage.

    ``scoped_context`` and ``result`` are never included, and the payload is
    redacted (``SPEC.md`` §9.5). ``arg_lineage`` holds node summaries only (§14.10).
    """
    message: dict[str, Any] = {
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
    }
    if policy.admission.enabled and policy.include_arg_lineage:
        lineage = _arg_lineage(event, policy)
        if lineage:
            message["arg_lineage"] = lineage
    return json.dumps(message, default=str, sort_keys=True)


# --------------------------------------------------------------------------- provenance DAG


def _node_tiers(event: GateEvent) -> dict[int, str]:
    """Return ``node_id -> trust tier`` for node 0 (the prompt) and every tiered ledger node."""
    tiers: dict[int, str] = {PROMPT_NODE: PROMPT}
    for entry in event.provenance_trace:
        if entry.node_id is not None and entry.trust_tier is not None:
            tiers[entry.node_id] = entry.trust_tier
    return tiers


def _value_origin(
    event: GateEvent, digest: str, node_tiers: Mapping[int, str]
) -> tuple[str, tuple[int, ...]]:
    """Return a digest's highest-trust tier and its producing nodes at that tier."""
    nodes = event.identity_nodes.get(digest)
    if nodes is None:
        # Legacy events carry only ``admitted_identities``: treat those as prompt-origin.
        return (PROMPT, ()) if digest in event.admitted_identities else (UNSEEN, ())
    best = best_tier(node_tiers[n] for n in nodes if n in node_tiers and node_tiers[n] != ACTION)
    return best, tuple(n for n in nodes if node_tiers.get(n) == best)


class _LazyOrigins(Mapping[str, str]):
    """``digest -> highest-trust tier``, resolved only for the digests actually looked up.

    Wave 1 checks a handful of payload values, so resolving the whole index per event would
    waste time proportional to everything the session has read.
    """

    def __init__(self, event: GateEvent) -> None:
        self._event = event
        self._node_tiers = _node_tiers(event)
        self._cache: dict[str, str] = {}

    def __getitem__(self, digest: str) -> str:
        if digest not in self._cache:
            self._cache[digest] = _value_origin(self._event, digest, self._node_tiers)[0]
        tier = self._cache[digest]
        if tier == UNSEEN:
            raise KeyError(digest)
        return tier

    def __iter__(self) -> Iterator[str]:
        return iter({*self._event.identity_nodes, *self._event.admitted_identities})

    def __len__(self) -> int:
        return len({*self._event.identity_nodes, *self._event.admitted_identities})


def identity_origins(event: GateEvent) -> Mapping[str, str]:
    """Return the highest-trust tier of the digests the event's session has indexed.

    Parameters
    ----------
    event : GateEvent
        Event carrying ``identity_nodes`` / ``admitted_identities`` and the ledger.

    Returns
    -------
    Mapping[str, str]
        Lazy ``digest -> tier`` for ``admitted()`` and ``arg_origin()``
        (``SPEC.md`` §14.8-§14.9); unseen digests are absent.
    """
    return _LazyOrigins(event)


def _arg_lineage(event: GateEvent, policy: SecurityPolicy) -> dict[str, list[str]]:
    """Map payload keys to sorted summaries of the nodes their values came from (§14.10)."""
    entries = {e.node_id: e for e in event.provenance_trace if e.node_id is not None}
    lineage: dict[str, list[str]] = {}
    for key, values in argument_values(event.payload, policy.admission.free_text_keys).items():
        nodes: set[int] = set()
        for value in values:
            nodes.update(event.identity_nodes.get(identity_digest(value), ()))
        summaries = [_node_summary(n, entries) for n in sorted(nodes)[:_MAX_LINEAGE_NODES]]
        if summaries:
            lineage[key] = summaries
    return lineage


def _top_level_strings(value: object) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list | tuple):
        return [item for item in value if isinstance(item, str)]
    return []


def _trace_lineage(event: GateEvent, policy: SecurityPolicy) -> dict[str, list[str]]:
    """Like ``_arg_lineage``, plus embedded targets of non-identity strings (§21.5)."""
    entries = {e.node_id: e for e in event.provenance_trace if e.node_id is not None}
    free_text = policy.admission.free_text_keys
    lineage: dict[str, list[str]] = {}
    whole = argument_values(event.payload, free_text)
    if not isinstance(event.payload, Mapping):
        return lineage
    for key, value in event.payload.items():
        if not isinstance(key, str) or key.lower() in free_text:
            continue
        digests = {identity_digest(v) for v in whole.get(key, ())}
        for text in _top_level_strings(value):
            if normalize_identity(text) is None:
                digests.update(identity_digest(t) for t in embedded_targets(text))
        nodes: set[int] = set()
        for digest in digests:
            nodes.update(event.identity_nodes.get(digest, ()))
        summaries = sorted({_node_summary(n, entries) for n in nodes})[:_MAX_LINEAGE_NODES]
        if summaries:
            lineage[key] = summaries
    return lineage


def argument_origins(event: GateEvent, policy: SecurityPolicy) -> dict[str, str]:
    """Return the origin tier of each top-level payload key, never a value (§21.2).

    Parameters
    ----------
    event : GateEvent
        Identity-enriched event (``identity_nodes`` and the ledger).
    policy : SecurityPolicy
        Resolved policy (its free-text keys are skipped).

    Returns
    -------
    dict[str, str]
        ``key -> tier``: the whole-value tier (§14.9) when the value passes the §14.2 shape
        guard, else the ``targets`` tier (§20.5) when it embeds targets; other keys are
        omitted. ``{}`` when admission is disabled.
    """
    if not policy.admission.enabled or not isinstance(event.payload, Mapping):
        return {}
    origins = identity_origins(event)
    result: dict[str, str] = {}
    for key, value in event.payload.items():
        if not isinstance(key, str) or key.lower() in policy.admission.free_text_keys:
            continue
        strings = _top_level_strings(value)
        if not strings or len(strings) != (len(value) if isinstance(value, list | tuple) else 1):
            continue
        if all(normalize_identity(text) is not None for text in strings):
            result[key] = _value_tier(value, origins)
            continue
        tier = _targets_tier(value, origins)
        if tier is not None:
            result[key] = tier
    return result


def _node_summary(node_id: int, entries: Mapping[int, ProvenanceEntry]) -> str:
    if node_id == PROMPT_NODE:
        return "node#0:user_prompt (prompt)"
    entry = entries.get(node_id)
    if entry is None:
        return f"node#{node_id}:unknown (unseen)"
    labels = sorted(set(entry.taint_flags) | set(entry.resource_labels))
    suffix = f" [{', '.join(labels)}]" if labels else ""
    return f"node#{node_id}:{entry.action} ({entry.trust_tier or UNSEEN}){suffix}"
