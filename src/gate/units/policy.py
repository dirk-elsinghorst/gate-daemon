"""Validated ``security_unit`` policy: labels, taggers, rules, and probes.

See ``SPEC.md`` §7.2-§7.6, §8.1-§8.2 (v0.2.1 exclusions and reserved preset
ids), §10 (v0.2.3 CEL ``expr`` conditions, compiled here at bind time) and §17 (v0.3.0
probe transports, their SSRF guard, and probe ``expr`` gates).
Parsing is strict: unknown keys, removed v0.1 keys, undeclared labels,
reserved ``gate.`` ids, duplicate ids, and invalid expressions all raise
``ValueError`` so that a malformed policy fails loudly instead of silently
weakening enforcement.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, Final, Literal, TypeVar
from urllib.parse import urlsplit

from gate.identity import (
    DEFAULT_IDENTITY_KEYS,
    FREE_TEXT_KEYS,
    INDIRECT_SOURCE,
    INDIRECT_SOURCE_DESCRIPTION,
    PROMPT,
    TRUSTED_READ,
    USER_NAMED_SOURCE,
    KeyMatcher,
    compile_key_patterns,
)
from gate.models import GateEvent
from gate.presets import RESERVED_ID_PREFIX, preset_item
from gate.targets import compile_glob, glob_matches
from gate.units.expressions import CompiledExpr, compile_expr

RuleDecision = Literal["ASK", "DENY"]
ProbeAction = Literal["ASK", "DENY", "TAG"]
StdinSource = Literal["result", "payload"]
ProbeType = Literal["subprocess", "plugin", "http"]
OriginExtract = Literal["value", "targets", "urls"]
Scope = Literal["session", "resource"]
_T = TypeVar("_T")

MAX_DESCRIPTION: Final = 500
LEGACY_KEYS: Final = ("denied_tools", "sensitive_read_patterns", "external_egress_tools")

_LABEL_RE: Final = re.compile(r"[A-Z][A-Z0-9_]{0,63}")
_ID_RE: Final = re.compile(r"[a-z0-9][a-z0-9_.-]*")
_SECTION_KEYS: Final = frozenset(
    {
        "context_mode",
        "critic_model",
        "critic_prompt",
        "self_protect",
        "labels",
        "taggers",
        "rules",
        "probes",
        "identity_admission",
        "read_only_tools",
        "include_arg_lineage",
        "critic_enabled",
        "critic_tools",
    }
)
_ADMISSION_KEYS: Final = frozenset(
    {"enabled", "read_only_tools", "identity_keys", "free_text_keys", "max_tokens_per_node"}
)
DEFAULT_MAX_TOKENS_PER_NODE: Final = 512
MAX_TOKENS_PER_NODE_LIMIT: Final = 4096
_LABEL_KEYS: Final = frozenset({"description", "triggers_critic"})
#: Fallback read-only tools when a policy sets no ``read_only_tools`` (``SPEC.md`` §15.1).
DEFAULT_READ_ONLY_TOOLS: Final = frozenset({"Read", "Grep", "Glob", "LS"})
#: Tools that meet the Blind Critic when Wave 2 is enabled and ``critic_tools`` is unset (§20.2).
DEFAULT_CRITIC_TOOLS: Final[tuple[str, ...]] = ("Bash", "Write", "Edit")
#: Tiers a ``require_origin`` block may allow (``SPEC.md`` §20.5).
ORIGIN_TIERS: Final = frozenset({PROMPT, TRUSTED_READ, USER_NAMED_SOURCE})
_ORIGIN_KEYS: Final = frozenset({"params", "allowed", "extract"})
_ORIGIN_EXTRACTS: Final[tuple[OriginExtract, ...]] = ("value", "targets", "urls")
_MATCHER_KEYS: Final = frozenset({"tool", "path_regex", "cmd_regex", "target_glob"})
_TAGGER_KEYS: Final = frozenset(
    {"id", "labels", "scope", "match", "resource_glob", "exclude_target_glob", "expr"}
)
_RULE_KEYS: Final = frozenset(
    {
        "id",
        "decision",
        "match",
        "session_has",
        "target_has",
        "reason",
        "exclude_target_glob",
        "expr",
        "require_origin",
    }
)
_PROBE_KEYS: Final = frozenset(
    {
        "id",
        "match",
        "argv",
        "stdin_source",
        "timeout_ms",
        "on_exit_nonzero",
        "on_timeout",
        "labels",
        "scope",
        "type",
        "plugin",
        "url",
        "headers",
        "allow_loopback",
        "expr",
    }
)
_PROBE_TYPES: Final[tuple[ProbeType, ...]] = ("subprocess", "plugin", "http")
#: Keys owned by one transport (``SPEC.md`` §17.1); every other transport rejects them.
_TRANSPORT_KEYS: Final[Mapping[ProbeType, frozenset[str]]] = {
    "subprocess": frozenset({"argv"}),
    "plugin": frozenset({"plugin"}),
    "http": frozenset({"url", "headers", "allow_loopback"}),
}
_METADATA_HOSTS: Final = frozenset({"metadata.google.internal"})
_AMBIGUOUS_NUMERIC_HOST: Final = re.compile(r"[0-9.]+|0x[0-9a-f.x]*", re.IGNORECASE)
_HEADER_NAME_RE: Final = re.compile(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+")
_SCOPES: Final = frozenset({"session", "resource"})


# --------------------------------------------------------------------------- compiled model


@dataclass(frozen=True, slots=True)
class Matcher:
    """One alternative of a ``match`` list.

    Attributes
    ----------
    tool : re.Pattern[str]
        Pattern that must fully match the action name.
    path_regex : re.Pattern[str] or None
        Pattern searched in the payload path.
    cmd_regex : re.Pattern[str] or None
        Pattern searched in ``payload["command"]``.
    target_globs : tuple[re.Pattern[str], ...]
        Globs of which one must match one event target (if any are given).
    """

    tool: re.Pattern[str]
    path_regex: re.Pattern[str] | None = None
    cmd_regex: re.Pattern[str] | None = None
    target_globs: tuple[re.Pattern[str], ...] = ()

    def matches(self, event: GateEvent, path: str | None, targets: Sequence[str]) -> bool:
        """Return whether ``event`` satisfies every constraint of this matcher.

        Parameters
        ----------
        event : GateEvent
            Event to test.
        path : str or None
            The event's raw payload path.
        targets : Sequence[str]
            The event's normalized targets.

        Returns
        -------
        bool
            ``True`` if all configured constraints hold.
        """
        if self.tool.fullmatch(event.action) is None:
            return False
        if self.path_regex is not None and (path is None or not self.path_regex.search(path)):
            return False
        if self.cmd_regex is not None:
            command = event.payload.get("command")
            if not isinstance(command, str) or self.cmd_regex.search(command) is None:
                return False
        if self.target_globs and not any(glob_matches(self.target_globs, t) for t in targets):
            return False
        return True


def any_matches(
    matchers: Iterable[Matcher], event: GateEvent, path: str | None, targets: Sequence[str]
) -> bool:
    """Return whether any matcher accepts ``event``.

    Parameters
    ----------
    matchers : Iterable[Matcher]
        Alternatives of a ``match`` list.
    event : GateEvent
        Event to test.
    path : str or None
        The event's raw payload path.
    targets : Sequence[str]
        The event's normalized targets.

    Returns
    -------
    bool
        ``True`` if at least one matcher matches.
    """
    return any(m.matches(event, path, targets) for m in matchers)


@dataclass(frozen=True, slots=True)
class Tagger:
    """Label stamping rule (dynamic ``match`` or static ``resource_glob``).

    Attributes
    ----------
    id : str
        Tagger id.
    labels : tuple[str, ...]
        Labels applied.
    scopes : frozenset[str]
        ``session`` and/or ``resource``.
    matchers : tuple[Matcher, ...]
        Post-action matchers (dynamic tagger); empty for static taggers.
    resource_globs : tuple[re.Pattern[str], ...]
        Static resource globs; empty for dynamic taggers.
    exclude_globs : tuple[re.Pattern[str], ...]
        Anchored ``exclude_target_glob`` patterns (v0.2.1); empty if none.
    expr : CompiledExpr or None
        Optional CEL condition (v0.2.3, dynamic taggers only).
    """

    id: str
    labels: tuple[str, ...]
    scopes: frozenset[str]
    matchers: tuple[Matcher, ...] = ()
    resource_globs: tuple[re.Pattern[str], ...] = ()
    exclude_globs: tuple[re.Pattern[str], ...] = ()
    expr: CompiledExpr | None = None


@dataclass(frozen=True, slots=True)
class OriginRequirement:
    """Declarative parameter-origin condition of a rule (``require_origin``, ``SPEC.md`` §20.5).

    Attributes
    ----------
    params : tuple[str, ...]
        Top-level payload keys whose origin is checked.
    allowed : frozenset[str]
        Tiers that pass (a subset of ``prompt``, ``trusted_read``, ``user_named_source``).
    extract : OriginExtract
        ``value`` checks each value whole; ``targets`` checks only embedded URLs and emails;
        ``urls`` checks only embedded web links, scheme-less ``www.`` links included (§24.4).
    """

    params: tuple[str, ...]
    allowed: frozenset[str]
    extract: OriginExtract = "value"


@dataclass(frozen=True, slots=True)
class Rule:
    """Wave 1 masking rule.

    Attributes
    ----------
    id : str
        Rule id.
    decision : RuleDecision
        ``ASK`` or ``DENY``.
    matchers : tuple[Matcher, ...]
        Alternatives of which one must match.
    session_has : frozenset[str]
        If non-empty, the session must hold one of these labels.
    target_has : frozenset[str]
        If non-empty, some target must carry one of these labels.
    reason : str or None
        Optional author-provided explanation.
    exclude_globs : tuple[re.Pattern[str], ...]
        Anchored ``exclude_target_glob`` patterns (v0.2.1); empty if none.
    expr : CompiledExpr or None
        Optional CEL condition evaluated after every other condition (v0.2.3).
    require_origin : OriginRequirement or None
        Optional parameter-origin condition, evaluated before ``expr`` (v0.3.1).
    """

    id: str
    decision: RuleDecision
    matchers: tuple[Matcher, ...]
    session_has: frozenset[str] = frozenset()
    target_has: frozenset[str] = frozenset()
    reason: str | None = None
    exclude_globs: tuple[re.Pattern[str], ...] = ()
    expr: CompiledExpr | None = None
    require_origin: OriginRequirement | None = None


@dataclass(frozen=True, slots=True)
class Probe:
    """Deterministic read-only check (Policy Information Point, ``SPEC.md`` §7.6, §17).

    Attributes
    ----------
    id : str
        Probe id (also the cache namespace).
    matchers : tuple[Matcher, ...]
        Alternatives selecting the events the probe inspects.
    argv : tuple[str, ...]
        Static command line, executed with ``shell=False`` (``subprocess`` only, else empty).
    stdin_source : StdinSource
        ``payload`` (Wave 1) or ``result`` (post-action tagging).
    timeout_ms : int
        Hard deadline for the subprocess.
    on_exit_nonzero : ProbeAction
        Outcome when the probe exits non-zero.
    on_timeout : ProbeAction
        Outcome on timeout, OS error, or any other failure.
    labels : tuple[str, ...]
        Labels applied by ``TAG`` (``result`` probes).
    scopes : frozenset[str]
        Scopes for ``TAG`` (``result`` probes).
    type : ProbeType
        Transport: ``subprocess`` (default), ``plugin`` or ``http``.
    plugin : str or None
        Entry-point name in the ``gate.probes`` group (``plugin`` only).
    url : str or None
        Fixed, SSRF-checked PIP endpoint (``http`` only).
    headers : tuple[tuple[str, str], ...]
        Request headers as ``(name, value)`` pairs (``http`` only; never logged).
    allow_loopback : bool
        Whether a loopback ``url`` host is allowed (``http`` only).
    expr : CompiledExpr or None
        Optional gate evaluated after the matchers and before the transport.
    """

    id: str
    matchers: tuple[Matcher, ...]
    argv: tuple[str, ...]
    stdin_source: StdinSource
    timeout_ms: int
    on_exit_nonzero: ProbeAction
    on_timeout: ProbeAction
    labels: tuple[str, ...] = ()
    scopes: frozenset[str] = frozenset()
    type: ProbeType = "subprocess"
    plugin: str | None = None
    url: str | None = None
    headers: tuple[tuple[str, str], ...] = ()
    allow_loopback: bool = False
    expr: CompiledExpr | None = None


@dataclass(frozen=True, slots=True)
class IdentityAdmission:
    """Egress-floor configuration (``security_unit.identity_admission``, ``SPEC.md`` §14.1).

    Attributes
    ----------
    enabled : bool
        Whether identities are admitted and ``INDIRECT_SOURCE`` is stamped.
    read_only_tools : frozenset[str]
        Exact names of tools whose results are authoritative records.
    identity_keys : tuple[str, ...]
        Key-name patterns whose values are identities.
    key_matcher : KeyMatcher
        Compiled, case-insensitive matcher for ``identity_keys``.
    free_text_keys : frozenset[str]
        Lower-case keys whose subtrees are never identities: the built-in set plus any
        configured extras (``SPEC.md`` §14.11).
    max_tokens_per_node : int
        Cap on digests indexed per untrusted / user-named output (``SPEC.md`` §14.7).
    """

    enabled: bool = False
    read_only_tools: frozenset[str] = frozenset()
    identity_keys: tuple[str, ...] = DEFAULT_IDENTITY_KEYS
    key_matcher: KeyMatcher = field(
        default=compile_key_patterns(DEFAULT_IDENTITY_KEYS), compare=False, repr=False
    )
    free_text_keys: frozenset[str] = FREE_TEXT_KEYS
    max_tokens_per_node: int = DEFAULT_MAX_TOKENS_PER_NODE


@dataclass(frozen=True, slots=True)
class SecurityPolicy:
    """Validated ``security_unit`` policy bound to a session.

    Attributes
    ----------
    critic_model : str or None
        Blind Critic model named by the policy, or ``None`` to use the provider's
        configured/default model (``SPEC.md`` §8.4).
    self_protect : bool
        Whether built-in self-protection is active.
    labels : Mapping[str, str | None]
        Declared labels and their optional descriptions.
    taggers : tuple[Tagger, ...]
        Label stamping rules.
    rules : tuple[Rule, ...]
        Wave 1 masking rules, in file order.
    probes : tuple[Probe, ...]
        Deterministic probes, in file order.
    critic_prompt : str or None
        Policy-supplied Blind Critic system prompt that replaces the built-in one, or
        ``None`` (``SPEC.md`` §9.6).
    admission : IdentityAdmission
        Egress-floor configuration (``SPEC.md`` §14); disabled by default.
    read_only_tools : frozenset[str]
        Side-effect-free tools that skip Wave 2 in a tainted session (``SPEC.md`` §15.1).
    quiet_labels : frozenset[str]
        Labels declared with ``triggers_critic: false`` (``SPEC.md`` §15.2).
    include_arg_lineage : bool
        Whether the Wave 2 critic input carries ``arg_lineage`` (``SPEC.md`` §14.10).
    critic_enabled : bool
        Whether Wave 2 (the Blind Critic) runs; ``False`` by default (``SPEC.md`` §20.1).
    critic_tools : tuple[str, ...]
        Tool patterns (exact, or a trailing-``*`` prefix) that always meet the critic when
        Wave 2 is enabled (``SPEC.md`` §20.2).
    """

    critic_model: str | None
    self_protect: bool
    labels: Mapping[str, str | None]
    taggers: tuple[Tagger, ...]
    rules: tuple[Rule, ...]
    probes: tuple[Probe, ...]
    critic_prompt: str | None = None
    admission: IdentityAdmission = IdentityAdmission()
    read_only_tools: frozenset[str] = DEFAULT_READ_ONLY_TOOLS
    include_arg_lineage: bool = True
    quiet_labels: frozenset[str] = frozenset()
    critic_enabled: bool = False
    critic_tools: tuple[str, ...] = DEFAULT_CRITIC_TOOLS

    @property
    def critic_labels(self) -> frozenset[str]:
        """Declared labels whose ``triggers_critic`` is true (they route tools to Wave 2)."""
        return frozenset(self.labels) - self.quiet_labels

    @classmethod
    def from_config(cls, config: Mapping[str, Any]) -> SecurityPolicy:
        """Validate and compile a ``security_unit`` configuration mapping.

        Parameters
        ----------
        config : Mapping[str, Any]
            The ``security_unit`` section of ``gate.yaml``.

        Returns
        -------
        SecurityPolicy
            The compiled policy.

        Raises
        ------
        ValueError
            If any field is missing, mistyped, unknown, or inconsistent.
        """
        return _Parser().parse(config)


# --------------------------------------------------------------------------- parsing


def _compile_regex(pattern: Any, where: str) -> re.Pattern[str]:
    if not isinstance(pattern, str) or not pattern:
        raise ValueError(f"{where} must be a non-empty regex string")
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"{where} is not a valid regex: {exc}") from exc


def _probe_type(raw: Any, where: str) -> ProbeType:
    for probe_type in _PROBE_TYPES:
        if raw == probe_type:
            return probe_type
    raise ValueError(f"{where} must be one of {list(_PROBE_TYPES)}")


def _probe_argv(raw: Any, where: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ValueError(f"{where}.argv must be a non-empty list of strings (no shell)")
    if not all(isinstance(arg, str) for arg in raw) or not raw[0]:
        raise ValueError(f"{where}.argv must contain only strings")
    return tuple(raw)


def _probe_headers(raw: Any, where: str) -> tuple[tuple[str, str], ...]:
    """Validate ``headers``; error messages name header keys at most, never values."""
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where} must be a mapping of strings")
    headers: list[tuple[str, str]] = []
    for name, value in raw.items():
        if not isinstance(name, str) or not _HEADER_NAME_RE.fullmatch(name):
            raise ValueError(f"{where} has an invalid header name")
        if not isinstance(value, str) or any(ch in value for ch in "\r\n\0"):
            raise ValueError(f"{where}[{name!r}] must be a single-line string")
        headers.append((name, value))
    return tuple(headers)


def _probe_url(raw: Any, where: str, allow_loopback: bool) -> str:
    """Validate a fixed ``http`` probe URL and apply the SSRF guard (``SPEC.md`` §17.1)."""
    if not isinstance(raw, str) or not raw:
        raise ValueError(f"{where} is required for an http probe")
    if "{" in raw or "}" in raw:
        raise ValueError(f"{where} must be a fixed URL (no templates or interpolation)")
    try:
        parts = urlsplit(raw)
        host = parts.hostname
        _ = parts.port  # raises ValueError on an invalid port
    except ValueError:
        raise ValueError(f"{where} is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host:
        raise ValueError(f"{where} must be an http:// or https:// URL with a host")
    if parts.username is not None or parts.password is not None:
        raise ValueError(f"{where} must not carry credentials (use headers)")
    risk = _host_risk(host.rstrip(".").lower())
    if risk == "blocked":
        raise ValueError(
            f"{where}: link-local, metadata, unspecified or ambiguous hosts are never allowed"
        )
    if risk == "loopback" and not allow_loopback:
        raise ValueError(f"{where}: loopback hosts need allow_loopback: true")
    return raw


def _host_risk(host: str) -> Literal["ok", "loopback", "blocked"]:
    """Classify a literal URL host for the SSRF guard (no DNS resolution)."""
    if host in _METADATA_HOSTS:
        return "blocked"
    if host == "localhost" or host.endswith(".localhost"):
        return "loopback"
    try:
        address: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(host)
    except ValueError:
        return "blocked" if _AMBIGUOUS_NUMERIC_HOST.fullmatch(host) else "ok"
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        address = address.ipv4_mapped
    if address.is_link_local or address.is_unspecified:
        return "blocked"
    if address.is_loopback:
        return "loopback"
    return "ok"


def _mapping(raw: Any, where: str, allowed: frozenset[str]) -> Mapping[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError(f"{where} must be a mapping")
    unknown = set(raw) - allowed
    if unknown:
        raise ValueError(f"{where} has unknown keys: {sorted(map(str, unknown))}")
    return raw


def _list(raw: Any, where: str, *, non_empty: bool = False) -> list[Any]:
    if not isinstance(raw, list):
        raise ValueError(f"{where} must be a list")
    if non_empty and not raw:
        raise ValueError(f"{where} must not be empty")
    return raw


def _string_list(raw: Any, where: str) -> tuple[str, ...]:
    items = _list(raw, where, non_empty=True)
    for index, item in enumerate(items):
        if not isinstance(item, str) or not item:
            raise ValueError(f"{where}[{index}] must be a non-empty string")
    return tuple(items)


def _critic_tools(raw: Any, where: str) -> tuple[str, ...]:
    patterns = _string_list(raw, where)
    for pattern in patterns:
        if "*" in pattern[:-1]:
            raise ValueError(f"{where}: '*' is only allowed as the last character of a pattern")
    return patterns


def critic_tool_matches(patterns: Iterable[str], action: str) -> bool:
    """Return whether ``action`` matches one of the ``critic_tools`` patterns.

    Parameters
    ----------
    patterns : Iterable[str]
        Exact tool names, or names ending in ``*`` that match by prefix.
    action : str
        Tool or action name.

    Returns
    -------
    bool
        ``True`` on an exact or prefix match.
    """
    for pattern in patterns:
        if pattern.endswith("*"):
            if action.startswith(pattern[:-1]):
                return True
        elif action == pattern:
            return True
    return False


def _choice(raw: Any, where: str, allowed: Iterable[str]) -> str:
    options = tuple(allowed)
    if raw not in options:
        raise ValueError(f"{where} must be one of {list(options)}")
    assert isinstance(raw, str)
    return raw


class _Parser:
    """Single-use parser that tracks declared labels and used ids."""

    def __init__(self) -> None:
        self.labels: dict[str, str | None] = {}
        self.ids: set[str] = set()
        self.admission = IdentityAdmission()
        self.quiet_labels: set[str] = set()

    def parse(self, config: Mapping[str, Any]) -> SecurityPolicy:
        if not isinstance(config, Mapping):
            raise ValueError("security_unit config must be a mapping")
        for key in LEGACY_KEYS:
            if key in config:
                raise ValueError(
                    f"security_unit.{key} was removed in v0.2.0; migrate it to "
                    "labels/taggers/rules (see SPEC.md §7.2)"
                )
        _mapping(config, "security_unit", _SECTION_KEYS)
        for key in ("context_mode", "labels", "taggers", "rules"):
            if key not in config:
                raise ValueError(f"security_unit.{key} is required")
        if config["context_mode"] != "BLIND":
            raise ValueError("security_unit.context_mode must be 'BLIND'")
        critic_model = config.get("critic_model")
        if critic_model is not None and (not isinstance(critic_model, str) or not critic_model):
            raise ValueError("security_unit.critic_model must be a non-empty string")
        critic_prompt = config.get("critic_prompt")
        if "critic_prompt" in config and (
            not isinstance(critic_prompt, str) or not critic_prompt.strip()
        ):
            raise ValueError("security_unit.critic_prompt must be a non-empty string")
        self_protect = config.get("self_protect", True)
        if not isinstance(self_protect, bool):
            raise ValueError("security_unit.self_protect must be a boolean")

        self.admission = self._parse_admission(config.get("identity_admission"))
        self._parse_labels(config["labels"])
        if self.admission.enabled:
            self.labels[INDIRECT_SOURCE] = INDIRECT_SOURCE_DESCRIPTION
        taggers = self._items(config["taggers"], "taggers", self._parse_tagger)
        rules = self._items(config["rules"], "rules", self._parse_rule)
        probes = self._items(config.get("probes", []), "probes", self._parse_probe)
        read_only_tools = DEFAULT_READ_ONLY_TOOLS
        if "read_only_tools" in config:
            read_only_tools = frozenset(
                _string_list(config["read_only_tools"], "security_unit.read_only_tools")
            )
        include_arg_lineage = config.get("include_arg_lineage", True)
        if not isinstance(include_arg_lineage, bool):
            raise ValueError("security_unit.include_arg_lineage must be a boolean")
        critic_enabled = config.get("critic_enabled", False)
        if not isinstance(critic_enabled, bool):
            raise ValueError("security_unit.critic_enabled must be a boolean")
        critic_tools = DEFAULT_CRITIC_TOOLS
        if "critic_tools" in config:
            critic_tools = _critic_tools(config["critic_tools"], "security_unit.critic_tools")
        return SecurityPolicy(
            critic_model=critic_model,
            self_protect=self_protect,
            labels=dict(self.labels),
            taggers=taggers,
            rules=rules,
            probes=probes,
            critic_prompt=critic_prompt,
            admission=self.admission,
            read_only_tools=read_only_tools,
            quiet_labels=frozenset(self.quiet_labels),
            include_arg_lineage=include_arg_lineage,
            critic_enabled=critic_enabled,
            critic_tools=critic_tools,
        )

    def _parse_admission(self, raw: Any) -> IdentityAdmission:
        where = "security_unit.identity_admission"
        if raw is None:
            return IdentityAdmission()
        spec = _mapping(raw, where, _ADMISSION_KEYS)
        enabled = spec.get("enabled", False)
        if not isinstance(enabled, bool):
            raise ValueError(f"{where}.enabled must be a boolean")
        tools: tuple[str, ...] = ()
        if "read_only_tools" in spec:
            tools = tuple(_list(spec["read_only_tools"], f"{where}.read_only_tools"))
            for index, tool in enumerate(tools):
                if not isinstance(tool, str) or not tool:
                    raise ValueError(f"{where}.read_only_tools[{index}] must be a tool name")
        keys: tuple[str, ...] = DEFAULT_IDENTITY_KEYS
        if "identity_keys" in spec:
            keys = _string_list(spec["identity_keys"], f"{where}.identity_keys")
        free_text = FREE_TEXT_KEYS  # extras only ever add to the built-in set
        if "free_text_keys" in spec:
            extra = _string_list(spec["free_text_keys"], f"{where}.free_text_keys")
            free_text = FREE_TEXT_KEYS | {key.lower() for key in extra}
        limit = spec.get("max_tokens_per_node", DEFAULT_MAX_TOKENS_PER_NODE)
        if (
            not isinstance(limit, int)
            or isinstance(limit, bool)
            or not 1 <= limit <= MAX_TOKENS_PER_NODE_LIMIT
        ):
            raise ValueError(
                f"{where}.max_tokens_per_node must be an integer in 1..{MAX_TOKENS_PER_NODE_LIMIT}"
            )
        return IdentityAdmission(
            enabled=enabled,
            read_only_tools=frozenset(tools),
            identity_keys=keys,
            key_matcher=compile_key_patterns(keys, free_text),
            free_text_keys=free_text,
            max_tokens_per_node=limit,
        )

    def _items(self, raw: Any, section: str, parse: Callable[[Any, str], _T]) -> tuple[_T, ...]:
        where = f"security_unit.{section}"
        return tuple(parse(item, f"{where}[{i}]") for i, item in enumerate(_list(raw, where)))

    def _parse_labels(self, raw: Any) -> None:
        if not isinstance(raw, Mapping):
            raise ValueError("security_unit.labels must be a mapping")
        for name, spec in raw.items():
            where = f"security_unit.labels.{name}"
            if not isinstance(name, str) or not _LABEL_RE.fullmatch(name):
                raise ValueError(f"{where}: label names must match {_LABEL_RE.pattern}")
            if name == INDIRECT_SOURCE and self.admission.enabled:
                raise ValueError(
                    f"{where}: {INDIRECT_SOURCE} is a built-in label while "
                    "identity_admission is enabled; do not declare it"
                )
            spec = _mapping({} if spec is None else spec, where, _LABEL_KEYS)
            description = spec.get("description")
            if description is not None:
                if not isinstance(description, str) or not description.strip():
                    raise ValueError(f"{where}.description must be a non-empty string")
                if len(description) > MAX_DESCRIPTION:
                    raise ValueError(f"{where}.description exceeds {MAX_DESCRIPTION} chars")
            triggers = spec.get("triggers_critic", True)
            if not isinstance(triggers, bool):
                raise ValueError(f"{where}.triggers_critic must be a boolean")
            if not triggers:
                self.quiet_labels.add(name)
            self.labels[name] = description

    def _declared(self, raw: Any, where: str) -> tuple[str, ...]:
        names = _string_list(raw, where)
        for name in names:
            if name not in self.labels:
                raise ValueError(f"{where}: label '{name}' is not declared in labels")
        return names

    def _id(self, raw: Mapping[str, Any], where: str) -> str:
        value = raw.get("id")
        if not isinstance(value, str) or not _ID_RE.fullmatch(value):
            raise ValueError(f"{where}.id must match {_ID_RE.pattern}")
        if value.startswith(RESERVED_ID_PREFIX) and preset_item(value) != raw:
            raise ValueError(
                f"{where}.id '{value}': the '{RESERVED_ID_PREFIX}' prefix is reserved for "
                "built-in preset items (use extends instead of copying or editing them)"
            )
        if value in self.ids:
            raise ValueError(f"{where}.id '{value}' is not unique")
        self.ids.add(value)
        return value

    def _scopes(self, raw: Any, where: str) -> frozenset[str]:
        scopes = _string_list(raw, where)
        for scope in scopes:
            _choice(scope, where, sorted(_SCOPES))
        return frozenset(scopes)

    @staticmethod
    def _excludes(spec: Mapping[str, Any], where: str) -> tuple[re.Pattern[str], ...]:
        if "exclude_target_glob" not in spec:
            return ()
        globs = _string_list(spec["exclude_target_glob"], f"{where}.exclude_target_glob")
        return tuple(compile_glob(glob) for glob in globs)

    def _expr(self, spec: Mapping[str, Any], where: str) -> CompiledExpr | None:
        if "expr" not in spec:
            return None
        expr = compile_expr(spec["expr"], f"{where}.expr")
        used = expr.identity_functions
        if used and not self.admission.enabled:
            calls = ", ".join(f"{name}()" for name in used)
            raise ValueError(
                f"{where}.expr calls {calls} but security_unit.identity_admission is not enabled"
            )
        return expr

    def _matchers(self, raw: Any, where: str) -> tuple[Matcher, ...]:
        if raw is None:
            raise ValueError(f"{where} is required")
        items = _list(raw, where, non_empty=True)
        return tuple(self._matcher(item, f"{where}[{i}]") for i, item in enumerate(items))

    def _matcher(self, raw: Any, where: str) -> Matcher:
        spec = _mapping(raw, where, _MATCHER_KEYS)
        if "tool" not in spec:
            raise ValueError(f"{where} is missing required key 'tool'")
        path_regex = spec.get("path_regex")
        cmd_regex = spec.get("cmd_regex")
        globs = spec.get("target_glob")
        return Matcher(
            tool=_compile_regex(spec["tool"], f"{where}.tool"),
            path_regex=None if path_regex is None else _compile_regex(path_regex, where),
            cmd_regex=None if cmd_regex is None else _compile_regex(cmd_regex, where),
            target_globs=()
            if globs is None
            else tuple(compile_glob(g) for g in _string_list(globs, f"{where}.target_glob")),
        )

    def _parse_tagger(self, raw: Any, where: str) -> Tagger:
        spec = _mapping(raw, where, _TAGGER_KEYS)
        tagger_id = self._id(spec, where)
        labels = self._declared(spec.get("labels"), f"{where}.labels")
        scopes = self._scopes(spec.get("scope"), f"{where}.scope")
        has_match, has_glob = "match" in spec, "resource_glob" in spec
        if has_match == has_glob:
            raise ValueError(f"{where} needs exactly one of 'match' or 'resource_glob'")
        if has_glob:
            if "expr" in spec:
                raise ValueError(
                    f"{where}.expr is not allowed on a resource_glob tagger (no event to evaluate)"
                )
            if scopes != {"resource"}:
                raise ValueError(f"{where}: a resource_glob tagger must have scope [resource]")
            globs = _string_list(spec["resource_glob"], f"{where}.resource_glob")
            return Tagger(
                id=tagger_id,
                labels=labels,
                scopes=scopes,
                resource_globs=tuple(compile_glob(g) for g in globs),
                exclude_globs=self._excludes(spec, where),
            )
        return Tagger(
            id=tagger_id,
            labels=labels,
            scopes=scopes,
            matchers=self._matchers(spec["match"], f"{where}.match"),
            exclude_globs=self._excludes(spec, where),
            expr=self._expr(spec, where),
        )

    def _parse_rule(self, raw: Any, where: str) -> Rule:
        spec = _mapping(raw, where, _RULE_KEYS)
        rule_id = self._id(spec, where)
        decision: RuleDecision = "DENY"
        if _choice(spec.get("decision"), f"{where}.decision", ("ASK", "DENY")) == "ASK":
            decision = "ASK"
        reason = spec.get("reason")
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            raise ValueError(f"{where}.reason must be a non-empty string")
        session_has = spec.get("session_has")
        target_has = spec.get("target_has")
        return Rule(
            id=rule_id,
            decision=decision,
            matchers=self._matchers(spec.get("match"), f"{where}.match"),
            session_has=frozenset()
            if session_has is None
            else frozenset(self._declared(session_has, f"{where}.session_has")),
            target_has=frozenset()
            if target_has is None
            else frozenset(self._declared(target_has, f"{where}.target_has")),
            reason=reason,
            exclude_globs=self._excludes(spec, where),
            require_origin=self._require_origin(spec, f"{where}.require_origin"),
            expr=self._expr(spec, where),
        )

    def _require_origin(self, spec: Mapping[str, Any], where: str) -> OriginRequirement | None:
        if "require_origin" not in spec:
            return None
        block = _mapping(spec["require_origin"], where, _ORIGIN_KEYS)
        if not self.admission.enabled:
            raise ValueError(f"{where} needs security_unit.identity_admission.enabled: true")
        params = _string_list(block.get("params"), f"{where}.params")
        allowed = _string_list(block.get("allowed"), f"{where}.allowed")
        for tier in allowed:
            if tier not in ORIGIN_TIERS:
                raise ValueError(f"{where}.allowed: tiers must be among {sorted(ORIGIN_TIERS)}")
        choice = _choice(block.get("extract", "value"), f"{where}.extract", _ORIGIN_EXTRACTS)
        extract: OriginExtract = "value"
        if choice == "targets":
            extract = "targets"
        elif choice == "urls":
            extract = "urls"
        if extract == "value":
            prose = [p for p in params if p.lower() in self.admission.free_text_keys]
            if prose:
                raise ValueError(
                    f"{where}.params: free-text keys {prose} can never pass in value mode; "
                    "use extract: targets or extract: urls"
                )
        return OriginRequirement(params=params, allowed=frozenset(allowed), extract=extract)

    def _parse_probe(self, raw: Any, where: str) -> Probe:
        spec = _mapping(raw, where, _PROBE_KEYS)
        probe_id = self._id(spec, where)
        probe_type = _probe_type(spec.get("type", "subprocess"), f"{where}.type")
        foreign = sorted(
            key
            for other, keys in _TRANSPORT_KEYS.items()
            if other != probe_type
            for key in keys
            if key in spec
        )
        if foreign:
            raise ValueError(f"{where}: keys {foreign} are not allowed on a {probe_type} probe")
        argv: tuple[str, ...] = ()
        plugin: str | None = None
        url: str | None = None
        headers: tuple[tuple[str, str], ...] = ()
        allow_loopback = False
        if probe_type == "subprocess":
            argv = _probe_argv(spec.get("argv"), where)
        elif probe_type == "plugin":
            plugin = spec.get("plugin")
            if not isinstance(plugin, str) or not plugin.strip():
                raise ValueError(f"{where}.plugin must be a non-empty entry-point name")
        else:
            allow_loopback = spec.get("allow_loopback", False)
            if not isinstance(allow_loopback, bool):
                raise ValueError(f"{where}.allow_loopback must be a boolean")
            url = _probe_url(spec.get("url"), f"{where}.url", allow_loopback)
            headers = _probe_headers(spec.get("headers", {}), f"{where}.headers")
        timeout_ms = spec.get("timeout_ms")
        if not isinstance(timeout_ms, int) or isinstance(timeout_ms, bool) or timeout_ms <= 0:
            raise ValueError(f"{where}.timeout_ms is required and must be a positive integer")
        source = _choice(spec.get("stdin_source"), f"{where}.stdin_source", ("result", "payload"))
        actions: tuple[ProbeAction, ...] = ("ASK", "DENY") if source == "payload" else ("TAG",)
        on_exit = self._probe_action(
            spec.get("on_exit_nonzero"), f"{where}.on_exit_nonzero", actions
        )
        on_timeout = (
            on_exit
            if "on_timeout" not in spec
            else self._probe_action(spec["on_timeout"], f"{where}.on_timeout", actions)
        )
        labels: tuple[str, ...] = ()
        scopes: frozenset[str] = frozenset()
        if source == "result":
            labels = self._declared(spec.get("labels"), f"{where}.labels")
            scopes = self._scopes(spec.get("scope"), f"{where}.scope")
        elif "labels" in spec or "scope" in spec:
            raise ValueError(f"{where}: payload probes take no labels/scope")
        return Probe(
            id=probe_id,
            matchers=self._matchers(spec.get("match"), f"{where}.match"),
            argv=argv,
            stdin_source="payload" if source == "payload" else "result",
            timeout_ms=timeout_ms,
            on_exit_nonzero=on_exit,
            on_timeout=on_timeout,
            labels=labels,
            scopes=scopes,
            type=probe_type,
            plugin=plugin,
            url=url,
            headers=headers,
            allow_loopback=allow_loopback,
            expr=self._expr(spec, where),
        )

    @staticmethod
    def _probe_action(raw: Any, where: str, allowed: tuple[ProbeAction, ...]) -> ProbeAction:
        for action in allowed:
            if raw == action:
                return action
        raise ValueError(f"{where} must be one of {list(allowed)}")
