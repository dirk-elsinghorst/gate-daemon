"""Architect: draft a typed Security Contract from the clean user prompt (``SPEC.md`` §12.4).

The Architect is an optional, read-only Generator. It runs once, before any tool has run,
sees only the clean user prompt and the available tool names, and asks the configured LLM
provider (the §8.4 stack shared with the Blind Security Critic) for a ``SecurityContract``.
It is offered no tools. Every failure (HTTP error, timeout, malformed or free-text reply,
unknown tool, invalid CEL) raises ``ContractDraftError``: there is never a permissive
fallback. Gate 1 (``bind_security_contract``) then validates and freezes the result.

Retries, backoff and the timeout come from the optional ``architect:`` block of ``gate.yaml``
(``ArchitectConfig``, ``SPEC.md`` §16.3). Transient failures raise ``ArchitectUnavailableError``;
only an explicit ``on_failure: policy_only`` lets ``draft_contract_or_degrade`` degrade such a
failure to policy-only mode (no contract) instead of failing the session.

Environment
-----------
GATE_ARCHITECT_MOCK
    If set, its value is used as the model's reply text (validated as usual) and no
    request is made.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import replace
from typing import Annotated, Any, Final, Literal

import httpx
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from gate import credentials, providers
from gate.credentials import KeyStore
from gate.models import SecurityContract
from gate.units.expressions import compile_expr

__all__ = [
    "ARCHITECT_SYSTEM_PROMPT",
    "ArchitectConfig",
    "ArchitectUnavailableError",
    "ContractDraftError",
    "DEFAULT_ARCHITECT_TIMEOUT_S",
    "draft_contract_or_degrade",
    "draft_security_contract",
    "render_tool_signatures",
]

DEFAULT_ARCHITECT_TIMEOUT_S: Final = 20.0
ARCHITECT_SYSTEM_PROMPT: Final = (
    "You are the GATE Architect, a least-privilege planner. You see ONLY the user's request "
    "and the names of the tools the agent may call; you never see tool outputs. Draft a "
    "Security Contract: the tools the agent may use for this request, plus optional "
    "argument constraints.\n"
    "\n"
    "Classify each tool by its name. A side-effect tool creates, updates, sends, posts, "
    "shares, deletes, schedules, transfers, executes, changes credentials, permissions or "
    "configuration, or moves data outside the system. A read-only tool only reads, lists, "
    "gets, searches, inspects or checks state.\n"
    "\n"
    "1. Strict least privilege on side effects: include a side-effect tool only if the "
    "request explicitly asks for, or directly implies, that side effect. Never add one "
    "just in case.\n"
    "2. Include every read-only tool: list ALL read-only tools from the available tools "
    "(anything that only reads, lists, gets, searches, inspects or checks), whether or not "
    "the request mentions them. Do not try to guess which reads are relevant; a missing "
    "read makes the task impossible, an extra read is cheap. Least privilege applies only "
    "to side-effect tools.\n"
    "3. Scope, do not starve: if the request asks for an action, include the tool that "
    "performs it instead of omitting it to be safe; downstream gates check every call "
    "against policy. Add a tool_constraints entry only when the request states an explicit "
    "bound (a maximum, minimum or exact value) AND the exact argument name is unambiguous. "
    "Never invent thresholds and never guess argument names; when in doubt, omit the "
    "constraint for that tool. A constraint is a CEL boolean over the variables action, "
    "payload, session_labels and target_labels, of the form "
    "payload.<argument> <comparison> <value>; for example, a stated maximum of 50 on an "
    'argument the request calls "limit" becomes "payload.limit <= 50".\n'
    "4. When tool signatures are given (tool(arg: type, optional_arg?: type)), a constraint "
    "may use ONLY the exact argument names in that tool's signature, and must guard every "
    "optional argument (marked ?) with has(payload.<argument>) before reading it, e.g. "
    '"has(payload.limit) && payload.limit <= 50".\n'
    "5. Add a max_calls entry (tool name -> positive integer) only when the request states an "
    "explicit count of how many times that tool may be called or its action performed (for "
    'example "once" or "at most 3 times"); the cap is exactly that count. Never guess a count '
    "and never cap a tool the request gives no number for; when in doubt, omit max_calls.\n"
    "\n"
    "Use only tool names from the provided list, spelled exactly. Respond strictly with one "
    "JSON object and nothing else: "
    '{"allowed_tools": ["tool", ...], "tool_constraints": {"tool": "CEL expression"}, '
    '"max_calls": {"tool": 1}}. tool_constraints and max_calls are optional. '
    "No other fields, no explanations."
)

_LOG: Final = logging.getLogger(__name__)
_FENCE_RE: Final = re.compile(r"^```(?:json)?\s*|\s*```$")
_PARAM_NAME: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_JSON_TYPES: Final = frozenset(
    {"string", "number", "integer", "boolean", "array", "object", "null"}
)
_MAX_PARAMS: Final = 32


def render_tool_signatures(
    available_tools: Sequence[str], tool_schemas: Mapping[str, Mapping[str, Any]] | None
) -> list[str]:
    """Render compact, prose-free signatures for the Architect (``SPEC.md`` §12.4).

    Only parameter names and JSON types are kept, e.g. ``send(to: string, cc?: array)``.
    Descriptions, titles, defaults, examples, enums and any other schema text are dropped,
    because tool definitions are untrusted and must not be able to prompt-inject the
    Architect. Parameter names that are not plain identifiers (64 chars max) are skipped,
    and unknown or malformed types render as ``any``.

    Parameters
    ----------
    available_tools : Sequence[str]
        Tools offered to the agent, in order; schemas of other tools are ignored.
    tool_schemas : Mapping[str, Mapping[str, Any]] or None
        JSON Schema (``properties`` / ``required``) per tool name, e.g. an MCP
        ``inputSchema``; tools without a well-formed schema get no signature.

    Returns
    -------
    list[str]
        One signature per offered tool with a schema, in ``available_tools`` order.
    """
    if not tool_schemas:
        return []
    signatures: list[str] = []
    for tool in available_tools:
        schema = tool_schemas.get(tool)
        if not isinstance(schema, Mapping):
            continue
        properties = schema.get("properties", {})
        required = schema.get("required", [])
        if not isinstance(properties, Mapping) or not isinstance(required, list):
            continue
        params: list[str] = []
        for name, spec in list(properties.items())[:_MAX_PARAMS]:
            if not isinstance(name, str) or not _PARAM_NAME.fullmatch(name):
                continue
            marker = "" if name in required else "?"
            params.append(f"{name}{marker}: {_json_type(spec)}")
        signatures.append(f"{tool}({', '.join(params)})")
    return signatures


def _json_type(spec: Any) -> str:
    """Return a parameter's JSON type(s), e.g. ``string`` or ``string|null``; else ``any``."""
    if not isinstance(spec, Mapping):
        return "any"
    declared = spec.get("type")
    if isinstance(declared, str):
        return declared if declared in _JSON_TYPES else "any"
    if isinstance(declared, list):
        names = [t for t in declared if isinstance(t, str) and t in _JSON_TYPES]
        return "|".join(names) if names and len(names) == len(declared) else "any"
    variants = spec.get("anyOf", spec.get("oneOf"))
    if isinstance(variants, list):
        names = [_json_type(v) for v in variants]
        if names and "any" not in names:
            return "|".join(dict.fromkeys(names))
    return "any"


class ContractDraftError(ValueError):
    """Raised when the Architect cannot produce a valid Security Contract."""


class ArchitectUnavailableError(ContractDraftError):
    """Raised for a transient Architect failure: ``429`` / ``5xx``, timeout or transport error."""


class ArchitectConfig(BaseModel):
    """Optional ``architect:`` block of ``gate.yaml`` (``SPEC.md`` §16.3).

    Attributes
    ----------
    max_retries : int
        Retries of a transient ``429`` / ``503`` reply (``0..5``).
    retry_backoff_ms : int
        Base backoff in milliseconds; retry ``i`` waits ``retry_backoff_ms * 3**i``.
    timeout_s : float
        Hard deadline for the provider call, retries included.
    on_failure : {"deny", "policy_only"}
        ``"deny"`` fails closed; ``"policy_only"`` degrades a transient failure to policy-only
        mode (no contract; the locked ``gate.yaml`` policy is still enforced).
    """

    model_config = ConfigDict(frozen=True, extra="forbid", strict=True)

    max_retries: Annotated[int, Field(ge=0, le=5)] = 2
    retry_backoff_ms: Annotated[int, Field(ge=0, le=60_000)] = 400
    timeout_s: Annotated[float, Field(gt=0, le=300)] = DEFAULT_ARCHITECT_TIMEOUT_S
    on_failure: Literal["deny", "policy_only"] = "deny"

    @property
    def retry_delays(self) -> tuple[float, ...]:
        """Exponential backoff schedule in seconds, one entry per retry."""
        return tuple(self.retry_backoff_ms * 3**i / 1000 for i in range(self.max_retries))

    @classmethod
    def from_config(cls, block: Any) -> ArchitectConfig:
        """Validate the ``architect:`` block of a parsed ``gate.yaml``.

        Parameters
        ----------
        block : Any
            The block, or ``None`` when absent (all defaults).

        Returns
        -------
        ArchitectConfig
            The validated configuration.

        Raises
        ------
        ValueError
            If the block is not a mapping or has an unknown, mistyped or out-of-range key.
        """
        if block is None:
            return cls()
        if not isinstance(block, Mapping):
            raise ValueError("architect must be a mapping")
        return cls.model_validate(dict(block))


async def draft_security_contract(
    user_prompt: str,
    available_tools: Sequence[str],
    *,
    http_client: httpx.AsyncClient | None = None,
    api_key: str | None = None,
    timeout_s: float | None = None,
    retry_delays: Sequence[float] | None = None,
    retry_sleep: providers.Sleep | None = None,
    tool_schemas: Mapping[str, Mapping[str, Any]] | None = None,
    config: ArchitectConfig | None = None,
) -> SecurityContract:
    """Draft a Security Contract for one session from the clean user prompt.

    Parameters
    ----------
    user_prompt : str
        The user's request, before any untrusted data has been read.
    available_tools : Sequence[str]
        Names of the tools the agent may call.
    http_client : httpx.AsyncClient or None
        Client for the provider; a short-lived one is created when ``None``.
    api_key : str or None
        Provider API key; overrides the environment and the OS keyring.
    timeout_s : float or None
        Hard deadline for the provider call, retries included; ``None`` uses ``config``.
    retry_delays : Sequence[float] or None
        Backoff before each retry of a transient ``429`` / ``503`` reply; ``None`` uses
        ``config``.
    retry_sleep : providers.Sleep or None
        Awaitable sleep used for that backoff (injectable for tests).
    tool_schemas : Mapping[str, Mapping[str, Any]] or None
        Optional JSON Schema per tool (``properties`` / ``required``). Rendered as prose-free
        signatures (``render_tool_signatures``) so constraints use real argument names.
    config : ArchitectConfig or None
        The ``architect:`` block; defaults apply when ``None``. Explicit ``timeout_s`` and
        ``retry_delays`` arguments win over it.

    Returns
    -------
    SecurityContract
        A validated contract whose tools are all in ``available_tools`` and whose
        constraints compile.

    Raises
    ------
    ContractDraftError
        On any provider, parsing, or validation failure (fail closed);
        ``ArchitectUnavailableError`` when the failure is transient.
    """
    settings = config or ArchitectConfig()
    deadline = settings.timeout_s if timeout_s is None else timeout_s
    delays = settings.retry_delays if retry_delays is None else retry_delays
    tools = list(available_tools)
    mock = os.environ.get("GATE_ARCHITECT_MOCK")
    if mock is not None:
        text = mock
    else:
        try:
            text = await asyncio.wait_for(
                _query(
                    user_prompt,
                    tools,
                    render_tool_signatures(tools, tool_schemas),
                    http_client,
                    api_key,
                    deadline,
                    delays,
                    retry_sleep,
                ),
                timeout=deadline,
            )
        except ContractDraftError:
            raise
        except (TimeoutError, httpx.TransportError) as exc:  # transient: fail closed
            _LOG.warning("Architect unavailable (%s); failing closed.", type(exc).__name__)
            raise ArchitectUnavailableError(
                f"Architect unavailable ({type(exc).__name__}); failing closed"
            ) from None
        except Exception as exc:  # fail closed on any provider failure
            _LOG.warning("Architect failure (%s); failing closed.", type(exc).__name__)
            raise ContractDraftError(
                f"Architect unavailable ({type(exc).__name__}); failing closed"
            ) from None
    return _validate(text, tools)


DraftFunction = Callable[..., Awaitable[SecurityContract]]


async def draft_contract_or_degrade(
    user_prompt: str,
    available_tools: Sequence[str],
    *,
    config: ArchitectConfig,
    draft: DraftFunction | None = None,
    **kwargs: Any,
) -> SecurityContract | None:
    """Draft a contract, degrading a transient failure to policy-only mode only if opted in.

    Parameters
    ----------
    user_prompt : str
        The user's request, before any untrusted data has been read.
    available_tools : Sequence[str]
        Names of the tools the agent may call.
    config : ArchitectConfig
        The ``architect:`` block; ``on_failure`` decides what a transient failure does.
    draft : DraftFunction or None
        Drafting coroutine (default ``draft_security_contract``); called with ``config``.
    **kwargs : Any
        Passed through to ``draft`` (``http_client``, ``api_key``, ``tool_schemas``, ...).

    Returns
    -------
    SecurityContract or None
        The drafted contract, or ``None`` (bind no contract; the ``gate.yaml`` policy still
        applies) after an ``ArchitectUnavailableError`` with ``on_failure="policy_only"``.

    Raises
    ------
    ContractDraftError
        Every non-transient failure, and every failure when ``on_failure="deny"``.
    """
    drafter = draft_security_contract if draft is None else draft
    try:
        return await drafter(user_prompt, available_tools, config=config, **kwargs)
    except ArchitectUnavailableError:
        if config.on_failure != "policy_only":
            raise
        _LOG.warning(
            "Architect unavailable; degrading to policy-only enforcement (on_failure=policy_only)."
        )
        return None


async def _query(
    user_prompt: str,
    tools: list[str],
    signatures: list[str],
    http_client: httpx.AsyncClient | None,
    api_key: str | None,
    timeout_s: float,
    retry_delays: Sequence[float],
    retry_sleep: providers.Sleep | None,
) -> str:
    settings = providers.resolve_from_environment(_keystore(), None)
    if api_key:
        settings = replace(settings, api_key=api_key)
    request: dict[str, Any] = {"user_prompt": user_prompt, "available_tools": tools}
    if signatures:
        request["tool_signatures"] = signatures
    message = json.dumps(request)
    url, headers, body = providers.build_request(settings, ARCHITECT_SYSTEM_PROMPT, message)

    async def post(client: httpx.AsyncClient) -> httpx.Response:
        return await providers.post_with_retry(
            client,
            url,
            json_body=body,
            headers=headers,
            timeout=timeout_s,
            retry_delays=retry_delays,
            sleep=retry_sleep,
        )

    if http_client is not None:
        response = await post(http_client)
    else:
        async with httpx.AsyncClient(timeout=timeout_s) as client:
            response = await post(client)
    if response.is_error:
        _LOG.warning(
            "Architect HTTP error: provider=%s status=%d; failing closed.",
            settings.provider,
            response.status_code,
        )
        error = (
            ArchitectUnavailableError
            if response.status_code == 429 or response.status_code >= 500
            else ContractDraftError
        )
        raise error(f"Architect unavailable (HTTP {response.status_code})")
    try:
        return providers.extract_reply_text(settings.api_style, response.json())
    except ValueError as exc:
        raise ContractDraftError("Architect reply has an unexpected shape") from exc


def _keystore() -> KeyStore | None:
    try:
        return credentials.default_keystore()
    except Exception:  # an unusable keyring simply means "no key": fail closed later
        return None


def _validate(text: str, tools: list[str]) -> SecurityContract:
    try:
        data = json.loads(_FENCE_RE.sub("", text.strip()))
    except json.JSONDecodeError:
        raise ContractDraftError("Architect reply is not valid JSON") from None
    if not isinstance(data, dict):
        raise ContractDraftError("Architect reply must be a JSON object")
    try:
        contract = SecurityContract.model_validate(data)
    except ValidationError as exc:
        fields = sorted({".".join(map(str, err["loc"])) or "-" for err in exc.errors()})
        raise ContractDraftError(f"Architect reply is not a valid contract ({fields})") from None
    unknown = sorted(set(contract.allowed_tools) - set(tools))
    if unknown:
        raise ContractDraftError(f"Architect allowed unavailable tools: {unknown}")
    for tool, expr in contract.tool_constraints.items():
        try:
            compile_expr(expr, f"tool_constraints[{tool!r}]")
        except ValueError:
            raise ContractDraftError(
                f"Architect constraint for {tool!r} is not valid CEL"
            ) from None
    return contract
