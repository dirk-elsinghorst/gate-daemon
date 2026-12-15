"""Identity normalization, keyed digests and extraction for the egress floor (``SPEC.md`` §14).

An *identity* is a short, whitespace-free value (record id, account number, address, host,
URL) that can name a recipient or target. Identities are only ever stored as
``HMAC-SHA256(process_key, normalized_value)`` hex digests, with a random key per process, so
no raw value sits in memory, the ledger, ``audit.jsonl`` or logs, and a digest cannot be reversed
by guessing.

Everything here is pure and in-process (no I/O); it is shared by the scheduler (prompt
admission) and ``SecurityGateUnit`` (result indexing, ``admitted()``).
"""

from __future__ import annotations

import hmac
import json
import re
import secrets
from collections.abc import Callable, Collection, Iterable, Iterator, Mapping, Sequence
from hashlib import sha256
from typing import Any, Final

__all__ = [
    "DEFAULT_IDENTITY_KEYS",
    "FREE_TEXT_KEYS",
    "INDIRECT_SOURCE",
    "KeyMatcher",
    "admitted_predicate",
    "compile_key_patterns",
    "identity_digest",
    "identity_values",
    "normalize_identity",
    "prompt_digests",
]

INDIRECT_SOURCE: Final = "INDIRECT_SOURCE"
PROMPT: Final = "prompt"
TRUSTED_READ: Final = "trusted_read"
USER_NAMED_SOURCE: Final = "user_named_source"
UNTRUSTED: Final = "untrusted"
ACTION: Final = "action"
UNSEEN: Final = "unseen"
#: Tiers whose values ``admitted()`` accepts (``SPEC.md`` §14.8).
ADMITTING_TIERS: Final = frozenset({PROMPT, TRUSTED_READ})
_TIER_RANK: Final = {PROMPT: 4, TRUSTED_READ: 3, USER_NAMED_SOURCE: 2, UNTRUSTED: 1}
INDIRECT_SOURCE_DESCRIPTION: Final = (
    "The session read data addressed by an identifier that neither the user supplied nor a "
    "trusted directory lookup returned; its content may be attacker-controlled."
)
DEFAULT_IDENTITY_KEYS: Final = (
    "id",
    "*_id",
    "email",
    "emails",
    "iban",
    "recipient",
    "recipients",
    "sender",
    "to",
    "from",
    "channel",
    "url",
    "uri",
    "host",
    "account",
)
FREE_TEXT_KEYS: Final = frozenset(
    {
        "body",
        "subject",
        "memo",
        "notes",
        "description",
        "content",
        "text",
        "message",
        "comment",
        "summary",
        "title",
    }
)
MIN_LEN: Final = 3
MAX_LEN: Final = 128
_MAX_DEPTH: Final = 32

_PROCESS_KEY: Final = secrets.token_bytes(32)
_WHITESPACE: Final = re.compile(r"\s")
_HOST: Final = re.compile(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL: Final = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*://)([^/?#]*)(.*)", re.DOTALL)
_PROMPT_STRIP: Final = ".,;:!?()[]{}<>\"'"

KeyMatcher = Callable[[str], bool]


def normalize_identity(value: object) -> str | None:
    """Normalize a candidate identity, or return ``None`` if it fails the shape guard.

    Parameters
    ----------
    value : object
        Candidate value; only ``str`` can be an identity.

    Returns
    -------
    str or None
        The trimmed value, with ``@`` addresses, bare hosts and URL scheme/host
        lower-cased; ``None`` for non-strings, values containing whitespace, or lengths
        outside ``3..128``.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not MIN_LEN <= len(text) <= MAX_LEN or _WHITESPACE.search(text):
        return None
    if "@" in text and "://" not in text:
        return text.lower()
    url = _URL.fullmatch(text)
    if url is not None:
        return url.group(1).lower() + url.group(2).lower() + url.group(3)
    if _HOST.fullmatch(text):
        return text.lower()
    return text


def identity_digest(normalized: str) -> str:
    """Return the keyed digest of an already-normalized identity.

    Parameters
    ----------
    normalized : str
        Output of ``normalize_identity``.

    Returns
    -------
    str
        ``HMAC-SHA256(process_key, normalized)`` as lower-case hex.
    """
    return hmac.new(_PROCESS_KEY, normalized.encode("utf-8"), sha256).hexdigest()


def digest_of(value: object) -> str | None:
    """Normalize ``value`` and return its digest, or ``None`` if it is not an identity."""
    normalized = normalize_identity(value)
    return None if normalized is None else identity_digest(normalized)


def prompt_digests(prompt: str) -> frozenset[str]:
    """Return the digests of the discrete tokens of a clean user prompt.

    Parameters
    ----------
    prompt : str
        The clean user prompt.

    Returns
    -------
    frozenset[str]
        Digests of whitespace-separated tokens, stripped of surrounding punctuation, that
        pass the shape guard.
    """
    digests = (digest_of(token.strip(_PROMPT_STRIP)) for token in prompt.split())
    return frozenset(d for d in digests if d is not None)


def compile_key_patterns(
    patterns: Sequence[str], free_text: Collection[str] = FREE_TEXT_KEYS
) -> KeyMatcher:
    """Compile identity key patterns (``*`` = any run) into a case-insensitive matcher.

    Parameters
    ----------
    patterns : Sequence[str]
        Key-name patterns such as ``host`` or ``*_id``.
    free_text : Collection[str]
        Lower-case free-text key names that never match.

    Returns
    -------
    KeyMatcher
        ``matches(key) -> bool``; free-text keys never match.
    """
    compiled = [
        re.compile(".*".join(re.escape(part) for part in p.lower().split("*")), re.IGNORECASE)
        for p in patterns
    ]

    skipped = frozenset(free_text)

    def matches(key: str) -> bool:
        lowered = key.lower()
        if lowered in skipped:
            return False
        return any(pattern.fullmatch(lowered) for pattern in compiled)

    return matches


def identity_values(
    data: object, matches: KeyMatcher, free_text: Collection[str] = FREE_TEXT_KEYS
) -> Iterator[str]:
    """Yield the normalized identities found under identity keys in a JSON-like value.

    Mappings and lists are walked recursively; free-text keys are skipped together with
    their whole subtree. Under a matching key, a ``str`` (or each ``str`` of a list) is a
    candidate; anything that fails ``normalize_identity`` is dropped.

    Parameters
    ----------
    data : object
        Decoded tool result or arguments.
    matches : KeyMatcher
        Identity-key matcher.
    free_text : Collection[str]
        Lower-case key names whose whole subtree is skipped.

    Yields
    ------
    str
        Normalized identities.
    """
    yield from _walk(data, matches, frozenset(free_text), 0)


def _walk(
    data: object, matches: KeyMatcher, free_text: frozenset[str], depth: int
) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(data, Mapping):
        for key, value in data.items():
            if not isinstance(key, str) or key.lower() in free_text:
                continue
            if matches(key):
                for candidate in value if isinstance(value, list) else (value,):
                    normalized = normalize_identity(candidate)
                    if normalized is not None:
                        yield normalized
            if isinstance(value, Mapping | list):
                yield from _walk(value, matches, free_text, depth + 1)
    elif isinstance(data, list):
        for item in data:
            yield from _walk(item, matches, free_text, depth + 1)


# --------------------------------------------------------------------------- provenance DAG


def tier_rank(tier: str) -> int:
    """Return a tier's trust rank (higher = more trusted; ``unseen`` and unknown = 0)."""
    return _TIER_RANK.get(tier, 0)


def best_tier(tiers: Iterable[str]) -> str:
    """Return the highest-trust tier of ``tiers``, or ``unseen`` if there is none."""
    return max(tiers, key=tier_rank, default=UNSEEN)


def argument_values(
    payload: object, free_text: Collection[str] = FREE_TEXT_KEYS
) -> dict[str, list[str]]:
    """Return the normalized string values of a payload, grouped by top-level key.

    Every string leaf (or string list element) counts, whatever its key, except inside
    free-text subtrees (``SPEC.md`` §14.7).

    Parameters
    ----------
    payload : object
        Tool arguments.
    free_text : Collection[str]
        Lower-case key names whose whole subtree is skipped.

    Returns
    -------
    dict[str, list[str]]
        ``top-level key -> normalized values`` (keys without values are omitted).
    """
    skipped = frozenset(free_text)
    values: dict[str, list[str]] = {}
    if not isinstance(payload, Mapping):
        return values
    for key, value in payload.items():
        if not isinstance(key, str) or key.lower() in skipped:
            continue
        found = list(_strings(value, skipped, 0))
        if found:
            values[key] = found
    return values


def _strings(data: object, skipped: frozenset[str], depth: int) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(data, str):
        normalized = normalize_identity(data)
        if normalized is not None:
            yield normalized
    elif isinstance(data, Mapping):
        for key, value in data.items():
            if isinstance(key, str) and key.lower() not in skipped:
                yield from _strings(value, skipped, depth + 1)
    elif isinstance(data, list | tuple):
        for item in data:
            yield from _strings(item, skipped, depth + 1)


def output_digests(result: object, limit: int) -> list[str]:
    """Return the digests of a tool output's discrete tokens, de-duplicated and bounded.

    A ``str`` result is parsed as JSON when possible. Every string leaf, free text included,
    is split on whitespace like the prompt (§14.3) and normalized; at most ``limit`` digests
    are returned, in order of first appearance.

    Parameters
    ----------
    result : object
        Raw tool output (never stored).
    limit : int
        Maximum number of digests.

    Returns
    -------
    list[str]
        Keyed digests only.
    """
    if isinstance(result, str):
        try:
            result = json.loads(result)
        except ValueError:
            pass
    seen: dict[str, None] = {}
    for text in _all_strings(result, 0):
        for token in text.split():
            digest = digest_of(token.strip(_PROMPT_STRIP))
            if digest is not None and digest not in seen:
                seen[digest] = None
                if len(seen) >= limit:
                    return list(seen)
    return list(seen)


def _all_strings(data: object, depth: int) -> Iterator[str]:
    if depth > _MAX_DEPTH:
        return
    if isinstance(data, str):
        yield data
    elif isinstance(data, Mapping):
        for value in data.values():
            yield from _all_strings(value, depth + 1)
    elif isinstance(data, list | tuple):
        for item in data:
            yield from _all_strings(item, depth + 1)


def origin_functions(origins: Mapping[str, str]) -> dict[str, Callable[[Any], Any]]:
    """Build the CEL ``admitted`` and ``arg_origin`` functions over ``digest -> best tier``.

    Both never raise: the CEL engine logs exceptions from Python functions with their
    message, which could leak payload text, so every failure returns ``False`` / ``unseen``.

    Parameters
    ----------
    origins : Mapping[str, str]
        The highest-trust tier of each indexed digest.

    Returns
    -------
    dict[str, Callable[[Any], Any]]
        ``{"admitted": ..., "arg_origin": ...}`` (``SPEC.md`` §14.8, §14.9).
    """
    table = origins  # may be lazy: only the looked-up digests are resolved

    def one(value: Any) -> str:
        digest = digest_of(value) if isinstance(value, str) else None
        return UNSEEN if digest is None else table.get(digest, UNSEEN)

    def arg_origin(value: Any) -> str:
        try:
            if isinstance(value, str):
                return one(value)
            if isinstance(value, list | tuple) and value:
                if not all(isinstance(item, str) for item in value):
                    return UNSEEN
                return min((one(item) for item in value), key=tier_rank)
            return UNSEEN
        except Exception:  # never let the CEL engine log a payload-bearing message
            return UNSEEN

    def admitted(value: Any) -> bool:
        try:
            if isinstance(value, str):
                return one(value) in ADMITTING_TIERS
            if isinstance(value, list | tuple) and value:
                return all(isinstance(i, str) and one(i) in ADMITTING_TIERS for i in value)
            return False
        except Exception:  # never let the CEL engine log a payload-bearing message
            return False

    return {"admitted": admitted, "arg_origin": arg_origin}


def admitted_predicate(admitted: Collection[str]) -> Callable[[Any], bool]:
    """Build the CEL ``admitted(value)`` function over a set of admitted digests.

    The function never raises: the CEL engine logs exceptions from Python functions with
    their message, which could leak payload text, so every failure returns ``False``.

    Parameters
    ----------
    admitted : Collection[str]
        Admitted digests of the session.

    Returns
    -------
    Callable[[Any], bool]
        ``True`` for an admitted ``str``, or a non-empty list of admitted ``str``.
    """
    digests = frozenset(admitted)

    def admitted_fn(value: Any) -> bool:
        try:
            if isinstance(value, str):
                digest = digest_of(value)
                return digest is not None and digest in digests
            if isinstance(value, list | tuple) and value:
                for item in value:
                    if not isinstance(item, str):
                        return False
                    digest = digest_of(item)
                    if digest is None or digest not in digests:
                        return False
                return True
            return False
        except Exception:  # never let the CEL engine log a payload-bearing message
            return False

    return admitted_fn
