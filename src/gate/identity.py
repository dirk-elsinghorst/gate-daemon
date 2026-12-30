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
    "WEB_TLDS",
    "KeyMatcher",
    "admitted_predicate",
    "canonical_identity",
    "compile_key_patterns",
    "embedded_targets",
    "embedded_urls",
    "identity_digest",
    "identity_values",
    "normalize_identity",
    "prompt_digests",
]

INDIRECT_SOURCE: Final = "INDIRECT_SOURCE"
PROMPT: Final = "prompt"
TRUSTED_READ: Final = "trusted_read"
USER_NAMED_SOURCE: Final = "user_named_source"
#: Untrusted output that the opt-in ``output_sanitizer`` reviewed and delivered (§26.7).
SANITIZED: Final = "sanitized"
UNTRUSTED: Final = "untrusted"
ACTION: Final = "action"
UNSEEN: Final = "unseen"
#: Tiers whose values ``admitted()`` accepts (``SPEC.md`` §14.8).
ADMITTING_TIERS: Final = frozenset({PROMPT, TRUSTED_READ})
#: ``sanitized`` outranks ``user_named_source``: naming a source vouches for the source, not for
#: what it says, while a sanitized read also passed the ``output_sanitizer`` (``SPEC.md`` §26.7).
_TIER_RANK: Final = {PROMPT: 5, TRUSTED_READ: 4, SANITIZED: 3, USER_NAMED_SOURCE: 2, UNTRUSTED: 1}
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
# Embedded targets (SPEC.md §20.5): a URL runs to the next whitespace, quote or bracket.
_EMBEDDED_URL: Final = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"()\[\]{}<>]+")
_EMBEDDED_EMAIL: Final = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
# Scheme-less web links (SPEC.md §24.4): `www.` + a dotted host with a letter TLD, not part of
# a longer name, address or path, up to the next whitespace, quote or bracket.
_EMBEDDED_WWW: Final = re.compile(
    r"(?<![A-Za-z0-9.@/:_-])www\.(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,}(?![A-Za-z0-9-])"
    r"[^\s'\"()\[\]{}<>]*",
    re.IGNORECASE,
)
# Scheme-less bare domains (SPEC.md §24.5): only these final labels count, so file names
# (`.py`, `.md`, `.rs`, `.io`, ...) and other ccTLDs are never links.
WEB_TLDS: Final = frozenset({"com", "net", "org", "info", "biz", "edu", "gov", "example"})
_EMBEDDED_BARE: Final = re.compile(
    r"(?<![A-Za-z0-9.@/:_\\-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?\.)+"
    r"(?:com|net|org|info|biz|edu|gov|example)(?![A-Za-z0-9_-]|\.[A-Za-z0-9])"
    r"(?::\d{1,5})?(?:[/?#][^\s'\"()\[\]{}<>]*)?",
    re.IGNORECASE,
)
_BARE_WEB: Final = re.compile(
    r"((?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,})((?::\d{1,5})?(?:[/?#].*)?)", re.DOTALL
)
_MAX_TOKEN_SCAN: Final = 4096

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


def _web_host(host: str) -> bool:
    lowered = host.lower()
    return lowered.startswith("www.") or lowered.rsplit(".", 1)[-1] in WEB_TLDS


def _bare_web(text: str) -> str:
    """Lower-case the host of a scheme-less web link (``www.`` or a ``WEB_TLDS`` domain)."""
    bare = _BARE_WEB.fullmatch(text)
    if bare is None or not _web_host(bare.group(1)):
        return text
    return bare.group(1).lower() + bare.group(2)


def canonical_identity(normalized: str) -> str:
    """Return the identity key of a normalized value (``SPEC.md`` §24.5).

    ``https://<host>`` and ``https://<host>/`` key as the bare ``<host>``, and a scheme-less
    web link's host is lower-cased, with a lone trailing ``/`` dropped. Nothing else changes:
    ``http://`` keeps its scheme (no plaintext downgrade), ports, paths, queries and fragments
    are kept, and ``a.example`` never equals ``www.a.example``.

    Parameters
    ----------
    normalized : str
        Output of ``normalize_identity``.

    Returns
    -------
    str
        The canonical key.
    """
    url = _URL.fullmatch(normalized)
    if url is not None:
        scheme, host, rest = url.groups()
        if scheme.lower() == "https://" and rest in ("", "/") and _HOST.fullmatch(host):
            return host.lower()
        return normalized
    keyed = _bare_web(normalized)
    if keyed.endswith("/") and _HOST.fullmatch(keyed[:-1]) and _web_host(keyed[:-1]):
        return keyed[:-1]
    return keyed


def identity_digest(normalized: str) -> str:
    """Return the keyed digest of an already-normalized identity.

    Parameters
    ----------
    normalized : str
        Output of ``normalize_identity``.

    Returns
    -------
    str
        ``HMAC-SHA256(process_key, canonical_identity(normalized))`` as lower-case hex, so
        ``https://www.a.example/`` and ``www.a.example`` share one key (§24.5).
    """
    key = canonical_identity(normalized)
    return hmac.new(_PROCESS_KEY, key.encode("utf-8"), sha256).hexdigest()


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


def token_targets(token: str) -> tuple[str, ...]:
    """Return the normalized URL and email targets embedded in one whitespace-free token.

    Parameters
    ----------
    token : str
        A single whitespace-separated token (e.g. ``--url=https://host/x``).

    Returns
    -------
    tuple[str, ...]
        Normalized targets (§14.2) in order of appearance; URLs first claim their span, so an
        address inside a URL is not reported twice.
    """
    token = token[:_MAX_TOKEN_SCAN]
    found: list[str] = []
    spans: list[tuple[int, int]] = []
    for match in _EMBEDDED_URL.finditer(token):
        candidate = match.group(0).strip(_PROMPT_STRIP)
        url = _URL.fullmatch(candidate)
        if url is None or not url.group(2):
            continue
        spans.append(match.span())
        normalized = normalize_identity(candidate)
        if normalized is not None:
            found.append(normalized)
    for match in _EMBEDDED_EMAIL.finditer(token):
        start, end = match.span()
        if any(s <= start < e for s, e in spans):
            continue
        normalized = normalize_identity(match.group(0).strip(_PROMPT_STRIP))
        if normalized is not None:
            found.append(normalized)
    return tuple(found)


def token_urls(token: str) -> tuple[str, ...]:
    """Return the normalized web links embedded in one whitespace-free token.

    Parameters
    ----------
    token : str
        A single whitespace-separated token (e.g. ``[www.a.example](https://www.a.example)``).

    Returns
    -------
    tuple[str, ...]
        Normalized ``scheme://host...`` URLs (as in ``token_targets``) and scheme-less
        ``www.<host>...`` links and bare domains ending in ``WEB_TLDS`` (§24.5), stripped of
        the §14.3 punctuation, scheme-less hosts lower-cased, in order of appearance. A link
        inside another link is not reported twice; email addresses, file paths and
        reverse-DNS names are never links (``SPEC.md`` §24.4).
    """
    token = token[:_MAX_TOKEN_SCAN]
    found: list[tuple[int, str]] = []
    spans: list[tuple[int, int]] = []
    for match in _EMBEDDED_URL.finditer(token):
        candidate = match.group(0).strip(_PROMPT_STRIP)
        url = _URL.fullmatch(candidate)
        if url is None or not url.group(2):
            continue
        spans.append(match.span())
        normalized = normalize_identity(candidate)
        if normalized is not None:
            found.append((match.start(), normalized))
    for pattern in (_EMBEDDED_WWW, _EMBEDDED_BARE):
        for match in pattern.finditer(token):
            start = match.start()
            if any(s <= start < e for s, e in spans):
                continue
            spans.append(match.span())
            normalized = normalize_identity(match.group(0).strip(_PROMPT_STRIP))
            if normalized is not None:
                found.append((start, _bare_web(normalized)))
    return tuple(value for _, value in sorted(found))


def embedded_urls(text: str) -> tuple[str, ...]:
    """Return the web links embedded in free text (``require_origin`` ``extract: urls``).

    Parameters
    ----------
    text : str
        Prose such as a message ``body``.

    Returns
    -------
    tuple[str, ...]
        Normalized links (``token_urls``), de-duplicated, in order of first appearance.
    """
    seen: dict[str, None] = {}
    for token in text.split():
        for url in token_urls(token):
            seen.setdefault(url, None)
    return tuple(seen)


def token_identity(token: str) -> str | None:
    """Return a whole token, stripped of ``.,;:!?()[]{}<>"'`` like the prompt, normalized.

    Parameters
    ----------
    token : str
        A single whitespace-separated token.

    Returns
    -------
    str or None
        The normalized identity (§14.2), or ``None`` if it fails the shape guard.
    """
    return normalize_identity(token.strip(_PROMPT_STRIP))


def embedded_targets(text: str) -> tuple[str, ...]:
    """Return the URL and email targets embedded in a command string or free text.

    Parameters
    ----------
    text : str
        Command or prose (e.g. a shell ``command``).

    Returns
    -------
    tuple[str, ...]
        Normalized targets (§14.2), de-duplicated, in order of first appearance. Bare host
        names and file paths are never targets (``SPEC.md`` §20.5).
    """
    seen: dict[str, None] = {}
    for token in text.split():
        for target in token_targets(token):
            seen.setdefault(target, None)
    return tuple(seen)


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


def origin_accepted(tier: str, allowed: Iterable[str]) -> bool:
    """Return whether a ``require_origin`` ``allowed`` list accepts ``tier`` (``SPEC.md`` §26.7).

    Membership, plus one implied tier: a list that accepts ``user_named_source`` also accepts
    ``sanitized``, which outranks it. Nothing else is implied, so ``[prompt, trusted_read]``
    still rejects both.

    Parameters
    ----------
    tier : str
        The value's origin tier.
    allowed : Iterable[str]
        The rule's allowed tiers.

    Returns
    -------
    bool
        ``True`` if the tier is accepted.
    """
    accepted = set(allowed)
    if USER_NAMED_SOURCE in accepted:
        accepted.add(SANITIZED)
    return tier in accepted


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
