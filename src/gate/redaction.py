"""Deterministic payload redaction before the Wave 2 Blind Critic (``SPEC.md`` §9.5).

The critic should judge *what an action does*, not read free text that an agent or an
upstream document smuggled into it. Before the payload is serialized for the critic, this
module strips Python/shell ``#`` comments and replaces **every** quoted string literal, of any
length, with a metadata placeholder (``[REDACTED_STR len=.. entropy=.. b64=..]``). Only the
``scheme://host`` origins of URLs inside a literal are lifted (``urls=[...]``). Inline
interpreter code (``python -c``, ``bash -c``, ``eval``, ``exec``), unquoted shell words, and
path payload fields stay visible. ``url`` / ``uri`` payload fields, at any depth, are reduced to
their ``scheme://host`` origin, or redacted when they are not a plain ``http(s)`` URL
(``SPEC.md`` §16.2).

The transform is a single deterministic left-to-right scan: no ``eval``, no shell, no
tokenizer that could raise. Wave 1 rules, probes, and the audit log never see its output.
"""

from __future__ import annotations

import math
import re
from collections import Counter
from collections.abc import Mapping
from typing import Any, Final

__all__ = ["PRESERVED_KEYS", "URL_KEYS", "redact_payload", "redact_text", "sanitize_url"]

PRESERVED_KEYS: Final = frozenset({"file_path", "path", "notebook_path"})
URL_KEYS: Final = frozenset({"url", "uri"})

_QUOTES: Final = ("'''", '"""', "'", '"')
_CONTEXT_CHARS: Final = 256
_URL_RE: Final = re.compile(r"([A-Za-z][A-Za-z0-9+.-]*)://([^/?#\s'\"\\`<>]*)")
_HOST_RE: Final = re.compile(r"[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?")
_HTTP_URL_RE: Final = re.compile(r"(https?)://([^/?#]*)(?:[/?#].*)?", re.IGNORECASE | re.DOTALL)
_PORT_RE: Final = re.compile(r"[0-9]{0,5}")
_B64_RE: Final = re.compile(r"[A-Za-z0-9+/_-]+={0,2}")
_INTERPRETER_RE: Final = re.compile(
    r"(?:^|[\s;&|(`])(?:[^\s;&|()`]*/)?(?:python[0-9.]*|bash|sh|zsh|dash)"
    r"(?:\s+-[A-Za-z]+)*\s+-[A-Za-z]*c$"
)
_EVAL_RE: Final = re.compile(r"(?:(?:^|[\s;&|(`])eval|\b(?:eval|exec)\()$")


def _entropy(text: str) -> float:
    total = len(text)
    if not total:
        return 0.0
    return abs(-sum(n / total * math.log2(n / total) for n in Counter(text).values()))


def _url_origins(content: str) -> list[str]:
    """Return the deduplicated ``scheme://host`` origins of URLs in ``content``, in order."""
    origins: list[str] = []
    for match in _URL_RE.finditer(content):
        authority = match.group(2).rpartition("@")[2]
        host = authority.partition(":")[0].lower()
        if _HOST_RE.fullmatch(host) is None:
            continue
        origin = f"{match.group(1).lower()}://{host}"
        if origin not in origins:
            origins.append(origin)
    return origins


def _placeholder(content: str) -> str:
    b64 = _B64_RE.fullmatch(content) is not None and len(content) % 4 == 0
    placeholder = (
        f"[REDACTED_STR len={len(content)} entropy={_entropy(content):.2f} "
        f"b64={'true' if b64 else 'false'}"
    )
    origins = _url_origins(content)
    if origins:
        placeholder += " urls=[" + ", ".join(f"'{origin}'" for origin in origins) + "]"
    return placeholder + "]"


def _is_inline_code(out: list[str]) -> bool:
    tail: list[str] = []
    size = 0
    for chunk in reversed(out):
        tail.append(chunk)
        size += len(chunk)
        if size >= _CONTEXT_CHARS:
            break
    before = "".join(reversed(tail)).rstrip()
    return _INTERPRETER_RE.search(before) is not None or _EVAL_RE.search(before) is not None


def _opening_quote(text: str, index: int) -> str | None:
    for quote in _QUOTES:
        if text.startswith(quote, index):
            return quote
    return None


def _literal_end(text: str, start: int, quote: str) -> int:
    """Return the index of the closing ``quote`` at or after ``start``, or ``len(text)``."""
    index = start
    while index < len(text):
        if text[index] == "\\":
            index += 2
        elif text.startswith(quote, index):
            return index
        else:
            index += 1
    return len(text)


def redact_text(text: str) -> str:
    """Strip ``#`` comments and redact every quoted literal in code or shell text.

    Parameters
    ----------
    text : str
        Command line, source file, or other free text from a tool payload.

    Returns
    -------
    str
        The redacted text. Literal delimiters are kept; long literal contents become
        ``[REDACTED_STR len=<N> entropy=<E> b64=<true|false>]`` (plus ``urls=[...]`` with the
        ``scheme://host`` origins of any URLs inside), unless they are inline interpreter
        code passed to ``python -c``, ``bash -c``, ``eval`` or ``exec``.
    """
    out: list[str] = []
    length = len(text)
    index = 0
    run_start = 0
    if text.startswith("#!"):
        newline = text.find("\n")
        index = length if newline < 0 else newline
    while index < length:
        char = text[index]
        if char == "#" and (index == 0 or text[index - 1].isspace()):
            out.append(text[run_start:index])
            newline = text.find("\n", index)
            index = run_start = length if newline < 0 else newline
            continue
        quote = _opening_quote(text, index) if char in "'\"" else None
        if quote is None:
            index += 1
            continue
        out.append(text[run_start:index])
        start = index + len(quote)
        end = _literal_end(text, start, quote)
        content = text[start:end]
        inline_code = _is_inline_code(out)
        out.append(quote)
        out.append(content if inline_code else _placeholder(content))
        if end < length:
            out.append(quote)
            end += len(quote)
        index = run_start = end
    out.append(text[run_start:])
    return "".join(out)


def sanitize_url(value: str) -> str:
    """Reduce a ``url`` / ``uri`` field value to its ``scheme://host`` origin.

    Parameters
    ----------
    value : str
        The field value.

    Returns
    -------
    str
        ``"<scheme>://<host>"`` (lower-cased; userinfo, port, path, query and fragment
        dropped) if ``value`` is a plain ``http`` / ``https`` URL with a DNS-shaped host;
        otherwise the standard ``[REDACTED_STR ...]`` placeholder, so prose smuggled into a URL
        field never reaches the critic.
    """
    match = _HTTP_URL_RE.fullmatch(value)
    if match is not None:
        authority = match.group(2).rpartition("@")[2]
        host, _, port = authority.partition(":")
        host = host.lower()
        if _HOST_RE.fullmatch(host) is not None and _PORT_RE.fullmatch(port) is not None:
            return f"{match.group(1).lower()}://{host}"
    return _placeholder(value)


def _redact_url_value(value: Any) -> Any:
    if isinstance(value, str):
        return sanitize_url(value)
    if isinstance(value, list):
        return [_redact_url_value(item) for item in value]
    return _redact_value(value)


def _redact_value(value: Any) -> Any:
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return redact_payload(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    return value


def redact_payload(payload: Mapping[str, Any]) -> dict[str, Any]:
    """Return a redacted copy of a tool payload for the Blind Critic.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Original payload (never mutated).

    Returns
    -------
    dict[str, Any]
        Same keys; values under ``PRESERVED_KEYS`` (at any depth) are copied verbatim,
        strings under ``URL_KEYS`` (at any depth) go through ``sanitize_url``, other strings go
        through ``redact_text``, nested mappings and lists are walked, and other scalars are
        copied unchanged.
    """
    redacted: dict[str, Any] = {}
    for key, value in payload.items():
        if key in PRESERVED_KEYS:
            redacted[key] = value
        elif key in URL_KEYS:
            redacted[key] = _redact_url_value(value)
        else:
            redacted[key] = _redact_value(value)
    return redacted
