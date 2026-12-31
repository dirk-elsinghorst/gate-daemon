r"""Transport-agnostic extraction and matching of action targets (``SPEC.md`` §7.5).

An action's *targets* are the paths and words it may act on: the payload path
plus every non-option word of a shell ``command``. Targets are normalized with
``\`` -> ``/`` and ``posixpath.normpath`` so ``dist/../src/x`` and ``C:\repo\x``
become ``src/x`` and ``C:/repo/x`` (``SPEC.md`` §25.1). Globs match a target or any
segment-suffix of it, which deliberately over-matches because globs only ever feed
``ASK`` / ``DENY`` decisions.

Exclusions are the loosening direction, so they stay strict: a literal path value has its
``\`` separators converted before the excludability check on Windows only (on POSIX ``\``
is a legal file-name character), and a ``\`` left in a shell word always blocks exclusion.
"""

from __future__ import annotations

import posixpath
import re
import shlex
import sys
from collections.abc import Iterable, Mapping
from typing import Any, Final

PATH_KEYS: Final = ("file_path", "path", "notebook_path")
_OPERATOR_CHARS: Final = frozenset("();<>|&")
_REDIRECT_CHARS: Final = frozenset("<>")
_WORD_BREAKS: Final = frozenset(" \t\n;&|()<>")
#: Expansions, here-documents and compound commands whose quoting ``command_words`` cannot follow.
_UNPARSED: Final = re.compile(r"\$['({\[]|`|<<|\[\[|\(\(")
_ASSIGNMENT_RE: Final = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
# Raw words containing shell expansion syntax can never be excluded (SPEC §8.1).
_EXPANSION_CHARS: Final = frozenset("$`{}[]*?~\\")


def payload_path(payload: Mapping[str, Any]) -> str | None:
    r"""Return the first path-like value of ``payload``.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Action payload.

    Returns
    -------
    str or None
        Value of ``file_path``, ``path``, or ``notebook_path``, if any is a string. On
        Windows (``sys.platform == "win32"``) its ``\`` separators become ``/``, since the
        value is a literal path rather than a shell word (``SPEC.md`` §25.1).
    """
    for key in PATH_KEYS:
        value = payload.get(key)
        if isinstance(value, str):
            return value.replace("\\", "/") if sys.platform == "win32" else value
    return None


def normalize_target(target: str) -> str:
    r"""Normalize a path-like target (``\`` -> ``/``, ``posixpath.normpath``, no leading ``./``).

    Converting ``\`` on every OS only widens matches, which feed ``ASK`` / ``DENY`` alone
    (``SPEC.md`` §25.1); exclusions check the raw word first (``is_excludable``).

    Parameters
    ----------
    target : str
        Raw target string.

    Returns
    -------
    str
        Normalized target.
    """
    return posixpath.normpath(target.replace("\\", "/"))


def _strip_comments(command: str) -> tuple[str, str]:
    r"""Remove shell comments; also return the text before the last one (``""`` if none).

    As in a POSIX shell, an unquoted ``#`` starts a comment only at the start of a word, and the
    comment ends before the next newline. Only a blank, a newline or an operator ends a word:
    ``\r`` and other Unicode spaces do not.
    """
    kept: list[str] = []
    last = 0
    quote = ""
    word_start = True
    index = 0
    while index < len(command):
        char = command[index]
        if char == "\\" and quote != "'":
            escaped = command[index : index + 2]
            kept.append(escaped)
            index += 2
            if escaped != "\\\n":  # a line continuation leaves the word state as it was
                word_start = False
            continue
        if char == "#" and not quote and word_start:
            last = index
            end = command.find("\n", index)
            if end < 0:
                break
            index = end
            continue
        if quote:
            quote = "" if char == quote else quote
        elif char in "'\"":
            quote = char
        kept.append(char)
        word_start = not quote and char in _WORD_BREAKS
        index += 1
    return "".join(kept), command[:last]


def _lex(command: str) -> list[str]:
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""  # shlex would treat a ``#`` inside a word as a comment, too
    try:
        return list(lexer)
    except ValueError:
        return command.split()


def command_words(command: str) -> list[str]:
    """Split a shell command into words and operators, leaving out comments (``SPEC.md`` §7.5.1).

    Where this reading could differ from a shell's, the words of the other reading follow after
    a ``;``: the text with its comments, after a construct such as ``$(...)`` that is not parsed
    here, and the text with its line continuations joined. More words only widen matches.

    Parameters
    ----------
    command : str
        Shell command text.

    Returns
    -------
    list[str]
        Words with quotes resolved, and operator tokens.
    """
    readings: list[str] = []
    for text in dict.fromkeys((command, command.replace("\\\n", ""))):
        stripped, before = _strip_comments(text)
        readings.append(stripped)
        if _UNPARSED.search(before):
            readings.append(text)
    words: list[str] = []
    for reading in dict.fromkeys(readings):
        if words:
            words.append(";")
        words.extend(_lex(reading))
    return words


def _word_target(word: str) -> str | None:
    if not word or all(char in _OPERATOR_CHARS for char in word):
        return None
    if word.startswith("-"):
        _, sep, value = word.partition("=")
        return value if sep and value else None
    name, sep, value = word.partition("=")
    if sep and _ASSIGNMENT_RE.fullmatch(name):
        return value or None
    return word


def event_targets(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """Extract the normalized targets of an action payload.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Action payload.

    Returns
    -------
    tuple[str, ...]
        The payload path (if any) followed by every non-option word of
        ``payload["command"]`` (for ``--opt=value`` / ``KEY=value`` only the
        value), all normalized and de-duplicated in order.
    """
    raw: list[str] = []
    path = payload_path(payload)
    if path:
        raw.append(path)
    command = payload.get("command")
    if isinstance(command, str):
        for word in command_words(command):
            target = _word_target(word)
            if target is not None:
                raw.append(target)
        raw.extend(_literal_backslash_targets(command))
    return tuple(dict.fromkeys(normalize_target(target) for target in raw))


def _literal_backslash_targets(command: str) -> list[str]:
    r"""Return whitespace-split words containing ``\`` as literal paths (``SPEC.md`` §25.1).

    POSIX ``shlex`` consumes unquoted ``\`` escapes, but shells such as PowerShell keep them, so
    ``Remove-Item C:\repo\gate.yaml`` must also yield ``C:\repo\gate.yaml``. These extra
    targets only widen matching (``ASK`` / ``DENY``); exclusions never see them.
    """
    targets: list[str] = []
    for word in command.split():
        if "\\" not in word:
            continue
        target = _word_target(word.strip("'\"();|&<>"))
        if target is not None:
            targets.append(target)
    return targets


def compile_glob(glob: str) -> re.Pattern[str]:
    """Compile a path glob (``**``, ``*``, ``?``) into an anchored regex.

    Parameters
    ----------
    glob : str
        Glob such as ``src/**`` or ``**/secrets.env``.

    Returns
    -------
    re.Pattern[str]
        Pattern intended for ``fullmatch``.
    """
    out: list[str] = []
    i, n = 0, len(glob)
    while i < n:
        if glob.startswith("**/", i):
            out.append("(?:[^/]*/)*")
            i += 3
        elif glob.startswith("/**", i) and i + 3 == n:
            out.append("(?:/.*)?")
            i += 3
        elif glob.startswith("**", i):
            out.append(".*")
            i += 2
        elif glob[i] == "*":
            out.append("[^/]*")
            i += 1
        elif glob[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(glob[i]))
            i += 1
    return re.compile("".join(out))


def segment_suffixes(target: str) -> tuple[str, ...]:
    """Return ``target`` and every suffix starting at a path-segment boundary.

    Parameters
    ----------
    target : str
        Normalized target.

    Returns
    -------
    tuple[str, ...]
        E.g. ``("/a/b", "a/b", "b")`` for ``"/a/b"``.
    """
    segments = target.split("/")
    suffixes = ["/".join(segments[i:]) for i in range(len(segments))]
    return tuple(suffix for suffix in suffixes if suffix)


def glob_matches(patterns: Iterable[re.Pattern[str]], target: str) -> bool:
    """Return whether any compiled glob matches ``target`` or a segment-suffix of it.

    Parameters
    ----------
    patterns : Iterable[re.Pattern[str]]
        Patterns from ``compile_glob``.
    target : str
        Normalized target.

    Returns
    -------
    bool
        ``True`` on any match.
    """
    suffixes = segment_suffixes(target)
    return any(p.fullmatch(suffix) for p in patterns for suffix in suffixes)


def _is_segment_suffix(short: str, long: str) -> bool:
    return short == long or long.endswith("/" + short.lstrip("/"))


def paths_related(first: str, second: str) -> bool:
    r"""Return whether either normalized path is a segment-suffix of the other.

    Parameters
    ----------
    first : str
        Normalized path.
    second : str
        Normalized path.

    Returns
    -------
    bool
        ``True`` if the paths may denote the same resource. ``\`` separators count as
        ``/`` (``SPEC.md`` §25.1).
    """
    first, second = first.replace("\\", "/"), second.replace("\\", "/")
    return _is_segment_suffix(first, second) or _is_segment_suffix(second, first)


def directory_contains(directory: str, path: str) -> bool:
    """Return whether ``directory`` is a proper ancestor directory of ``path`` (``SPEC.md`` §9.11).

    Parameters
    ----------
    directory : str
        Candidate ancestor (an event target), e.g. ``notes/`` or ``.``.
    path : str
        Resource path from the ledger, relative or absolute.

    Returns
    -------
    bool
        ``True`` if ``directory`` is ``.`` or ``/`` (they contain every resource), or if some
        proper ancestor of ``path`` is segment-suffix related to ``directory``.
    """
    directory = normalize_target(directory)
    if directory in (".", "/"):
        return True
    parent = posixpath.dirname(normalize_target(path))
    while parent not in ("", ".", "/"):
        if paths_related(parent, directory):
            return True
        parent = posixpath.dirname(parent)
    return False


# One shell bracket class, e.g. ``[pq]``, ``[!q]``, ``[]a]``; never spans a ``/``.
_BRACKET_RE: Final = re.compile(r"\[[!^]?\]?[^\]/]*\]")
_CLASS_ESCAPES: Final = frozenset("\\[]^")


def _has_wildcard(word: str) -> bool:
    return "*" in word or "?" in word or _BRACKET_RE.search(word) is not None


def _shell_segment_regex(segment: str) -> str:
    out: list[str] = []
    index = 0
    while index < len(segment):
        char = segment[index]
        bracket = _BRACKET_RE.match(segment, index) if char == "[" else None
        if bracket is not None:
            body = bracket.group()[1:-1]
            negate = body[:1] in ("!", "^")
            members = "".join(
                "\\" + c if c in _CLASS_ESCAPES else c for c in (body[1:] if negate else body)
            )
            out.append(f"[^/{members}]" if negate else f"[{members}]")
            index = bracket.end()
            continue
        if char == "*":
            out.append("[^/]*")
        elif char == "?":
            out.append("[^/]")
        else:
            out.append(re.escape(char))
        index += 1
    return "".join(out)


def _compile_shell_glob(pattern: str) -> re.Pattern[str]:
    segments = pattern.split("/")
    out: list[str] = []
    for index, segment in enumerate(segments):
        last = index == len(segments) - 1
        if segment == "**":
            out.append(".*" if last else "(?:[^/]+/)*")
        else:
            out.append(_shell_segment_regex(segment) + ("" if last else "/"))
    return re.compile("".join(out))


def glob_target_matches(pattern: str, path: str) -> bool:
    """Return whether wildcard target ``pattern`` can expand to ``path`` (``SPEC.md`` §9.11).

    Parameters
    ----------
    pattern : str
        Target word with shell wildcards (``*``, ``?``, ``[...]``, ``**`` segments).
    path : str
        Resource path from the ledger, relative or absolute.

    Returns
    -------
    bool
        ``True`` if the pattern matches ``path`` or one of its proper ancestor directories
        (full or segment-suffix match), or if its last segment is a bare ``*`` / ``**`` and
        ``path`` lies under the pattern's fixed prefix. Always ``False`` for a pattern
        without wildcards (``paths_related`` / ``directory_contains`` cover those).
    """
    pattern = normalize_target(pattern)
    if not _has_wildcard(pattern):
        return False
    path = normalize_target(path)
    regex = _compile_shell_glob(pattern)
    candidates = [path]
    parent = posixpath.dirname(path)
    while parent not in ("", ".", "/"):
        candidates.append(parent)
        parent = posixpath.dirname(parent)
    if any(regex.fullmatch(suffix) for c in candidates for suffix in segment_suffixes(c)):
        return True
    segments = pattern.split("/")
    if segments[-1] not in ("*", "**"):
        return False
    fixed: list[str] = []
    for segment in segments:
        if _has_wildcard(segment):
            break
        fixed.append(segment)
    prefix = "/".join(fixed) or ("/" if pattern.startswith("/") else ".")
    return directory_contains(prefix, path)


# --------------------------------------------------------------------------- v0.2.1 exclusions


def _is_operator(word: str) -> bool:
    return bool(word) and all(char in _OPERATOR_CHARS for char in word)


def _is_assignment(word: str) -> bool:
    name, sep, _ = word.partition("=")
    return bool(sep) and not word.startswith("-") and _ASSIGNMENT_RE.fullmatch(name) is not None


def operand_words(payload: Mapping[str, Any]) -> tuple[str, ...]:
    """Return the raw (un-normalized) operand targets of an action payload.

    Operands are the payload path plus every target word of ``payload["command"]``
    except *command words*: the first non-assignment word of the command and of every
    segment that follows a shell operator token without ``<`` / ``>``. Words after a
    redirection operator are always operands. Misclassifying a command word as an
    operand is the safe direction (``SPEC.md`` §8.1).

    Parameters
    ----------
    payload : Mapping[str, Any]
        Action payload.

    Returns
    -------
    tuple[str, ...]
        Raw operand values (``--opt=value`` / ``KEY=value`` contribute ``value``).
    """
    raw: list[str] = []
    path = payload_path(payload)
    if path:
        raw.append(path)
    command = payload.get("command")
    if not isinstance(command, str):
        return tuple(raw)
    expect_command = True
    force_operand = False
    for word in command_words(command):
        if _is_operator(word):
            if any(char in _REDIRECT_CHARS for char in word):
                force_operand = True
            else:
                expect_command, force_operand = True, False
            continue
        target = _word_target(word)
        if expect_command and not force_operand:
            if _is_assignment(word):
                if target is not None:
                    raw.append(target)
                continue
            expect_command = False
            continue
        force_operand = False
        if target is not None:
            raw.append(target)
    return tuple(raw)


def is_excludable(raw: str) -> bool:
    """Return whether a raw target word may be excluded at all.

    Parameters
    ----------
    raw : str
        Target word as written (before normalization).

    Returns
    -------
    bool
        ``False`` if it contains shell expansion syntax or a ``..`` path segment.
    """
    if not raw or any(char in _EXPANSION_CHARS for char in raw):
        return False
    return ".." not in raw.split("/")


def is_excluded(raw: str, patterns: Iterable[re.Pattern[str]]) -> bool:
    """Return whether a raw target is excluded by anchored exclusion globs.

    Parameters
    ----------
    raw : str
        Target word as written.
    patterns : Iterable[re.Pattern[str]]
        Compiled exclusion globs (matched against the whole normalized target only).

    Returns
    -------
    bool
        ``True`` only for an excludable target fully matched by some glob.
    """
    if not is_excludable(raw):
        return False
    target = normalize_target(raw)
    return any(pattern.fullmatch(target) for pattern in patterns)


def remaining_targets(
    payload: Mapping[str, Any], patterns: Iterable[re.Pattern[str]]
) -> tuple[str, ...]:
    """Return the normalized operand targets that are not excluded.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Action payload.
    patterns : Iterable[re.Pattern[str]]
        Compiled exclusion globs.

    Returns
    -------
    tuple[str, ...]
        De-duplicated normalized operands surviving the exclusions.
    """
    globs = tuple(patterns)
    kept = (normalize_target(raw) for raw in operand_words(payload) if not is_excluded(raw, globs))
    return tuple(dict.fromkeys(kept))


def excluded_targets(
    payload: Mapping[str, Any], patterns: Iterable[re.Pattern[str]]
) -> frozenset[str]:
    """Return normalized targets of which every raw occurrence is excluded.

    Parameters
    ----------
    payload : Mapping[str, Any]
        Action payload.
    patterns : Iterable[re.Pattern[str]]
        Compiled exclusion globs.

    Returns
    -------
    frozenset[str]
        Normalized targets that static taggers must not label.
    """
    globs = tuple(patterns)
    raw: list[str] = []
    path = payload_path(payload)
    if path:
        raw.append(path)
    command = payload.get("command")
    if isinstance(command, str):
        raw.extend(t for t in map(_word_target, command_words(command)) if t is not None)
    excluded: set[str] = set()
    kept: set[str] = set()
    for word in raw:
        (excluded if is_excluded(word, globs) else kept).add(normalize_target(word))
    return frozenset(excluded - kept)
