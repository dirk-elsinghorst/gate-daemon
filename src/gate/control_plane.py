r"""Which actions reach for the admin control plane (``SPEC.md`` §29.2).

Transport-agnostic and pure text matching: it sees what an action names, not what a program does
at run time. It covers ``<config_dir>/run`` (the admin token and the halt state) and the ``gate``
commands that stop, resume or unfreeze agents.

Unlike policy rules, these checks also read shell comments: there is no reason for an agent to
name the control plane at all.
"""

from __future__ import annotations

import fnmatch
import os
import posixpath
import re
import shlex
from collections.abc import Iterator, Mapping
from pathlib import Path
from typing import Any, Final

from gate.admin_token import TOKEN_FILE
from gate.halt import HALT_FILE
from gate.providers import config_dir
from gate.targets import PATH_KEYS, command_words

__all__ = ["RUN_DIR", "touches_control_plane"]

RUN_DIR: Final = "run"
_PATH_LIKE_KEYS: Final = frozenset({*PATH_KEYS, "glob"})
_CONTENT_SEARCH_TOOLS: Final = frozenset({"Grep"})
_PROGRAMS: Final = frozenset({"gate", "gate.exe", "gate.cli"})
_CONTROL_VERBS: Final = frozenset({"stop", "resume", "session"})
_NESTED_OPTION: Final = re.compile(r"-[a-z]*c|-command|/c|eval", re.IGNORECASE)
_VARIABLE: Final = re.compile(r"\$\{(\w+)\}|\$env:(\w+)|\$(\w+)|%(\w+)%", re.IGNORECASE)
_BRACES: Final = re.compile(r"\{[^{}/]*\}")
_WILDCARD: Final = re.compile(r"[*?\[]")
_ASSIGNED: Final = re.compile(r"(?:-{0,2}[\w-]+=)(.+)")
_LOOKS_ROOTED: Final = re.compile(r"[/~$%\\]|[A-Za-z]:[/\\]")
_MSYS_DRIVE: Final = re.compile(r"/([a-z])(/.*)?")
_ROOTED_DRIVE: Final = re.compile(r"/[a-z]:(/|$)")
_MAX_NESTING: Final = 4
#: Literal characters of ``admin.token`` a relative wildcard needs to count (``dist/*`` has none).
_MIN_LITERALS: Final = 3
#: Length of the run directory's tail that identifies it in a relative path.
_TAIL_SEGMENTS: Final = 3


def _expand(text: str) -> str:
    def value(match: re.Match[str]) -> str:
        name = next(group for group in match.groups() if group)
        return os.environ.get(name, match.group(0))

    return os.path.expanduser(_VARIABLE.sub(value, text))


def _normalize(text: str) -> str:
    r"""Return ``text`` lower-cased, with ``/`` separators and a plain drive or root prefix."""
    path = text.replace("\\", "/")
    for prefix in ("//?/", "//./"):
        path = path.removeprefix(prefix)
    path = posixpath.normpath(path).lower()
    if path.startswith("//"):
        path = path[1:]
    return path[1:] if _ROOTED_DRIVE.match(path) else path


def _roots() -> set[str]:
    """Return the config directory as configured and with symlinks resolved."""
    configured = config_dir(os.environ)
    roots = {_normalize(str(configured.absolute()))}
    try:
        roots.add(_normalize(str(Path(configured).resolve())))
    except (OSError, RuntimeError):  # unreadable parent or symlink loop
        pass
    return roots


def _split(command: str) -> list[str]:
    command = command.replace("\\\r\n", "").replace("\\\n", "")  # line continuations
    lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
    lexer.whitespace_split = True
    lexer.commenters = ""
    try:
        words = list(lexer)
    except ValueError:  # unbalanced quotes
        words = [word.strip("'\"") for word in command.split()]
    if "\\" in command:  # POSIX splitting eats the separators of C:\...
        words.extend(word.strip("'\"();|&<>") for word in command.split() if "\\" in word)
    return words


def _commands(command: str, depth: int = 0) -> Iterator[list[str]]:
    """Yield the words of ``command`` and of every command nested in a ``-c`` argument."""
    words = [*_split(command), ";", *command_words(command)]
    yield words
    if depth < _MAX_NESTING:
        for option, argument in zip(words, words[1:], strict=False):
            if _NESTED_OPTION.fullmatch(option):
                yield from _commands(argument, depth + 1)


def _is_control(words: list[str]) -> bool:
    return any(
        verb in _CONTROL_VERBS and re.split(r"[/\\]", program.strip("`").lower())[-1] in _PROGRAMS
        for program, verb in zip(words, words[1:], strict=False)
    )


def _wildcard_hits(path: str, roots: set[str]) -> bool:
    pattern = _BRACES.sub("*", path)
    if not _WILDCARD.search(pattern):
        return False
    parts = pattern.split("/")
    if posixpath.isabs(pattern) or pattern[1:3] == ":/":
        for root in roots:
            run = f"{root}/{RUN_DIR}"
            for candidate in (root, run, f"{run}/{TOKEN_FILE}", f"{run}/{HALT_FILE}"):
                names = candidate.split("/")
                if len(names) == len(parts) and all(map(fnmatch.fnmatchcase, names, parts)):
                    return True
            depth = len(run.split("/"))  # run/<anything>, however deep
            if len(parts) > depth and all(map(fnmatch.fnmatchcase, run.split("/"), parts[:depth])):
                return True
    literals = re.sub(r"\[[^\]]*\]|[*?\[]", "", parts[-1])
    return len(literals) >= _MIN_LITERALS and fnmatch.fnmatchcase(TOKEN_FILE, parts[-1])


def _is_protected(text: str, roots: set[str]) -> bool:
    path = _normalize(_expand(text))
    if posixpath.basename(path) == TOKEN_FILE:
        return True
    drive = _MSYS_DRIVE.fullmatch(path)  # Git Bash spells C:/x as /c/x
    spellings = {path, f"{drive.group(1)}:{drive.group(2) or '/'}"} if drive else {path}
    for root in roots:
        run = f"{root}/{RUN_DIR}"
        for spelling in spellings:
            if spelling in (root, run) or spelling.startswith(f"{run}/"):
                return True
        tail = "/".join(run.split("/")[-_TAIL_SEGMENTS:])
        if not posixpath.isabs(path) and f"/{tail}/" in f"/{path}/":
            return True
    return any(_wildcard_hits(spelling, roots) for spelling in spellings)


def _contains_root(text: str, roots: set[str]) -> bool:
    path = _normalize(_expand(text)).rstrip("/")
    rooted = path == "" or posixpath.isabs(path) or path[1:2] == ":"
    return rooted and any(root.startswith(f"{path}/") for root in roots)


def _strings(value: Any) -> Iterator[str]:
    if isinstance(value, str):
        yield value
    elif isinstance(value, Mapping):
        for item in value.values():
            yield from _strings(item)
    elif isinstance(value, list | tuple):
        for item in value:
            yield from _strings(item)


def _named_paths(payload: Mapping[str, Any]) -> Iterator[str]:
    """Yield the path arguments, plus any other single-line argument that is a rooted path."""
    for key, value in payload.items():
        if key == "command" and isinstance(value, str):
            continue
        if key in _PATH_LIKE_KEYS and isinstance(value, str):
            yield value
        elif key != "pattern":
            for text in _strings(value):
                if "\n" not in text and _LOOKS_ROOTED.match(text):
                    yield text


def touches_control_plane(action: str, payload: Mapping[str, Any]) -> bool:
    """Return whether an action names the run directory, the token or a control command.

    Parameters
    ----------
    action : str
        Tool name.
    payload : Mapping[str, Any]
        Tool arguments.

    Returns
    -------
    bool
        ``True`` if the action must be denied.
    """
    roots = _roots()
    if any(_is_protected(text, roots) for text in _named_paths(payload)):
        return True
    if action in _CONTENT_SEARCH_TOOLS:
        searched = (payload.get(key) for key in PATH_KEYS)
        if any(isinstance(text, str) and text and _contains_root(text, roots) for text in searched):
            return True
    command = payload.get("command")
    if not isinstance(command, str):
        return False
    for words in _commands(command):
        if _is_control(words):
            return True
        for word in words:
            assigned = _ASSIGNED.fullmatch(word)
            if _is_protected(word, roots) or (
                assigned is not None and _is_protected(assigned.group(1), roots)
            ):
                return True
    return False
