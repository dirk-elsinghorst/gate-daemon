"""Reading answers for ``gate setup``, with Tab completion (``SPEC.md`` §28.5).

Uses the standard library's ``readline`` where it exists (Linux and macOS, with GNU readline or
libedit). Without it (Windows), or without a terminal, prompts work the same, minus Tab.
"""

from __future__ import annotations

import contextlib
import sys
from collections.abc import Iterator, Sequence
from typing import Any, Final

__all__ = ["completion", "read_line"]

#: Choices contain ``-``, so only blanks and commas separate words.
_DELIMITERS: Final = " \t\n,"


def _readline() -> Any:
    """Return the ``readline`` module if ``input()`` is going to use it, else ``None``."""
    # ``input()`` needs a terminal on both sides. Merely importing readline with a redirected
    # stdout can print an escape sequence into it, so check first.
    if not all(stream is not None and stream.isatty() for stream in (sys.stdin, sys.stdout)):
        return None
    try:
        import readline
    except ImportError:
        return None
    return readline


@contextlib.contextmanager
def completion(readline: Any, choices: Sequence[str]) -> Iterator[None]:
    """Let Tab complete ``choices``, then restore the previous completer and delimiters.

    Parameters
    ----------
    readline : module or None
        The ``readline`` module; ``None`` makes this a no-op.
    choices : Sequence[str]
        Valid answers, matched by case-insensitive prefix. Empty: Tab does nothing.

    Yields
    ------
    None
        With the completer installed.
    """
    if readline is None:
        yield
        return

    def complete(text: str, state: int) -> str | None:
        matches = [choice for choice in choices if choice.lower().startswith(text.lower())]
        return matches[state] if state < len(matches) else None

    libedit = "libedit" in (readline.__doc__ or "") or (
        getattr(readline, "backend", "") == "editline"
    )
    completer, delimiters = readline.get_completer(), readline.get_completer_delims()
    try:
        readline.set_completer(complete)
        readline.set_completer_delims(_DELIMITERS)
        readline.parse_and_bind("bind ^I rl_complete" if libedit else "tab: complete")
        yield
    finally:
        readline.set_completer(completer)
        readline.set_completer_delims(delimiters)


def read_line(prompt: str, choices: Sequence[str] = ()) -> str:
    """Ask for one line.

    Parameters
    ----------
    prompt : str
        Text shown before the answer.
    choices : Sequence[str]
        Answers that Tab completes.

    Returns
    -------
    str
        The answer without surrounding blanks.
    """
    readline = _readline()
    if readline is None:
        print(prompt, end="", file=sys.stderr, flush=True)
        return input().strip()
    # readline redraws the whole line, so it has to know the prompt. It writes to stdout, which
    # is a terminal here: a redirected stdout never gets a prompt.
    with completion(readline, choices):
        return input(prompt).strip()
