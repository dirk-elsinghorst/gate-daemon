"""Argument validators shared by the ``gate`` subcommands."""

from __future__ import annotations

import argparse
import os
from typing import Final
from urllib.parse import urlsplit

__all__ = [
    "DAEMON_URL",
    "LOOPBACK_HOSTS",
    "agent_shell",
    "api_url",
    "daemon_url",
    "display_url",
    "env_is_set",
]

DAEMON_URL: Final = "http://127.0.0.1:8000"
LOOPBACK_HOSTS: Final = frozenset({"localhost", "127.0.0.1", "::1"})
_UNSET: Final = frozenset({"", "0", "false"})


def env_is_set(name: str) -> bool:
    """Return whether an environment flag is set (not empty, ``0`` or ``false``).

    Parameters
    ----------
    name : str
        Variable name.

    Returns
    -------
    bool
        ``True`` for any other value.
    """
    return os.environ.get(name, "").strip().lower() not in _UNSET


def agent_shell() -> str | None:
    """Return the variable that marks this shell as a coding agent's, if any (§28.2).

    Returns
    -------
    str or None
        ``CLAUDECODE`` or ``GEMINI_CLI``.
    """
    return next((name for name in ("CLAUDECODE", "GEMINI_CLI") if env_is_set(name)), None)


def api_url(value: str) -> str:
    """Accept ``https://`` URLs, or ``http://`` to a loopback host only.

    Parameters
    ----------
    value : str
        Candidate URL.

    Returns
    -------
    str
        ``value``, unchanged.

    Raises
    ------
    argparse.ArgumentTypeError
        Otherwise.
    """
    parts = urlsplit(value)
    if parts.scheme == "https" and parts.netloc:
        return value
    if parts.scheme == "http" and parts.hostname in LOOPBACK_HOSTS:
        return value
    raise argparse.ArgumentTypeError(
        "must be https://..., or http:// to localhost/127.0.0.1/[::1] (keys are never sent "
        "over plaintext HTTP to remote hosts)"
    )


def daemon_url(value: str) -> str:
    """Validate ``--daemon-url``: ``http(s)://host[:port]`` with no path, query or fragment.

    Parameters
    ----------
    value : str
        Candidate URL.

    Returns
    -------
    str
        ``scheme://host[:port]``.

    Raises
    ------
    argparse.ArgumentTypeError
        If it has any other shape.
    """
    try:
        parts = urlsplit(value)
        host = parts.hostname
        _ = parts.port
    except ValueError:
        raise argparse.ArgumentTypeError("--daemon-url is not a valid URL") from None
    if parts.scheme not in ("http", "https") or not host:
        raise argparse.ArgumentTypeError("--daemon-url must be an http:// or https:// URL")
    if parts.path not in ("", "/") or parts.query or parts.fragment or "@" in parts.netloc:
        raise argparse.ArgumentTypeError("--daemon-url must not have a path, query or credentials")
    return f"{parts.scheme}://{parts.netloc}"


def display_url(value: str) -> str:
    """Return a URL without credentials, query and fragment, fit for printing.

    Parameters
    ----------
    value : str
        Any text found in a configuration.

    Returns
    -------
    str
        The reduced URL, or ``(invalid URL)``.
    """
    try:
        parts = urlsplit(value)
    except ValueError:
        return "(invalid URL)"
    if not parts.scheme or not parts.netloc:
        return "(invalid URL)"
    return f"{parts.scheme}://{parts.netloc.rpartition('@')[2]}{parts.path}"
