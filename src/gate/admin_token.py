"""The per-boot token of the local admin control plane (``SPEC.md`` §29.1).

Whoever can read ``<config_dir>/run/admin.token`` may stop and resume the agents. The token is
written with owner-only permissions, never logged, and denied to agents by
``gate.control_plane``.
"""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Final

from gate.fsutil import atomic_write

__all__ = ["TOKEN_FILE", "create_token", "read_token", "remove_token"]

TOKEN_FILE: Final = "admin.token"  # noqa: S105  # a file name
_TOKEN_BYTES: Final = 32


def create_token(run_dir: Path) -> str:
    """Generate a token and write it to ``run_dir``, replacing any earlier one.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.

    Returns
    -------
    str
        The new token.

    Raises
    ------
    OSError
        If the file cannot be written.
    """
    token = secrets.token_urlsafe(_TOKEN_BYTES)
    atomic_write(run_dir / TOKEN_FILE, (token + "\n").encode("ascii"), 0o600)
    return token


def read_token(run_dir: Path) -> str | None:
    """Return the current token, or ``None`` if there is none that can be read.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.

    Returns
    -------
    str or None
        The token.
    """
    try:
        token = (run_dir / TOKEN_FILE).read_text(encoding="ascii").strip()
    except (OSError, ValueError):
        return None
    return token or None


def remove_token(run_dir: Path, token: str) -> None:
    """Delete the token file if it still holds ``token``; never raise for a file in use.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.
    token : str
        This daemon's own token; a newer daemon's file is left alone.
    """
    if read_token(run_dir) != token:
        return
    try:
        (run_dir / TOKEN_FILE).unlink(missing_ok=True)
    except OSError:  # e.g. held open on Windows; a stale token opens nothing
        return
