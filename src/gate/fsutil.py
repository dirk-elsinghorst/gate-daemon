"""Small filesystem helpers shared by the ``gate`` CLI."""

from __future__ import annotations

import hashlib
import os
import stat
import sys
import tempfile
from collections.abc import Sequence
from pathlib import Path

__all__ = ["atomic_write", "file_digest", "readonly_hint"]


def file_digest(path: Path) -> str:
    """Return the SHA-256 of a config file.

    Parameters
    ----------
    path : Path
        File to hash.

    Returns
    -------
    str
        64 hex digits, ``"none"`` if the file does not exist, or ``"unreadable"``.
    """
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return "none"
    except OSError:
        return "unreadable"


def _discard(tmp: str) -> None:
    """Best-effort removal of the temp file; never raises, so it never masks the real error.

    The temp file may already carry a read-only ``mode`` (e.g. ``0444``), which Windows refuses
    to delete, so its write bit is restored first.
    """
    try:
        os.chmod(tmp, stat.S_IWRITE | stat.S_IREAD)
    except OSError:
        pass
    try:
        os.unlink(tmp)
    except OSError:
        pass


def _replace_readonly(tmp: str, path: Path, error: PermissionError) -> None:
    """Retry ``os.replace`` once over a read-only ``path`` (``SPEC.md`` §25.2).

    Windows refuses to replace a file without ``S_IWRITE``. The bit is added only right
    before the single retry; if the retry fails too, the original mode is put back and a
    ``PermissionError`` naming ``path`` is raised.
    """
    try:
        original = path.stat().st_mode
    except OSError:
        raise error from None
    if original & stat.S_IWRITE:
        raise error
    os.chmod(path, stat.S_IMODE(original) | stat.S_IWRITE)
    try:
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.chmod(path, stat.S_IMODE(original))
        except OSError:
            pass
        raise PermissionError(
            exc.errno if exc.errno is not None else 13,
            f"cannot replace {path}: another process may hold it open ({type(exc).__name__})",
        ) from None


def atomic_write(path: Path, data: str | bytes, mode: int = 0o644) -> None:
    """Write ``data`` to ``path`` atomically via a temp file and ``os.replace``.

    A read-only (e.g. ``0444``) target is replaced too. On POSIX only the directory must be
    writable; on Windows, where ``os.replace`` refuses a read-only destination, the
    destination's write bit is added just before one retry (``SPEC.md`` §25.2).

    Parameters
    ----------
    path : Path
        Destination file (its parent directories are created).
    data : str or bytes
        Contents; text is encoded as UTF-8.
    mode : int
        Permission bits of the written file.

    Raises
    ------
    PermissionError
        If the destination cannot be replaced even after clearing its read-only bit (for
        example while another process holds it open); it is then left untouched.
    """
    payload = data.encode("utf-8") if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.chmod(tmp, mode)
        try:
            os.replace(tmp, path)
        except PermissionError as error:
            _replace_readonly(tmp, path, error)
    except BaseException:
        _discard(tmp)
        raise


def readonly_hint(paths: Sequence[Path | str], platform: str | None = None) -> list[str]:
    """Return the OS-accurate command lines that make ``paths`` read-only (``SPEC.md`` §25.3).

    Parameters
    ----------
    paths : Sequence[Path or str]
        Files to protect.
    platform : str or None
        ``sys.platform`` value (default: the running platform).

    Returns
    -------
    list[str]
        ``["chmod 444 ..."]`` on POSIX. On Windows, ``attrib +R ...`` plus a note that the
        read-only attribute does not isolate users (NTFS ACLs via ``icacls`` do).
    """
    names = " ".join(str(path) for path in paths)
    if (platform if platform is not None else sys.platform) != "win32":
        return [f"chmod 444 {names}"]
    return [
        f"attrib +R {names}",
        "# the read-only attribute does not isolate users; use NTFS ACLs (icacls) for that",
    ]
