"""Small filesystem helpers shared by the ``gate`` CLI."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

__all__ = ["atomic_write"]


def atomic_write(path: Path, data: str | bytes, mode: int = 0o644) -> None:
    """Write ``data`` to ``path`` atomically via a temp file and ``os.replace``.

    A read-only (e.g. ``0444``) target is replaced too, since only the directory must be
    writable.

    Parameters
    ----------
    path : Path
        Destination file (its parent directories are created).
    data : str or bytes
        Contents; text is encoded as UTF-8.
    mode : int
        Permission bits of the written file.
    """
    payload = data.encode("utf-8") if isinstance(data, str) else data
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise
