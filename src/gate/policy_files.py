"""Policy file resolution, Policy Lock status, snapshots and restore (``SPEC.md`` §22.4-§22.6).

Snapshots live in ``<config_dir>/snapshots/<sha256>.yaml`` (mode ``0444``) and hold the
exact policy bytes that ``gate lock`` covered, so ``gate restore`` can put a verified copy
back after tampering. Nothing here reads or writes secrets.
"""

from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Final, Literal

from gate import providers
from gate.fsutil import atomic_write
from gate.main import (
    LOCKFILE_NAME,
    POLICY_DIGEST_ENV,
    lockfile_payload,
    read_lockfile_digest,
)

__all__ = [
    "LockStatus",
    "RestoreError",
    "config_dir",
    "expected_digest",
    "lock_policy",
    "lock_status",
    "resolve_policy",
    "restore_policy",
    "snapshot_path",
    "write_snapshot",
]

SNAPSHOT_DIR: Final = "snapshots"
_HEX64: Final = re.compile(r"[0-9a-f]{64}")
LockStatus = Literal["ok", "mismatch", "malformed", "unlocked", "unreadable"]


class RestoreError(Exception):
    """``gate restore`` cannot proceed; the policy file was left untouched."""


def config_dir() -> Path:
    """Return the user config directory (``$GATE_CONFIG_DIR``, XDG, ``~/.config/gate``).

    Returns
    -------
    Path
        The directory (it may not exist yet).
    """
    return providers.config_dir(os.environ)


def resolve_policy(explicit: str | None) -> Path:
    """Resolve the policy path: ``explicit``, ``$GATE_CONFIG``, ``./gate.yaml``, config dir.

    Parameters
    ----------
    explicit : str or None
        A ``--policy`` argument.

    Returns
    -------
    Path
        Absolute policy path.
    """
    if explicit:
        path = Path(explicit)
    elif os.environ.get("GATE_CONFIG"):
        path = Path(os.environ["GATE_CONFIG"])
    elif Path("gate.yaml").exists():
        path = Path("gate.yaml")
    else:
        path = config_dir() / "gate.yaml"
    return path.absolute()


def _sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def lock_status(policy: Path) -> LockStatus:
    """Return the Policy Lock status of ``policy``, mirroring the daemon (§7.9, §8.3).

    Parameters
    ----------
    policy : Path
        Policy file.

    Returns
    -------
    LockStatus
        ``ok``, ``mismatch``, ``malformed``, ``unlocked`` or ``unreadable``.
    """
    try:
        actual = _sha(policy.read_bytes())
    except OSError:
        return "unreadable"
    expected = os.environ.get(POLICY_DIGEST_ENV)
    if expected is not None:
        return "ok" if expected.strip().lower() == actual else "mismatch"
    lockfile = policy.parent / LOCKFILE_NAME
    if not lockfile.exists():
        return "unlocked"
    try:
        locked = read_lockfile_digest(lockfile)
    except ValueError:
        return "malformed"
    return "ok" if locked == actual else "mismatch"


def snapshot_path(digest: str) -> Path:
    """Return the snapshot location for ``digest``.

    Parameters
    ----------
    digest : str
        Lower-case SHA-256 hex digest.

    Returns
    -------
    Path
        ``<config_dir>/snapshots/<digest>.yaml``.
    """
    return config_dir() / SNAPSHOT_DIR / f"{digest}.yaml"


def write_snapshot(raw: bytes) -> Path:
    """Store a read-only snapshot of ``raw``, keeping a valid existing one.

    Parameters
    ----------
    raw : bytes
        Exact policy bytes.

    Returns
    -------
    Path
        The snapshot path.
    """
    path = snapshot_path(_sha(raw))
    try:
        if _sha(path.read_bytes()) == _sha(raw):
            return path
    except OSError:
        pass
    atomic_write(path, raw, 0o444)
    return path


def lock_policy(policy: Path, raw: bytes) -> tuple[str, Path, Path]:
    """Write ``.gate.lock`` beside ``policy`` and a snapshot of ``raw``.

    Parameters
    ----------
    policy : Path
        Policy file (already validated by the caller).
    raw : bytes
        Its exact bytes.

    Returns
    -------
    tuple[str, Path, Path]
        ``(digest, lockfile, snapshot)``.
    """
    lockfile = policy.parent / LOCKFILE_NAME
    atomic_write(lockfile, lockfile_payload(raw, policy.name))
    return _sha(raw), lockfile, write_snapshot(raw)


def expected_digest(policy: Path) -> str:
    """Return the digest the policy must have: ``GATE_POLICY_SHA256``, else ``.gate.lock``.

    Parameters
    ----------
    policy : Path
        Policy file.

    Returns
    -------
    str
        Lower-case 64-hex digest.

    Raises
    ------
    RestoreError
        If neither is set, or the configured digest or lockfile is malformed.
    """
    configured = os.environ.get(POLICY_DIGEST_ENV)
    if configured is not None:
        digest = configured.strip().lower()
        if not _HEX64.fullmatch(digest):
            raise RestoreError(f"{POLICY_DIGEST_ENV} is not a 64-hex-digit SHA-256")
        return digest
    lockfile = policy.parent / LOCKFILE_NAME
    if not lockfile.exists():
        raise RestoreError(
            f"no {POLICY_DIGEST_ENV} and no {lockfile}: nothing says which policy to restore"
        )
    try:
        return read_lockfile_digest(lockfile)
    except ValueError:
        raise RestoreError(f"{lockfile} is malformed") from None


def restore_policy(policy: Path) -> tuple[str, bool]:
    """Restore ``policy`` from its verified snapshot (fail closed, ``SPEC.md`` §22.6).

    Parameters
    ----------
    policy : Path
        Policy file to restore.

    Returns
    -------
    tuple[str, bool]
        ``(digest, restored)``; ``restored`` is ``False`` when it already matched.

    Raises
    ------
    RestoreError
        If there is no expected digest, or no snapshot with that exact digest.
    """
    digest = expected_digest(policy)
    try:
        if _sha(policy.read_bytes()) == digest:
            return digest, False
    except OSError:
        pass
    snapshot = snapshot_path(digest)
    try:
        data = snapshot.read_bytes()
    except OSError:
        raise RestoreError(f"no snapshot {snapshot}; run `gate lock` on a good policy") from None
    if _sha(data) != digest:
        raise RestoreError(f"snapshot {snapshot} is corrupt (digest mismatch); not restoring")
    atomic_write(policy, data, 0o444)
    return digest, True
