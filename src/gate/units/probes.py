"""Shell-free subprocess execution and per-session caching for deterministic probes.

Probes run with ``shell=False``: ``argv`` is static policy text and untrusted
data reaches the child **only through stdin**. Stdout and stderr are discarded,
so probe output can never leak into logs. Only successful runs (an exit code)
are cached; timeouts and OS errors are retried on the next call.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
from typing import Any, Final

from gate.units.policy import Probe

FAILED: Final = None


def probe_stdin(source: Any) -> bytes:
    """Encode a probe's stdin source.

    Parameters
    ----------
    source : Any
        The event payload or result.

    Returns
    -------
    bytes
        UTF-8 text for a ``str``, otherwise canonical JSON
        (``sort_keys=True``, compact separators, ``default=str``).
    """
    if isinstance(source, str):
        return source.encode("utf-8")
    return json.dumps(source, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")


def run_probe_process(argv: tuple[str, ...], data: bytes, timeout_ms: int) -> int | None:
    """Run ``argv`` with ``shell=False``, piping ``data`` to stdin.

    Parameters
    ----------
    argv : tuple[str, ...]
        Command line (never interpreted by a shell).
    data : bytes
        Untrusted input, passed only via stdin.
    timeout_ms : int
        Deadline after which the child is killed.

    Returns
    -------
    int or None
        The exit code, or ``None`` on timeout, OS error, or any other failure.
    """
    try:
        completed = subprocess.run(
            list(argv),
            input=data,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout_ms / 1000.0,
            shell=False,
            check=False,
        )
    except (subprocess.SubprocessError, OSError, ValueError):
        return FAILED
    return completed.returncode


class ProbeRunner:
    """Executes probes and caches exit codes per session.

    The cache key is ``(probe id, sha256(stdin))``; raw stdin is never stored.
    """

    def __init__(self) -> None:
        self._cache: dict[str, dict[tuple[str, str], int]] = {}

    def run(self, session_id: str, probe: Probe, source: Any) -> int | None:
        """Return the probe's exit code for ``source``, using the session cache.

        Parameters
        ----------
        session_id : str
            Session whose cache is consulted.
        probe : Probe
            Probe to run.
        source : Any
            Value encoded to stdin via ``probe_stdin``.

        Returns
        -------
        int or None
            Exit code, or ``None`` if the probe failed (never cached).
        """
        data = probe_stdin(source)
        key = (probe.id, hashlib.sha256(data).hexdigest())
        cache = self._cache.setdefault(session_id, {})
        if key in cache:
            return cache[key]
        exit_code = run_probe_process(probe.argv, data, probe.timeout_ms)
        if exit_code is not None:
            cache[key] = exit_code
        return exit_code
