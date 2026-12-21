"""Read-only probe transports (Policy Information Points) and their per-session cache.

Three transports share one outcome contract (``SPEC.md`` §7.6, §17): ``0`` passes, a non-zero
``int`` is flagged, ``None`` failed (the caller fails closed).

- ``subprocess``: ``shell=False``; ``argv`` is static policy text and untrusted data reaches the
  child **only through stdin**. Stdout and stderr are discarded.
- ``plugin``: an in-process callable from the ``gate.probes`` entry-point group (or an injected
  mapping), run in a bounded worker pool under ``timeout_ms``.
- ``http``: a ``POST`` of a fixed JSON envelope to the policy's fixed, SSRF-checked URL; redirects
  are never followed.

Only pass / flagged results are cached, keyed by ``(probe id, sha256(stdin))``; failures are
retried on the next call. Logs name the probe id, transport and error type or HTTP status only:
never content, exception messages, response bodies or headers.
"""

from __future__ import annotations

import concurrent.futures
import hashlib
import json
import logging
import subprocess
from collections.abc import Callable, Mapping
from importlib.metadata import entry_points
from typing import Any, Final, cast

import httpx

from gate.units.policy import Probe

__all__ = [
    "FAILED",
    "PLUGIN_GROUP",
    "ProbePlugin",
    "ProbeRunner",
    "probe_stdin",
    "run_probe_process",
]

FAILED: Final = None
PLUGIN_GROUP: Final = "gate.probes"
#: An in-process probe: ``fn(stdin bytes) -> bool | int`` (``SPEC.md`` §17.1).
ProbePlugin = Callable[[bytes], bool | int]
_PLUGIN_WORKERS: Final = 4
_LOG: Final = logging.getLogger(__name__)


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
        completed = subprocess.run(  # noqa: S603  # admin-locked argv, shell=False, data via stdin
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


def _plugin_outcome(value: Any) -> int | None:
    """Map a plugin's return value to the shared outcome; anything but ``bool`` / ``int`` fails."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    return FAILED


def _http_outcome(response: httpx.Response) -> int | None:
    """Map an HTTP PIP reply to the shared outcome (``SPEC.md`` §17.1)."""
    if not response.is_success:
        return FAILED
    try:
        body = response.json()
    except ValueError:
        return FAILED
    if not isinstance(body, dict):
        return FAILED
    flags = [body[key] for key in ("flagged", "match") if key in body]
    if not flags or not all(isinstance(flag, bool) for flag in flags):
        return FAILED
    return 1 if any(flags) else 0


class ProbeRunner:
    """Executes probes over any transport and caches outcomes per session.

    The cache key is ``(probe id, sha256(stdin))``; raw stdin is never stored.

    Parameters
    ----------
    plugins : Mapping[str, ProbePlugin] or None
        Plugins consulted before the ``gate.probes`` entry points (injectable for tests).
    http_client : httpx.Client or None
        Client for ``http`` probes; a short-lived one is created per call when ``None``.
    """

    def __init__(
        self,
        plugins: Mapping[str, ProbePlugin] | None = None,
        http_client: httpx.Client | None = None,
    ) -> None:
        self._cache: dict[str, dict[tuple[str, str], int]] = {}
        self._plugins: dict[str, ProbePlugin] = dict(plugins or {})
        self._http_client = http_client
        self._pool: concurrent.futures.ThreadPoolExecutor | None = None

    def run(self, session_id: str, probe: Probe, source: Any, *, action: str = "") -> int | None:
        """Return the probe's exit code for ``source``, using the session cache.

        Parameters
        ----------
        session_id : str
            Session whose cache is consulted.
        probe : Probe
            Probe to run.
        source : Any
            Value encoded to stdin via ``probe_stdin``.
        action : str
            The event's action, sent in the ``http`` envelope.

        Returns
        -------
        int or None
            ``0`` (pass), a non-zero ``int`` (flagged), or ``None`` if the probe failed
            (never cached).
        """
        data = probe_stdin(source)
        key = (probe.id, hashlib.sha256(data).hexdigest())
        cache = self._cache.setdefault(session_id, {})
        if key in cache:
            return cache[key]
        if probe.type == "plugin":
            outcome = self._run_plugin(probe, data)
        elif probe.type == "http":
            outcome = self._run_http(probe, data, action)
        else:
            outcome = run_probe_process(probe.argv, data, probe.timeout_ms)
        if outcome is not None:
            cache[key] = outcome
        return outcome

    def _resolve_plugin(self, name: str) -> ProbePlugin | None:
        plugin = self._plugins.get(name)
        if plugin is not None:
            return plugin
        for entry_point in entry_points(group=PLUGIN_GROUP):
            if entry_point.name == name:
                loaded: object = entry_point.load()
                if callable(loaded):
                    resolved = cast(ProbePlugin, loaded)
                    self._plugins[name] = resolved
                    return resolved
        return None

    def _run_plugin(self, probe: Probe, data: bytes) -> int | None:
        try:
            plugin = self._resolve_plugin(probe.plugin or "")
        except Exception as exc:  # an unloadable plugin fails closed
            _LOG.warning("Probe %s: plugin failed to load (%s).", probe.id, type(exc).__name__)
            return FAILED
        if plugin is None:
            _LOG.warning("Probe %s: plugin is not installed; failing closed.", probe.id)
            return FAILED
        if self._pool is None:
            self._pool = concurrent.futures.ThreadPoolExecutor(
                max_workers=_PLUGIN_WORKERS, thread_name_prefix="gate-probe"
            )
        future = self._pool.submit(plugin, data)
        try:
            value = future.result(timeout=probe.timeout_ms / 1000.0)
        except concurrent.futures.TimeoutError:
            _LOG.warning("Probe %s: plugin timed out; failing closed.", probe.id)
            return FAILED
        except Exception as exc:
            _LOG.warning(
                "Probe %s: plugin raised %s; failing closed.", probe.id, type(exc).__name__
            )
            return FAILED
        outcome = _plugin_outcome(value)
        if outcome is FAILED:
            _LOG.warning("Probe %s: plugin returned a non-int value; failing closed.", probe.id)
        return outcome

    def _run_http(self, probe: Probe, data: bytes, action: str) -> int | None:
        envelope = {
            "probe_id": probe.id,
            "action": action,
            "stdin_source": probe.stdin_source,
            "data": data.decode("utf-8", errors="replace"),
        }
        timeout = probe.timeout_ms / 1000.0
        try:
            if self._http_client is not None:
                response = self._post(self._http_client, probe, envelope, timeout)
            else:
                with httpx.Client(timeout=timeout, follow_redirects=False) as client:
                    response = self._post(client, probe, envelope, timeout)
        except Exception as exc:  # timeouts and transport errors fail closed
            _LOG.warning("Probe %s: HTTP PIP failed (%s).", probe.id, type(exc).__name__)
            return FAILED
        outcome = _http_outcome(response)
        if outcome is FAILED:
            _LOG.warning(
                "Probe %s: HTTP PIP reply rejected (status %d); failing closed.",
                probe.id,
                response.status_code,
            )
        return outcome

    @staticmethod
    def _post(
        client: httpx.Client, probe: Probe, envelope: dict[str, str], timeout: float
    ) -> httpx.Response:
        return client.post(
            probe.url or "",
            json=envelope,
            headers=dict(probe.headers),
            timeout=timeout,
            follow_redirects=False,
        )
