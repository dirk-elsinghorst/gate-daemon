"""Background daemon and OS service plumbing for ``gate up`` / ``gate down`` (``SPEC.md`` §22.4).

``Spawner`` and ``Runner`` are the process seams: the CLI never starts a process or a service
manager except through them, so tests inject in-memory fakes. Run state lives in
``<config_dir>/run/gate-daemon.json`` and holds metadata only (pid, address, policy path,
shadow flag, log path); unit files and plists hold no secrets either.
"""

from __future__ import annotations

import json
import os
import plistlib
import shlex
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Final, Protocol

from gate.fsutil import atomic_write

__all__ = [
    "LAUNCHD_LABEL",
    "LOG_FILE",
    "STATE_FILE",
    "SYSTEMD_UNIT",
    "PopenSpawner",
    "Runner",
    "Spawner",
    "daemon_argv",
    "daemon_env",
    "daemon_url",
    "launchd_plist",
    "launchd_plist_path",
    "read_state",
    "remove_state",
    "run_command",
    "service_env",
    "systemd_unit",
    "systemd_unit_path",
    "write_state",
]

STATE_FILE: Final = "gate-daemon.json"
LOG_FILE: Final = "gate-daemon.log"
SYSTEMD_UNIT: Final = "gate-daemon.service"
LAUNCHD_LABEL: Final = "org.gate-framework.gate-daemon"
SHADOW_ENV: Final = "GATE_SHADOW_MODE"
_POLL_S: Final = 0.05

Runner = Callable[[Sequence[str]], int]


class Spawner(Protocol):
    """Starts, probes and stops the detached daemon process."""

    def spawn(
        self, argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, log_path: Path
    ) -> int:
        """Start ``argv`` detached and return its pid.

        Parameters
        ----------
        argv : Sequence[str]
            Command line.
        env : Mapping[str, str]
            Complete environment of the child.
        cwd : Path
            Working directory.
        log_path : Path
            File that receives stdout and stderr (appended).

        Returns
        -------
        int
            The child's pid.
        """
        ...

    def alive(self, pid: int) -> bool:
        """Return whether ``pid`` is running.

        Parameters
        ----------
        pid : int
            Process id.

        Returns
        -------
        bool
            ``True`` if the process exists.
        """
        ...

    def terminate(self, pid: int, *, timeout_s: float) -> None:
        """Stop ``pid`` gracefully, forcibly after ``timeout_s``.

        Parameters
        ----------
        pid : int
            Process id.
        timeout_s : float
            Grace period after ``SIGTERM``.
        """
        ...


class PopenSpawner:
    """Default ``Spawner``: a detached ``subprocess.Popen`` in its own session."""

    def spawn(
        self, argv: Sequence[str], *, env: Mapping[str, str], cwd: Path, log_path: Path
    ) -> int:
        """Start ``argv`` detached with output appended to ``log_path``.

        Parameters
        ----------
        argv : Sequence[str]
            Command line.
        env : Mapping[str, str]
            Complete environment of the child.
        cwd : Path
            Working directory.
        log_path : Path
            Log file.

        Returns
        -------
        int
            The child's pid.
        """
        log_path.parent.mkdir(parents=True, exist_ok=True)
        with log_path.open("ab") as log:
            process = subprocess.Popen(
                list(argv),
                env=dict(env),
                cwd=cwd,
                stdin=subprocess.DEVNULL,
                stdout=log,
                stderr=subprocess.STDOUT,
                start_new_session=True,
            )
        return process.pid

    def alive(self, pid: int) -> bool:
        """Return whether ``pid`` exists (zombies of this process are reaped first).

        Parameters
        ----------
        pid : int
            Process id.

        Returns
        -------
        bool
            ``True`` if the process exists.
        """
        try:
            reaped, _ = os.waitpid(pid, os.WNOHANG)
            if reaped == pid:
                return False
        except ChildProcessError:
            pass
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
        return True

    def terminate(self, pid: int, *, timeout_s: float) -> None:
        """Send ``SIGTERM``, then ``SIGKILL`` if it is still alive after ``timeout_s``.

        Parameters
        ----------
        pid : int
            Process id.
        timeout_s : float
            Grace period.
        """
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if not self.alive(pid):
                return
            time.sleep(_POLL_S)
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            return


def run_command(argv: Sequence[str]) -> int:
    """Default ``Runner``: run ``argv`` (no shell) and return its exit code.

    Parameters
    ----------
    argv : Sequence[str]
        Command line.

    Returns
    -------
    int
        Exit code; ``127`` if the program is not installed.
    """
    try:
        return subprocess.run(list(argv), check=False).returncode
    except FileNotFoundError:
        return 127


def daemon_argv() -> list[str]:
    """Return the daemon command line (``python -m gate.main``).

    Returns
    -------
    list[str]
        ``[sys.executable, "-m", "gate.main"]``.
    """
    return [sys.executable, "-m", "gate.main"]


def service_env(policy: Path, host: str, port: int, shadow: bool) -> dict[str, str]:
    """Return the daemon variables shared by ``gate up`` and the service files.

    Parameters
    ----------
    policy : Path
        Absolute policy path.
    host : str
        Bind address.
    port : int
        Bind port.
    shadow : bool
        Whether to enable shadow mode.

    Returns
    -------
    dict[str, str]
        ``GATE_CONFIG``, ``GATE_HOST``, ``GATE_PORT``, ``GATE_AUDIT_PATH`` and, with
        ``shadow``, ``GATE_SHADOW_MODE=1``.
    """
    env = {
        "GATE_CONFIG": str(policy),
        "GATE_HOST": host,
        "GATE_PORT": str(port),
        "GATE_AUDIT_PATH": str(policy.parent / "audit.jsonl"),
    }
    if shadow:
        env[SHADOW_ENV] = "1"
    return env


def daemon_env(
    base: Mapping[str, str], policy: Path, host: str, port: int, shadow: bool
) -> dict[str, str]:
    """Return the complete environment of a ``gate up`` daemon.

    Parameters
    ----------
    base : Mapping[str, str]
        Current environment.
    policy : Path
        Absolute policy path.
    host : str
        Bind address.
    port : int
        Bind port.
    shadow : bool
        Whether to enable shadow mode (``GATE_SHADOW_MODE`` is removed otherwise).

    Returns
    -------
    dict[str, str]
        ``base`` plus the daemon variables; an existing ``GATE_AUDIT_PATH`` is kept.
    """
    env = dict(base)
    env.pop(SHADOW_ENV, None)
    overrides = service_env(policy, host, port, shadow)
    if env.get("GATE_AUDIT_PATH"):
        overrides.pop("GATE_AUDIT_PATH")
    env.update(overrides)
    return env


def _systemd_value(text: str) -> str:
    return f'"{text}"' if any(char.isspace() for char in text) else text


def systemd_unit_path(home: Path) -> Path:
    """Return the ``systemd --user`` unit path.

    Parameters
    ----------
    home : Path
        User home directory.

    Returns
    -------
    Path
        ``~/.config/systemd/user/gate-daemon.service``.
    """
    return home / ".config" / "systemd" / "user" / SYSTEMD_UNIT


def systemd_unit(policy: Path, host: str, port: int, shadow: bool) -> str:
    """Render the ``systemd --user`` unit (``SPEC.md`` §22.5).

    Parameters
    ----------
    policy : Path
        Absolute policy path.
    host : str
        Bind address.
    port : int
        Bind port.
    shadow : bool
        Whether to enable shadow mode.

    Returns
    -------
    str
        Unit file contents.
    """
    exec_start = " ".join(shlex.quote(part) for part in daemon_argv())
    environment = [
        f"Environment={_systemd_value(f'{key}={value}')}"
        for key, value in service_env(policy, host, port, shadow).items()
    ]
    lines = [
        "[Unit]",
        "Description=GATE runtime governance daemon (gate-daemon)",
        "After=network.target",
        "",
        "[Service]",
        "Type=simple",
        f"ExecStart={exec_start}",
        f"WorkingDirectory={_systemd_value(str(policy.parent))}",
        *environment,
        "Restart=always",
        "RestartSec=2",
        "",
        "[Install]",
        "WantedBy=default.target",
    ]
    return "\n".join(lines) + "\n"


def launchd_plist_path(home: Path) -> Path:
    """Return the LaunchAgent plist path.

    Parameters
    ----------
    home : Path
        User home directory.

    Returns
    -------
    Path
        ``~/Library/LaunchAgents/org.gate-framework.gate-daemon.plist``.
    """
    return home / "Library" / "LaunchAgents" / f"{LAUNCHD_LABEL}.plist"


def launchd_plist(policy: Path, host: str, port: int, shadow: bool, log_path: Path) -> bytes:
    """Render the ``launchd`` LaunchAgent plist (``SPEC.md`` §22.5).

    Parameters
    ----------
    policy : Path
        Absolute policy path.
    host : str
        Bind address.
    port : int
        Bind port.
    shadow : bool
        Whether to enable shadow mode.
    log_path : Path
        Daemon log file.

    Returns
    -------
    bytes
        XML plist.
    """
    document: dict[str, Any] = {
        "Label": LAUNCHD_LABEL,
        "ProgramArguments": daemon_argv(),
        "EnvironmentVariables": service_env(policy, host, port, shadow),
        "WorkingDirectory": str(policy.parent),
        "RunAtLoad": True,
        "KeepAlive": True,
        "StandardOutPath": str(log_path),
        "StandardErrorPath": str(log_path),
    }
    return plistlib.dumps(document)


def daemon_url(host: str, port: int) -> str:
    """Return the daemon base URL (IPv6 hosts are bracketed).

    Parameters
    ----------
    host : str
        Bind address.
    port : int
        Bind port.

    Returns
    -------
    str
        ``http://HOST:PORT``.
    """
    shown = f"[{host}]" if ":" in host else host
    return f"http://{shown}:{port}"


def read_state(run_dir: Path) -> dict[str, Any] | None:
    """Read the run state, or ``None`` if absent or unreadable.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.

    Returns
    -------
    dict[str, Any] or None
        The recorded state (with an integer ``pid``).
    """
    try:
        state = json.loads((run_dir / STATE_FILE).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(state, dict) or not isinstance(state.get("pid"), int):
        return None
    return state


def write_state(
    run_dir: Path, *, pid: int, host: str, port: int, policy: Path, shadow: bool
) -> dict[str, Any]:
    """Write the run state (metadata only).

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.
    pid : int
        Daemon pid.
    host : str
        Bind address.
    port : int
        Bind port.
    policy : Path
        Absolute policy path.
    shadow : bool
        Shadow flag.

    Returns
    -------
    dict[str, Any]
        The state written.
    """
    state: dict[str, Any] = {
        "pid": pid,
        "host": host,
        "port": port,
        "url": daemon_url(host, port),
        "policy": str(policy),
        "shadow": shadow,
        "log": str(run_dir / LOG_FILE),
        "started_at": datetime.now(UTC).isoformat(),
    }
    atomic_write(run_dir / STATE_FILE, json.dumps(state, indent=2) + "\n", 0o600)
    return state


def remove_state(run_dir: Path) -> None:
    """Delete the run state if present.

    Parameters
    ----------
    run_dir : Path
        ``<config_dir>/run``.
    """
    (run_dir / STATE_FILE).unlink(missing_ok=True)
