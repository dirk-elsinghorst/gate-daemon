"""``gate up``, ``down``, ``status``, ``reload`` and ``restore`` (``SPEC.md`` §22.4-§22.6).

Processes and service managers are only ever touched through the injected
``gate.service.Spawner`` and ``Runner``. Nothing reloads on its own: ``gate reload`` is the
only way to restart onto a changed policy, and it validates the policy and its Policy Lock
first. Run state and service files hold metadata only, never a secret.
"""

from __future__ import annotations

import argparse
import json
import os
import shlex
import sys
import time
from pathlib import Path
from typing import Any, Final

import httpx
import yaml

from gate.fsutil import atomic_write
from gate.main import parse_config
from gate.policy_files import (
    RestoreError,
    config_dir,
    lock_status,
    resolve_policy,
    restore_policy,
)
from gate.service import (
    LOG_FILE,
    SYSTEMD_UNIT,
    PopenSpawner,
    Runner,
    Spawner,
    daemon_argv,
    daemon_env,
    daemon_url,
    launchd_plist,
    launchd_plist_path,
    read_state,
    remove_state,
    run_command,
    systemd_unit,
    systemd_unit_path,
    write_state,
)
from gate.units.policy import SecurityPolicy

__all__ = ["cmd_down", "cmd_reload", "cmd_restore", "cmd_status", "cmd_up"]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
EXIT_STOPPED: Final = 3
STOP_TIMEOUT_S: Final = 10.0
READY_POLL_S: Final = 0.1
READY_REQUEST_TIMEOUT_S: Final = 2.0
LOOPBACK: Final = frozenset({"127.0.0.1", "localhost", "::1"})
WINDOWS_SERVICE_HELP: Final = (
    "OS service install is not supported on native Windows. Run `gate up` to start the "
    "daemon in the background (start it again after each login), or run gate-daemon inside "
    "WSL2 with `systemd --user` and use `gate up --install-service` there."
)


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _run_dir() -> Path:
    return config_dir() / "run"


def _spawner(args: argparse.Namespace) -> Spawner:
    injected: Spawner | None = getattr(args, "spawner", None)
    return injected if injected is not None else PopenSpawner()


def _runner(args: argparse.Namespace) -> Runner:
    injected: Runner | None = getattr(args, "runner", None)
    return injected if injected is not None else run_command


def _live_state(spawner: Spawner) -> dict[str, Any] | None:
    state = read_state(_run_dir())
    if state is not None and spawner.alive(state["pid"]):
        return state
    return None


def policy_problem(policy: Path) -> str | None:
    """Return why the daemon must not start on ``policy``, or ``None`` if it may.

    Parameters
    ----------
    policy : Path
        Policy file.

    Returns
    -------
    str or None
        A message for an unreadable or invalid policy, or a Policy Lock mismatch or
        malformed lockfile; ``None`` otherwise.
    """
    try:
        raw = policy.read_bytes()
        SecurityPolicy.from_config(parse_config(raw, str(policy))["security_unit"])
    except OSError as exc:
        return f"cannot read policy {policy} ({type(exc).__name__})"
    except (ValueError, TypeError, yaml.YAMLError) as exc:
        return f"invalid policy {policy}: {exc}"
    status = lock_status(policy)
    if status in ("mismatch", "malformed"):
        return (
            f"Policy Lock {status} for {policy}; run `gate restore` (or re-lock a reviewed "
            "policy with `gate lock`)"
        )
    return None


def _wait_ready(http_client: Any, spawner: Spawner, pid: int, url: str, wait_s: float) -> bool:
    client: Any = http_client
    if client is None:
        client = httpx.Client(timeout=READY_REQUEST_TIMEOUT_S)
    deadline = time.monotonic() + wait_s
    try:
        while True:
            try:
                if client.get(f"{url}/openapi.json").status_code == 200:
                    return True
            except Exception:  # noqa: S110  # not listening yet; liveness and deadline bound it
                pass
            if not spawner.alive(pid) or time.monotonic() >= deadline:
                return False
            time.sleep(READY_POLL_S)
    finally:
        if http_client is None:
            client.close()


def _start(
    args: argparse.Namespace,
    spawner: Spawner,
    *,
    policy: Path,
    host: str,
    port: int,
    shadow: bool,
    wait_s: float,
) -> dict[str, Any] | None:
    run_dir = _run_dir()
    run_dir.mkdir(parents=True, exist_ok=True)
    url = daemon_url(host, port)
    pid = spawner.spawn(
        daemon_argv(),
        env=daemon_env(os.environ, policy, host, port, shadow),
        cwd=policy.parent,
        log_path=run_dir / LOG_FILE,
    )
    if not _wait_ready(getattr(args, "http_client", None), spawner, pid, url, wait_s):
        spawner.terminate(pid, timeout_s=STOP_TIMEOUT_S)
        remove_state(run_dir)
        _err(f"the daemon did not become ready at {url} (see {run_dir / LOG_FILE})")
        return None
    return write_state(run_dir, pid=pid, host=host, port=port, policy=policy, shadow=shadow)


def cmd_up(args: argparse.Namespace) -> int:
    """Run ``gate up`` (``SPEC.md`` §22.4) or ``gate up --install-service`` (§22.5).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments (with the ``spawner``, ``runner`` and ``http_client`` seams).

    Returns
    -------
    int
        ``0`` once the daemon is ready (or the service is installed), else ``1``.
    """
    if args.install_service:
        return _install_service(args)
    spawner = _spawner(args)
    state = _live_state(spawner)
    if state is not None:
        _err(f"gate-daemon is already running (pid {state['pid']}, {state['url']})")
        return EXIT_ERROR
    policy = resolve_policy(args.policy)
    problem = policy_problem(policy)
    if problem is not None:
        _err(problem)
        return EXIT_ERROR
    if args.host not in LOOPBACK:
        _err(f"warning: binding {args.host}; the /trace routes are unauthenticated")
    started = _start(
        args,
        spawner,
        policy=policy,
        host=args.host,
        port=args.port,
        shadow=args.shadow,
        wait_s=args.wait,
    )
    if started is None:
        return EXIT_ERROR
    mode = " (shadow mode)" if args.shadow else ""
    print(f"gate-daemon running at {started['url']}{mode} (pid {started['pid']})")
    print(f"policy: {policy}; log: {started['log']}")
    return EXIT_OK


def cmd_down(args: argparse.Namespace) -> int:
    """Run ``gate down`` (``SPEC.md`` §22.4) or ``gate down --uninstall-service`` (§22.5).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` (also when nothing was running); ``1`` if an uninstall command failed.
    """
    if args.uninstall_service:
        return _uninstall_service(args)
    spawner = _spawner(args)
    state = _live_state(spawner)
    if state is None:
        remove_state(_run_dir())
        print("gate-daemon is not running")
        return EXIT_OK
    spawner.terminate(state["pid"], timeout_s=STOP_TIMEOUT_S)
    remove_state(_run_dir())
    print(f"stopped gate-daemon (pid {state['pid']})")
    return EXIT_OK


def cmd_status(args: argparse.Namespace) -> int:
    """Run ``gate status`` (``SPEC.md`` §22.4); no network I/O.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` when running, ``3`` when stopped.
    """
    state = _live_state(_spawner(args))
    if state is not None:
        policy = Path(state["policy"])
        report: dict[str, Any] = {
            "state": "running",
            "pid": state["pid"],
            "url": state["url"],
            "policy": str(policy),
            "shadow": bool(state.get("shadow")),
        }
    else:
        policy = resolve_policy(args.policy)
        report = {"state": "stopped", "pid": None, "url": None, "policy": str(policy)}
        report["shadow"] = None
    report["lock"] = lock_status(policy)
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        for key, value in report.items():
            print(f"{key.rjust(6)}: {'-' if value is None else value}")
    return EXIT_OK if state is not None else EXIT_STOPPED


def cmd_reload(args: argparse.Namespace) -> int:
    """Run ``gate reload`` (``SPEC.md`` §22.4): validate first, then restart.

    The recorded host, port, policy and shadow flag are kept.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` once the new daemon is ready; ``1`` if none is running, the policy or its lock
        is not valid (the running daemon is left untouched), or the restart failed.
    """
    spawner = _spawner(args)
    state = _live_state(spawner)
    if state is None:
        _err("gate-daemon is not running; start it with `gate up`")
        return EXIT_ERROR
    policy = Path(state["policy"])
    problem = policy_problem(policy)
    if problem is not None:
        _err(f"{problem}; the running daemon was left untouched")
        return EXIT_ERROR
    spawner.terminate(state["pid"], timeout_s=STOP_TIMEOUT_S)
    started = _start(
        args,
        spawner,
        policy=policy,
        host=str(state["host"]),
        port=int(state["port"]),
        shadow=bool(state.get("shadow")),
        wait_s=args.wait,
    )
    if started is None:
        return EXIT_ERROR
    print(f"reloaded gate-daemon at {started['url']} (pid {started['pid']})")
    return EXIT_OK


def cmd_restore(args: argparse.Namespace) -> int:
    """Run ``gate restore`` (``SPEC.md`` §22.6); fail closed.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` if restored or already matching; ``1`` otherwise (policy left untouched).
    """
    policy = resolve_policy(args.policy)
    try:
        digest, restored = restore_policy(policy)
    except RestoreError as exc:
        _err(f"{exc}; {policy} was left untouched")
        return EXIT_ERROR
    except OSError as exc:
        _err(f"could not restore {policy} ({type(exc).__name__})")
        return EXIT_ERROR
    if not restored:
        print(f"{policy} already matches sha256 {digest}")
        return EXIT_OK
    print(f"restored {policy} from its snapshot (sha256 {digest}, mode 0444)")
    print("Run `gate reload` to restart a running daemon onto it.")
    return EXIT_OK


# --------------------------------------------------------------------------- OS service


def _platform(args: argparse.Namespace) -> str | None:
    if args.platform:
        return str(args.platform)
    if sys.platform.startswith("linux"):
        return "linux"
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform == "win32":
        return "windows"
    return None


def _run_all(runner: Runner, commands: list[list[str]]) -> bool:
    ok = True
    for command in commands:
        code = runner(command)
        if code != 0:
            _err(f"`{shlex.join(command)}` exited with {code}")
            ok = False
    return ok


def _install_service(args: argparse.Namespace) -> int:
    platform = _platform(args)
    if platform == "windows":
        _err(WINDOWS_SERVICE_HELP)
        return EXIT_ERROR
    if platform is None:
        _err(f"no service support for platform {sys.platform!r}; use --platform linux|darwin")
        return EXIT_ERROR
    policy = resolve_policy(args.policy)
    problem = policy_problem(policy)
    if problem is not None:
        _err(problem)
        return EXIT_ERROR
    home = Path.home()
    if platform == "linux":
        path = systemd_unit_path(home)
        content = systemd_unit(policy, args.host, args.port, args.shadow).encode("utf-8")
        commands = [
            ["systemctl", "--user", "daemon-reload"],
            ["systemctl", "--user", "enable", "--now", SYSTEMD_UNIT],
        ]
    else:
        path = launchd_plist_path(home)
        log = _run_dir() / LOG_FILE
        content = launchd_plist(policy, args.host, args.port, args.shadow, log)
        commands = [["launchctl", "load", "-w", str(path)]]
    if args.dry_run:
        print(f"# would write {path}:")
        print(content.decode("utf-8"), end="")
        for command in commands:
            print(f"$ {shlex.join(command)}")
        return EXIT_OK
    _run_dir().mkdir(parents=True, exist_ok=True)
    atomic_write(path, content, 0o644)
    print(f"wrote {path}")
    if not _run_all(_runner(args), commands):
        _err(f"service activation failed; {path} was kept for inspection")
        return EXIT_ERROR
    print(f"gate-daemon service installed ({platform}); it starts at login and restarts on exit")
    return EXIT_OK


def _uninstall_service(args: argparse.Namespace) -> int:
    platform = _platform(args)
    if platform == "windows":
        _err(WINDOWS_SERVICE_HELP)
        return EXIT_ERROR
    if platform is None:
        _err(f"no service support for platform {sys.platform!r}; use --platform linux|darwin")
        return EXIT_ERROR
    home = Path.home()
    path = systemd_unit_path(home) if platform == "linux" else launchd_plist_path(home)
    if not path.exists():
        print(f"gate-daemon service is not installed ({path} not found)")
        return EXIT_OK
    if platform == "linux":
        before = [["systemctl", "--user", "disable", "--now", SYSTEMD_UNIT]]
        after = [["systemctl", "--user", "daemon-reload"]]
    else:
        before, after = [["launchctl", "unload", "-w", str(path)]], []
    if args.dry_run:
        for command in before:
            print(f"$ {shlex.join(command)}")
        print(f"# would remove {path}")
        for command in after:
            print(f"$ {shlex.join(command)}")
        return EXIT_OK
    runner = _runner(args)
    ok = _run_all(runner, before)
    path.unlink(missing_ok=True)
    ok = _run_all(runner, after) and ok
    print(f"removed {path}")
    return EXIT_OK if ok else EXIT_ERROR
