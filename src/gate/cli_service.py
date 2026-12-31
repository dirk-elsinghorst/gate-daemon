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

from gate.ask_resolver import AskResolverConfig
from gate.audit import AuditConfig
from gate.fsutil import atomic_write, file_digest
from gate.halt import HaltState, HaltStore
from gate.main import AUDIT_SIGN_ENV, _env_flag, parse_config
from gate.policy_files import (
    RestoreError,
    config_dir,
    lock_status,
    resolve_policy,
    restore_policy,
)
from gate.sanitizer import OutputSanitizerConfig
from gate.service import (
    LOG_FILE,
    SERVING_FILE,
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
    restart_command,
    run_command,
    systemd_unit,
    systemd_unit_path,
    write_state,
)
from gate.telemetry_config import TELEMETRY_FILE, telemetry_path
from gate.units.policy import SecurityPolicy
from gate.units.security import _critic_enabled

__all__ = [
    "cmd_down",
    "cmd_reload",
    "cmd_restore",
    "cmd_status",
    "cmd_up",
    "features_text",
    "live_state",
    "policy_problem",
    "run_daemon",
    "service_file",
    "stale_warning",
]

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


def live_state(spawner: Spawner) -> dict[str, Any] | None:
    """Return the run state of the background daemon if its process is alive.

    Parameters
    ----------
    spawner : Spawner
        Process seam.

    Returns
    -------
    dict[str, Any] or None
        The recorded state.
    """
    state = read_state(_run_dir())
    if state is not None and spawner.alive(state["pid"]):
        return state
    return None


def _serving(spawner: Spawner) -> dict[str, Any] | None:
    """Return the record of a live daemon that ``gate up`` did not start (service, foreground)."""
    record = read_state(_run_dir(), SERVING_FILE)
    return record if record is not None and spawner.alive(record["pid"]) else None


def _config_digests(policy: Path) -> dict[str, str]:
    """Hash the files a daemon reads once at startup (``SPEC.md`` §22.4)."""
    return {
        "policy_sha256": file_digest(policy),
        "telemetry_sha256": file_digest(telemetry_path()),
    }


def _stale_config(state: dict[str, Any]) -> list[str]:
    """Return which of ``policy`` and ``telemetry`` changed since the daemon started."""
    current = _config_digests(Path(state["policy"]))
    return [
        key.removesuffix("_sha256")
        for key, digest in current.items()
        if state.get(key, digest) != digest  # absent in a state file from before v0.3.4
    ]


def _service_platform(args: argparse.Namespace) -> str | None:
    """Return the platform whose service file is installed, if any."""
    platform = _platform(args)
    path = None if platform is None else service_file(platform)
    return platform if path is not None and path.is_file() else None


def _stale_warning(args: argparse.Namespace, state: dict[str, Any] | None) -> str | None:
    if state is None or not (stale := _stale_config(state)):
        return None
    policy = Path(state["policy"])
    names = {"policy": policy.name, "telemetry": TELEMETRY_FILE}
    ours = live_state(_spawner(args)) is not None or _service_platform(args) is not None
    apply = "`gate reload`" if ours else "restart gate-daemon"
    advice = f"run {apply} to apply changes" if ours else f"{apply} to apply changes"
    if "policy" in stale and lock_status(policy) in ("mismatch", "malformed"):
        advice = f"review the policy and run `gate lock` (or `gate restore`), then {apply}"
    changed = " and ".join(names[name] for name in stale)
    return f"{changed} changed on disk since the daemon started; {advice}"


def stale_warning(args: argparse.Namespace) -> str | None:
    """Describe config that a running daemon has not loaded yet.

    Parameters
    ----------
    args : argparse.Namespace
        Carries the ``spawner`` seam.

    Returns
    -------
    str or None
        What changed and how to apply it; ``None`` if no daemon runs or it is up to date.
    """
    spawner = _spawner(args)
    return _stale_warning(args, live_state(spawner) or _serving(spawner))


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
    digests = _config_digests(policy)  # before the daemon reads them: never miss a change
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
    return write_state(
        run_dir, pid=pid, host=host, port=port, policy=policy, shadow=shadow, digests=digests
    )


def run_daemon(
    args: argparse.Namespace, *, policy: Path, host: str, port: int, shadow: bool, wait_s: float
) -> dict[str, Any] | None:
    """Start the daemon and wait until it answers, replacing a running one.

    The caller has already checked ``policy_problem``.

    Parameters
    ----------
    args : argparse.Namespace
        Carries the ``spawner`` and ``http_client`` seams.
    policy : Path
        Absolute policy path.
    host : str
        Bind address.
    port : int
        Bind port.
    shadow : bool
        Whether to run in shadow mode.
    wait_s : float
        Readiness timeout.

    Returns
    -------
    dict[str, Any] or None
        The new run state, or ``None`` (reported on ``stderr``) if it did not become ready.
    """
    spawner = _spawner(args)
    state = live_state(spawner)
    if state is not None:
        spawner.terminate(state["pid"], timeout_s=STOP_TIMEOUT_S)
    return _start(args, spawner, policy=policy, host=host, port=port, shadow=shadow, wait_s=wait_s)


def service_file(platform: str) -> Path | None:
    """Return where the OS service is installed on ``platform``.

    Parameters
    ----------
    platform : str
        ``linux``, ``darwin`` or ``windows``.

    Returns
    -------
    Path or None
        The unit or agent file (it may not exist); ``None`` on Windows.
    """
    if platform == "linux":
        return systemd_unit_path(Path.home())
    return launchd_plist_path(Path.home()) if platform == "darwin" else None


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
    state = live_state(spawner)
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


def _not_ours(state: dict[str, Any]) -> str:
    return f"the daemon at {state['url']} (pid {state['pid']}) was not started by `gate up`"


def cmd_down(args: argparse.Namespace) -> int:
    """Run ``gate down`` (``SPEC.md`` §22.4) or ``gate down --uninstall-service`` (§22.5).

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.

    Returns
    -------
    int
        ``0`` (also when nothing was running); ``1`` if an uninstall command failed or the running
        daemon was not started by ``gate up``.
    """
    if args.uninstall_service:
        return _uninstall_service(args)
    spawner = _spawner(args)
    state = live_state(spawner)
    if state is None:
        remove_state(_run_dir())
        serving = _serving(spawner)
        if serving is not None:
            how = "stop it where you started it"
            if _service_platform(args) is not None:
                how = "stop the OS service with `gate down --uninstall-service`"
            _err(f"{_not_ours(serving)}; {how}")
            return EXIT_ERROR
        print("gate-daemon is not running")
        return EXIT_OK
    spawner.terminate(state["pid"], timeout_s=STOP_TIMEOUT_S)
    remove_state(_run_dir())
    print(f"stopped gate-daemon (pid {state['pid']})")
    return EXIT_OK


def _halt_text(halt: HaltState) -> str:
    parts = []
    if halt.everything is not None:
        stop = halt.everything
        parts.append(f"ALL AGENTS STOPPED by {stop.operator} since {stop.since}: {stop.reason}")
    if halt.sessions:
        parts.append(f"{len(halt.sessions)} session(s) stopped by id")
    return "; ".join(parts)


def features_text(policy: Path) -> str:
    """Summarize the optional features of the policy on disk (``SPEC.md`` §22.4).

    Parameters
    ----------
    policy : Path
        Policy file; it is only read.

    Returns
    -------
    str
        One line. ``(env in this shell)`` marks a feature that only the caller's
        ``GATE_CRITIC_ENABLED`` or ``GATE_AUDIT_SIGN`` turns on; a running daemon's environment
        is not visible here.
    """
    try:
        config = parse_config(policy.read_bytes(), str(policy))
        unit = SecurityPolicy.from_config(config["security_unit"])
        signed = AuditConfig.from_config(config.get("audit")).sign
        sanitizer = OutputSanitizerConfig.from_config(config.get("output_sanitizer")).enabled
        resolver = AskResolverConfig.from_config(config.get("ask_resolver")).enabled
    except (OSError, ValueError, TypeError, KeyError, RecursionError, yaml.YAMLError):
        return "unknown (no valid policy)"
    features = (
        ("critic", unit.critic_enabled, _critic_enabled(unit)),
        ("sanitizer", sanitizer, False),
        ("ask_resolver", resolver, False),
        ("origin_tracking", unit.admission.enabled, False),
        ("signed_audit", signed, _env_flag(AUDIT_SIGN_ENV)),
    )
    parts = [
        f"{name} {'on' if on else 'on (env in this shell)' if env else 'off'}"
        for name, on, env in features
    ]
    parts.append(f"allow_mode {config.get('allow_mode', 'passthrough')}")
    return f"in gate.yaml: {', '.join(parts)}"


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
    spawner = _spawner(args)
    state = live_state(spawner) or _serving(spawner)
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
    halt = HaltStore(_run_dir()).load()
    if halt.active:  # SPEC.md §29.6
        everything = None if halt.everything is None else halt.everything.to_json()
        report["halt"] = {"all": everything, "sessions": len(halt.sessions)}
    stale = _stale_warning(args, state)
    if args.json:
        print(json.dumps(report, indent=2))
        if stale is not None:  # the JSON fields are a fixed contract
            _err(f"warning: {stale}")
    else:
        report["features"] = features_text(policy)
        if stale is not None:
            report["stale"] = stale
        if halt.active:
            report["halt"] = _halt_text(halt)
        width = max(map(len, report))
        for key, value in report.items():
            print(f"{key.rjust(width)}: {'-' if value is None else value}")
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
    state = live_state(spawner)
    ours = state is not None
    if state is None:
        state = _serving(spawner)
    if state is None:
        _err("gate-daemon is not running; start it with `gate up`")
        return EXIT_ERROR
    platform = None if ours else _service_platform(args)
    if not ours and platform is None:
        _err(f"{_not_ours(state)}; restart it where you started it")
        return EXIT_ERROR
    policy = Path(state["policy"])
    problem = policy_problem(policy)
    if problem is not None:
        _err(f"{problem}; the running daemon was left untouched")
        return EXIT_ERROR
    if platform is not None:
        return _restart_service(args, spawner, state, platform)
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


def _restart_service(
    args: argparse.Namespace, spawner: Spawner, state: dict[str, Any], platform: str
) -> int:
    """Restart the OS service and wait until its new daemon has recorded itself."""
    if not _run_all(_runner(args), [restart_command(platform)]):
        return EXIT_ERROR
    deadline = time.monotonic() + args.wait
    while True:
        started = _serving(spawner)
        if started is not None and started["pid"] != state["pid"]:
            print(f"reloaded the gate-daemon service at {started['url']} (pid {started['pid']})")
            return EXIT_OK
        if time.monotonic() >= deadline:
            _err(f"the gate-daemon service did not restart within {args.wait:g} s")
            return EXIT_ERROR
        time.sleep(READY_POLL_S)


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
    if getattr(args, "platform", None):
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
