"""``gate telemetry init | enable | status | disable`` (``SPEC.md`` §27.6).

These commands only write ``<config_dir>/telemetry.json`` and, for ``init``, a Compose file and the
bundled Grafana dashboard. They never touch ``gate.yaml`` or ``.gate.lock``, use the network or
start a process. A header secret goes to the OS keyring; it is never printed or written to a file.
"""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from collections.abc import Callable, Mapping
from importlib import resources
from pathlib import Path
from typing import Final
from urllib.parse import urlsplit

from gate import credentials, telemetry
from gate.cli_types import display_url
from gate.credentials import KeyringUnavailableError, KeyStore
from gate.fsutil import atomic_write
from gate.main import OTEL_ENABLED_ENV
from gate.telemetry_config import (
    DEFAULT_OTLP_ENDPOINT,
    HEADER_SECRET_ENV,
    OTLP_PROTOCOL,
    SIGNALS,
    TELEMETRY_FILE,
    TelemetryTarget,
    check_endpoint,
    check_header_name,
    default_instance,
    header_keyring_user,
    is_loopback,
    load_target,
    save_target,
    stored_header_secret,
    telemetry_path,
)

__all__ = [
    "COMPOSE_FILE",
    "DASHBOARD_FILE",
    "GRAFANA_LABEL",
    "GRAFANA_URL",
    "PROVIDER_FILE",
    "VIEWERS",
    "add_subcommands",
    "check_arguments",
    "compose_command",
    "foreign_file",
    "grafana_directory",
    "grafana_files",
    "run",
]

EXIT_OK: Final = 0
EXIT_ERROR: Final = 1
COMPOSE_FILE: Final = "docker-compose.yml"
DASHBOARD_FILE: Final = "gate-fleet.json"
PROVIDER_FILE: Final = "gate-dashboards.yml"
GRAFANA_LABEL: Final = "grafana-lgtm (local Grafana dashboard + logs/metrics/traces via Docker)"
GRAFANA_URL: Final = "http://127.0.0.1:3000"
INIT_TARGETS: Final = ("grafana-lgtm",)
#: Target -> (command that runs the viewer, install hint).
VIEWERS: Final[dict[str, tuple[str | None, str | None]]] = {
    "aspire": ("npx -y @microsoft/aspire-cli dashboard run", None),
    "otel-tui": ("otel-tui", "go install github.com/ymtdzzz/otel-tui@latest"),
    "otel-desktop-viewer": (
        "otel-desktop-viewer",
        "go install github.com/CtrlSpice/otel-desktop-viewer@latest",
    ),
    "otlp": (None, None),
}
#: Target -> where its viewer shows up.
VIEWER_URLS: Final = {
    "grafana-lgtm": GRAFANA_URL,
    "aspire": "http://localhost:18888",
    "otel-tui": "in the terminal that runs it",
    "otel-desktop-viewer": (
        "http://localhost:8000 (if gate-daemon uses port 8000, start it with --browser-port 8001)"
    ),
}
#: The image grants anonymous Admin, so both ports stay on loopback.
COMPOSE: Final = """\
# Written by `gate telemetry init --target grafana-lgtm`.
name: gate-telemetry
services:
  grafana-lgtm:
    image: grafana/otel-lgtm:0.44.0
    ports:
      - "127.0.0.1:3000:3000"
      - "127.0.0.1:4318:4318"
    environment:
      GF_DASHBOARDS_DEFAULT_HOME_DASHBOARD_PATH: /otel-lgtm/gate-fleet.json
    volumes:
      - "./gate-fleet.json:/otel-lgtm/gate-fleet.json:ro"
      - "./gate-dashboards.yml:/otel-lgtm/grafana/conf/provisioning/dashboards/gate.yaml:ro"
"""
#: Lists the dashboard under Dashboards and in search; the image keeps its own provider file.
PROVIDER: Final = """\
# Written by `gate telemetry init --target grafana-lgtm`.
apiVersion: 1
providers:
  - name: GATE
    type: file
    options:
      path: /otel-lgtm/gate-fleet.json
      foldersFromFilesStructure: false
"""


def _err(message: str) -> None:
    print(f"gate: {message}", file=sys.stderr)


def _checked(check: Callable[[str], str]) -> Callable[[str], str]:
    """Turn a validator's ``ValueError`` into a usage error that never echoes the value."""

    def parse(value: str) -> str:
        try:
            return check(value)
        except ValueError as exc:
            raise argparse.ArgumentTypeError(str(exc)) from None

    return parse


def _instance(value: str) -> str:
    if not value.strip() or len(value) > 128 or not value.isprintable():
        raise ValueError("must be 1 to 128 printable characters")
    return value


def add_subcommands(parser: argparse.ArgumentParser) -> None:
    """Add the four subcommands to the ``gate telemetry`` parser.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        The ``telemetry`` parser.
    """
    commands = parser.add_subparsers(dest="telemetry_command", required=True)
    init = commands.add_parser("init", help=f"set up {GRAFANA_LABEL}")
    init.add_argument("--target", required=True, choices=INIT_TARGETS, help=GRAFANA_LABEL)
    init.add_argument(
        "--dir", help="where to write the Docker files (default: in GATE's config directory)"
    )
    init.add_argument(
        "--instance",
        type=_checked(_instance),
        help="name shown for this daemon in the viewer (default: host name)",
    )
    init.add_argument("--force", action="store_true", help="replace existing files that differ")
    enable = commands.add_parser(
        "enable", help="use another viewer, or any OpenTelemetry (OTLP/HTTP) server"
    )
    enable.add_argument(
        "--target",
        required=True,
        choices=tuple(VIEWERS),
        help="viewer to use; otlp: any OpenTelemetry server",
    )
    enable.add_argument(
        "--endpoint",
        type=_checked(check_endpoint),
        default=DEFAULT_OTLP_ENDPOINT,
        help="server URL (default: %(default)s)",
    )
    enable.add_argument(
        "--instance",
        type=_checked(_instance),
        help="name shown for this daemon in the viewer (default: host name)",
    )
    enable.add_argument(
        "--header-secret",
        type=_checked(check_header_name),
        metavar="NAME",
        help="auth header to send; asks for its value and keeps it in the OS keyring",
    )
    commands.add_parser(
        "status", help="show where telemetry goes and how to open, start or stop the viewer"
    )
    commands.add_parser("disable", help="stop sending telemetry (keeps the settings)")


def check_arguments(parser: argparse.ArgumentParser, args: argparse.Namespace) -> None:
    """Reject option combinations that would send a secret in clear text.

    Parameters
    ----------
    parser : argparse.ArgumentParser
        Parser that reports the usage error (exit ``2``).
    args : argparse.Namespace
        Parsed ``gate telemetry`` arguments.
    """
    if args.telemetry_command != "enable" or args.header_secret is None:
        return
    if urlsplit(args.endpoint).scheme != "https" and not is_loopback(args.endpoint):
        parser.error("--header-secret needs an https:// endpoint (or http:// to loopback)")


def run(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    """Run one ``gate telemetry`` subcommand.

    Parameters
    ----------
    args : argparse.Namespace
        Parsed arguments.
    keystore : KeyStore or None
        Keyring override.

    Returns
    -------
    int
        ``0`` on success, ``1`` on failure.
    """
    command: str = args.telemetry_command
    try:
        if command == "init":
            return _init(args)
        if command == "enable":
            return _enable(args, keystore)
        if command == "status":
            return _status(keystore)
        return _disable()
    except ValueError as exc:  # a malformed telemetry.json; never echoes a value
        _err(str(exc))
    except OSError as exc:
        _err(f"cannot write {exc.filename or 'the telemetry files'} ({type(exc).__name__})")
    return EXIT_ERROR


def _dashboard() -> str:
    asset = resources.files("gate").joinpath("telemetry_assets", DASHBOARD_FILE)
    return asset.read_bytes().decode("utf-8").replace("\r\n", "\n")


def _record_path() -> Path:
    return telemetry_path().parent.absolute() / "telemetry" / "grafana-lgtm.json"


def grafana_directory() -> Path:
    """Return the directory of the Grafana stack.

    Returns
    -------
    Path
        The ``--dir`` of the last ``gate telemetry init``, else
        ``<config_dir>/telemetry/grafana-lgtm``.
    """
    record = _record_path()
    try:
        directory = Path(json.loads(record.read_text(encoding="utf-8"))["dir"])
    except (OSError, ValueError, TypeError, KeyError):
        return record.with_suffix("")
    return directory if directory.is_absolute() else record.with_suffix("")


def _record_directory(directory: Path) -> None:
    """Remember a custom directory, so that ``status`` can repeat its commands."""
    record = _record_path()
    if directory == record.with_suffix(""):
        record.unlink(missing_ok=True)
    else:
        text = json.dumps({"dir": str(directory)}, ensure_ascii=False)
        atomic_write(record, text + "\n", mode=0o600)


def compose_command(directory: Path, action: str) -> str:
    """Return a ``docker compose`` command for the Grafana stack.

    Parameters
    ----------
    directory : Path
        Directory of the Compose file.
    action : str
        ``up -d`` or ``down``.

    Returns
    -------
    str
        A command to paste into any shell.
    """
    return f'docker compose -f "{directory / COMPOSE_FILE}" {action}'


def grafana_files(directory: Path) -> dict[Path, str]:
    """Return the Grafana stack ``gate telemetry init`` generates.

    Parameters
    ----------
    directory : Path
        Output directory.

    Returns
    -------
    dict[Path, str]
        The Compose file, and the dashboard and dashboard provider it mounts.
    """
    return {
        directory / COMPOSE_FILE: COMPOSE,
        directory / PROVIDER_FILE: PROVIDER,
        directory / DASHBOARD_FILE: _dashboard(),
    }


def foreign_file(files: Mapping[Path, str]) -> Path | None:
    """Return the first existing file whose contents differ, if any.

    Parameters
    ----------
    files : Mapping[Path, str]
        Files about to be written.

    Returns
    -------
    Path or None
        A file that must not be overwritten without consent.
    """
    for path, text in files.items():
        if path.exists() and path.read_bytes() != text.encode("utf-8"):
            return path
    return None


def _warn_if_exporter_missing() -> None:
    if not telemetry.otlp_installed():
        _err(
            "warning: the OTLP exporter is not installed, so nothing will be exported; "
            'run: pip install "gate-daemon[otel-otlp]"'
        )


def _saved(target: TelemetryTarget) -> None:
    print(f"Wrote {save_target(target)} (gate.yaml and .gate.lock are unchanged).")


def _print_reload() -> None:
    print("Then restart the daemon to apply it:")
    print("  gate reload")


def _init(args: argparse.Namespace) -> int:
    if args.dir:
        directory = Path(args.dir).expanduser().absolute()
    else:
        directory = _record_path().with_suffix("")
    files = grafana_files(directory)
    if not args.force:
        foreign = foreign_file(files)
        if foreign is not None:
            _err(f"{foreign} already exists with other contents (use --force to overwrite)")
            return EXIT_ERROR
    for path, text in files.items():
        atomic_write(path, text)
        print(f"Wrote {path}")
    _record_directory(directory)
    _saved(
        TelemetryTarget(
            enabled=True,
            target=args.target,
            endpoint=DEFAULT_OTLP_ENDPOINT,
            instance=args.instance or default_instance(),
        )
    )
    _warn_if_exporter_missing()
    print("Start the viewer:")
    print(f"  {compose_command(directory, 'up -d')}")
    _print_reload()
    print(f"Dashboard: {GRAFANA_URL}")
    print("`gate telemetry status` shows these commands again.")
    return EXIT_OK


def _store_secret(target: TelemetryTarget, keystore: KeyStore | None) -> bool:
    """Make sure the header secret has a value; prompt for it and use the keyring if not."""
    if stored_header_secret(target, os.environ, keystore)[0] is not None:
        return True
    name = str(target.header_secret)
    unavailable = (
        f"no usable OS keyring backend is available, so nothing was written; export "
        f"{HEADER_SECRET_ENV} in the daemon's environment instead"
    )
    try:
        store = keystore if keystore is not None else credentials.default_keystore()
        user = header_keyring_user(name, target.endpoint)
        store.get_password(credentials.KEYRING_SERVICE, user)  # fail before asking
    except KeyringUnavailableError:
        _err(unavailable)
        return False
    try:
        value = getpass.getpass(f"Value of the {name} header (input hidden): ").strip()
    except EOFError:
        value = ""
    if not value:
        _err(f"no value given for the {name} header; nothing was written")
        return False
    try:
        store.set_password(credentials.KEYRING_SERVICE, user, value)
    except KeyringUnavailableError:
        _err(unavailable)
        return False
    print(f"Stored the {name} header value in the OS keyring, for this endpoint only.")
    return True


def _enable(args: argparse.Namespace, keystore: KeyStore | None) -> int:
    target = TelemetryTarget(
        enabled=True,
        target=args.target,
        endpoint=args.endpoint,
        instance=args.instance or default_instance(),
        header_secret=args.header_secret,
    )
    if target.header_secret is not None and not _store_secret(target, keystore):
        return EXIT_ERROR
    _saved(target)
    _warn_if_exporter_missing()
    command, install = VIEWERS[args.target]
    if command is None:
        print(f"Exporting to {target.endpoint} ({OTLP_PROTOCOL}).")
    else:
        if install is not None:
            print("Install the viewer (once):")
            print(f"  {install}")
        print("Start the viewer:")
        print(f"  {command}")
    _print_reload()
    return EXIT_OK


def _viewer_rows(target: str) -> list[tuple[str, str]]:
    """Return how to open, start and stop the configured local viewer."""
    if target not in VIEWER_URLS:
        return []
    rows = [("viewer", VIEWER_URLS[target])]
    if target != "grafana-lgtm":
        command, install = VIEWERS[target]
        rows.append(("start", str(command)))
        return rows if install is None else [*rows, ("install", install)]
    directory = grafana_directory()
    rows.append(("start", compose_command(directory, "up -d")))
    rows.append(("stop", compose_command(directory, "down")))
    compose = directory / COMPOSE_FILE
    if not compose.is_file():
        custom = "" if directory == _record_path().with_suffix("") else f' --dir "{directory}"'
        fix = f"gate telemetry init --target grafana-lgtm{custom}"
        rows.append(("note", f"{compose} is missing; recreate it with `{fix}`"))
    return rows


def _status(keystore: KeyStore | None) -> int:
    target = load_target()
    state = "not configured" if target is None else "enabled" if target.enabled else "disabled"
    base = os.environ.get("OTEL_EXPORTER_OTLP_ENDPOINT", "").strip()
    if base:
        endpoint = f"{display_url(base)} (env)"
    else:
        endpoint = "not set" if target is None else f"{target.endpoint} ({TELEMETRY_FILE})"
    if target is None or target.header_secret is None:
        secret = "not configured"  # noqa: S105  # a status word
    else:
        source = stored_header_secret(target, os.environ, keystore)[1]
        secret = "not set" if source == "none" else f"set ({source})"  # noqa: S105
    rows = [
        ("state", state),
        ("target", "none" if target is None else target.target),
        ("endpoint", endpoint),
    ]
    for signal in SIGNALS:
        exact = os.environ.get(f"OTEL_EXPORTER_OTLP_{signal.upper()}_ENDPOINT", "").strip()
        if exact:
            rows.append((f"{signal} endpoint", f"{display_url(exact)} (env)"))
    installed = telemetry.otlp_installed()
    rows += [
        ("protocol", OTLP_PROTOCOL),
        ("instance", default_instance() if target is None else target.instance),
        ("header_secret", secret),
        (
            "exporter",
            "installed" if installed else 'not installed (pip install "gate-daemon[otel-otlp]")',
        ),
    ]
    if target is not None:
        rows += _viewer_rows(target.target)
    for key, value in rows:
        print(f"{key}: {value}")
    return EXIT_OK


def _disable() -> int:
    target = load_target()
    if target is None:
        print("Telemetry is not configured; nothing to disable.")
    else:
        path = save_target(target.model_copy(update={"enabled": False}))
        print(f"Disabled the telemetry target in {path} (settings kept).")
        _print_reload()
    print(
        f"Note: telemetry.otel_enabled in gate.yaml and {OTEL_ENABLED_ENV} still turn telemetry "
        "on by themselves."
    )
    return EXIT_OK
