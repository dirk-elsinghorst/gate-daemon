r"""v0.3.2 systemd unit escaping (``SPEC.md`` §25.3). Fully offline.

Paths with spaces, ``%``, ``$``, ``"`` or ``\`` must survive systemd's own parser; each expected
line below was checked with ``systemd-analyze verify`` (systemd 255).
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

import gate.service as service

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="POSIX unit paths")


def _unit_lines(policy: Path, monkeypatch: pytest.MonkeyPatch, *argv: str) -> list[str]:
    monkeypatch.setattr(service, "daemon_argv", lambda: list(argv))
    return service.systemd_unit(policy, "127.0.0.1", 8000, False).splitlines()


def test_working_directory_is_verbatim_with_specifiers_escaped(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A quoted directory is "not absolute" to systemd; only ``%`` needs escaping there."""
    lines = _unit_lines(Path("/srv/my dir%x/gate.yaml"), monkeypatch, "/usr/bin/python3")

    assert "WorkingDirectory=/srv/my dir%%x" in lines
    assert 'Environment="GATE_CONFIG=/srv/my dir%%x/gate.yaml"' in lines
    assert 'Environment="GATE_AUDIT_PATH=/srv/my dir%%x/audit.jsonl"' in lines


def test_exec_start_uses_c_style_double_quotes(monkeypatch: pytest.MonkeyPatch) -> None:
    r"""``\`` and ``"`` are escaped in double quotes; ``$`` doubles only in arguments."""
    lines = _unit_lines(
        Path('/srv/q"x/a\\b/gate.yaml'),
        monkeypatch,
        "/opt/py $x/python",
        "-m",
        "gate.main",
        "a$b",
    )

    assert 'ExecStart="/opt/py $x/python" -m gate.main "a$$b"' in lines
    assert 'Environment="GATE_CONFIG=/srv/q\\"x/a\\\\b/gate.yaml"' in lines
    assert 'WorkingDirectory=/srv/q"x/a\\b' in lines


def test_plain_posix_paths_stay_unquoted(monkeypatch: pytest.MonkeyPatch) -> None:
    """Ordinary paths render exactly as before v0.3.2."""
    lines = _unit_lines(Path("/srv/app/gate.yaml"), monkeypatch, "/usr/bin/python3", "-m", "gate")

    assert "ExecStart=/usr/bin/python3 -m gate" in lines
    assert "WorkingDirectory=/srv/app" in lines
    assert "Environment=GATE_CONFIG=/srv/app/gate.yaml" in lines
