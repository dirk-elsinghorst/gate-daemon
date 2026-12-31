"""The agent skill as a self-contained folder and as a reproducible zip (``SPEC.md`` §28.7).

``SKILL.md`` travels with the three guides it routes to, under ``references/``. ``gate setup``
installs that folder for agents found in the home directory; ``python -m gate.skill_pack --out-dir
DIR`` packs it for upload. The zip is byte-identical on every OS.
"""

from __future__ import annotations

import argparse
import re
import sys
import zipfile
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Final, Literal

from gate import __version__
from gate.bundled_docs import bundled_path
from gate.fsutil import atomic_write

__all__ = [
    "AGENTS",
    "SKILL_NAME",
    "SkillError",
    "SkillTarget",
    "build_skill_zip",
    "install_skill",
    "main",
    "skill_files",
    "skill_targets",
]

SKILL_NAME: Final = "gate-daemon"
AGENTS: Final = ("claude", "agents", "gemini", "cursor")
SkillStatus = Literal["absent", "current", "different", "linked"]
_SOURCES: Final = {
    "SKILL.md": "skills/gate-daemon/SKILL.md",
    "references/CLI.md": "docs/CLI.md",
    "references/INTEGRATIONS.md": "docs/INTEGRATIONS.md",
    "references/POLICY.md": "docs/POLICY.md",
}
_REPOSITORY: Final = "https://github.com/dirk-elsinghorst/gate-daemon/blob"
_EPOCH: Final = (1980, 1, 1, 0, 0, 0)
_UNIX: Final = 3


class SkillError(Exception):
    """The skill cannot be installed there; nothing was written."""


@dataclass(frozen=True)
class SkillTarget:
    """One agent's global skill directory.

    Attributes
    ----------
    agent : str
        One of ``AGENTS``.
    path : Path
        ``<home>/.<agent>/skills/gate-daemon``.
    detected : bool
        Whether ``<home>/.<agent>`` is a directory.
    status : str
        ``absent``, ``current``, ``different`` or ``linked``.
    """

    agent: str
    path: Path
    detected: bool
    status: SkillStatus


def skill_files() -> dict[str, bytes]:
    r"""Return the skill's files by relative POSIX path, sorted, with ``\n`` line endings.

    Returns
    -------
    dict[str, bytes]
        ``SKILL.md`` and ``references/{CLI,INTEGRATIONS,POLICY}.md``. Links that leave ``docs/``
        point at the public repository at this version, as they would be dead in the folder.
    """
    files: dict[str, bytes] = {}
    for name, source in _SOURCES.items():
        text = bundled_path(source).read_bytes().decode("utf-8").replace("\r\n", "\n")
        files[name] = re.sub(r"\]\(\.\./", f"]({_REPOSITORY}/v{__version__}/", text).encode("utf-8")
    return files


def _is_link(path: Path) -> bool:
    is_junction = getattr(path, "is_junction", None)  # Windows junctions; Python 3.12+
    return path.is_symlink() or bool(is_junction is not None and is_junction())


def _status(path: Path, files: dict[str, bytes]) -> SkillStatus:
    if any(_is_link(entry) for entry in (path, path / "references", *(path / n for n in files))):
        return "linked"
    present = 0
    current = True
    for name, data in files.items():
        try:
            current &= (path / name).read_bytes() == data
            present += 1
        except OSError:
            current = False
    if not present:
        return "absent"
    return "current" if current else "different"


def skill_targets(home: Path | None = None) -> list[SkillTarget]:
    """Return the global skill directory of every known agent.

    Parameters
    ----------
    home : Path or None
        Home directory (default: ``Path.home()``).

    Returns
    -------
    list[SkillTarget]
        In the order of ``AGENTS``.
    """
    base = Path.home() if home is None else home
    files = skill_files()
    targets = []
    for agent in AGENTS:
        path = base / f".{agent}" / "skills" / SKILL_NAME
        targets.append(
            SkillTarget(agent, path, (base / f".{agent}").is_dir(), _status(path, files))
        )
    return targets


def install_skill(target: SkillTarget) -> list[Path]:
    """Write the skill's four files; other files in the directory are left alone.

    Parameters
    ----------
    target : SkillTarget
        A target from ``skill_targets``.

    Returns
    -------
    list[Path]
        The files that were written (none if they were already current).

    Raises
    ------
    SkillError
        If the agent's directory does not exist, or the skill directory or a file in it is a link.
    """
    files = skill_files()
    if not target.path.parent.parent.is_dir():
        raise SkillError(f"{target.path.parent.parent} does not exist; install that agent first")
    if _status(target.path, files) == "linked":
        raise SkillError(f"{target.path} is or contains a link; update the skill where it points")
    written = []
    for name, data in files.items():
        path = target.path / name
        if not path.is_file() or path.read_bytes() != data:
            atomic_write(path, data)
            written.append(path)
    return written


def build_skill_zip(out_dir: Path, *, version: str | None = None) -> Path:
    """Write ``gate-daemon-<version>-skill.zip``.

    Entries are stored, not deflated: compressed bytes differ between zlib builds.

    Parameters
    ----------
    out_dir : Path
        Output directory (created if missing).
    version : str or None
        Version in the file name (default: the package version).

    Returns
    -------
    Path
        The archive.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / f"{SKILL_NAME}-{version or __version__}-skill.zip"
    with zipfile.ZipFile(path, "w", zipfile.ZIP_STORED) as archive:
        for name, data in sorted(skill_files().items()):
            entry = zipfile.ZipInfo(f"{SKILL_NAME}/{name}", _EPOCH)
            entry.create_system = _UNIX
            entry.external_attr = 0o100644 << 16
            archive.writestr(entry, data, zipfile.ZIP_STORED)
    return path


def main(argv: Sequence[str] | None = None) -> int:
    """Run ``python -m gate.skill_pack --out-dir DIR``.

    Parameters
    ----------
    argv : Sequence[str] or None
        Arguments (default: ``sys.argv[1:]``).

    Returns
    -------
    int
        ``0``; the archive's path is printed.
    """
    parser = argparse.ArgumentParser(
        prog="python -m gate.skill_pack", description="pack the gate-daemon agent skill"
    )
    parser.add_argument("--out-dir", type=Path, required=True)
    print(build_skill_zip(parser.parse_args(argv).out_dir))
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
