"""Reference docs and the agent skill bundled inside the wheel (``SPEC.md`` §25.6).

The wheel carries ``docs/CLI.md``, ``docs/POLICY.md``, ``docs/INTEGRATIONS.md`` and
``skills/gate-daemon/SKILL.md`` under ``gate/_bundled/`` (Hatchling ``force-include``), so an
installed ``gate`` can point people and agents at docs that match its exact version. In a source
checkout or an editable install the same files are read from the repository instead; no copy is
kept under ``src/gate/``. Stdlib only.
"""

from __future__ import annotations

from importlib import resources
from pathlib import Path
from typing import Final

__all__ = ["BUNDLED_FILES", "bundled_path"]

BUNDLED_FILES: Final = (
    "docs/CLI.md",
    "docs/POLICY.md",
    "docs/INTEGRATIONS.md",
    "skills/gate-daemon/SKILL.md",
)
_BUNDLE_DIR: Final = "_bundled"


def bundled_path(name: str) -> Path:
    """Return a readable path for one bundled file.

    Parameters
    ----------
    name : str
        One of ``BUNDLED_FILES``, e.g. ``"docs/POLICY.md"``.

    Returns
    -------
    Path
        ``gate/_bundled/<name>`` inside an installed wheel; otherwise ``<checkout>/<name>``
        (source checkouts and editable installs).

    Raises
    ------
    ValueError
        If ``name`` is not one of ``BUNDLED_FILES`` (so no traversal is possible).
    FileNotFoundError
        If the file is in neither place (a broken install).
    """
    if name not in BUNDLED_FILES:
        raise ValueError(f"not a bundled file: {name!r} (choose from {', '.join(BUNDLED_FILES)})")
    package = Path(str(resources.files("gate")))
    for candidate in (package / _BUNDLE_DIR / name, package.parent.parent / name):
        if candidate.is_file():
            return candidate
    raise FileNotFoundError(f"bundled file {name} is missing from this installation")
