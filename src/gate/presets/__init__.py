"""Built-in policy presets and the strictly additive ``extends`` merge (``SPEC.md`` §8.2).

Presets are ``security_unit`` fragments shipped inside the package. They are never read
from the working directory. A local policy may only *add* to a preset: it can declare new
labels, taggers, rules and probes, but it can never redeclare a preset label, reuse a
preset id, or disable ``self_protect``. A preset may extend other presets
(``gate:strict`` extends ``gate:default``); ``extends`` lists are expanded parents-first and
deduplicated (``SPEC.md`` §9.4).
"""

from __future__ import annotations

import copy
from collections.abc import Mapping
from functools import cache
from importlib import resources
from typing import Any, Final

import yaml

PRESET_NAMES: Final[tuple[str, ...]] = ("gate:default", "gate:strict")
RESERVED_ID_PREFIX: Final = "gate."
_PRESET_FILES: Final = {"gate:default": "default.yaml", "gate:strict": "strict.yaml"}
_PRESET_PARENTS: Final[dict[str, tuple[str, ...]]] = {"gate:strict": ("gate:default",)}
_ITEM_SECTIONS: Final = ("taggers", "rules", "probes")


@cache
def _raw_preset(name: str) -> Mapping[str, Any]:
    text = resources.files(__name__).joinpath(_PRESET_FILES[name]).read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    if not isinstance(data, dict):  # pragma: no cover - packaging error
        raise ValueError(f"preset {name} is malformed")
    return data


def load_preset(name: str) -> dict[str, Any]:
    """Return a fresh deep copy of a built-in preset's ``security_unit`` fragment.

    Parameters
    ----------
    name : str
        Preset name, e.g. ``"gate:default"``.

    Returns
    -------
    dict[str, Any]
        The preset fragment (safe to mutate).

    Raises
    ------
    ValueError
        If ``name`` is not a built-in preset.
    """
    if name not in _PRESET_FILES:
        raise ValueError(f"unknown preset {name!r}; built-in presets: {list(PRESET_NAMES)}")
    return copy.deepcopy(dict(_raw_preset(name)))


def preset_item(item_id: str) -> Mapping[str, Any] | None:
    """Return the canonical definition of a preset tagger/rule/probe by id.

    Parameters
    ----------
    item_id : str
        Item id (preset ids use the reserved ``gate.`` prefix).

    Returns
    -------
    Mapping[str, Any] or None
        The item as shipped in its preset, or ``None`` if no preset defines it.
    """
    for name in PRESET_NAMES:
        preset = _raw_preset(name)
        for section in _ITEM_SECTIONS:
            for item in preset.get(section, []):
                if isinstance(item, Mapping) and item.get("id") == item_id:
                    return item
    return None


def _validate_extends(raw: Any) -> list[str]:
    if not isinstance(raw, list) or not raw:
        raise ValueError("extends must be a non-empty list of built-in preset names")
    for name in raw:
        if not isinstance(name, str) or name not in _PRESET_FILES:
            raise ValueError(
                f"extends: {name!r} is not a built-in preset (available: {list(PRESET_NAMES)})"
            )
    if len(set(raw)) != len(raw):
        raise ValueError("extends must not list a preset twice")
    return list(raw)


def _expand(names: list[str]) -> list[str]:
    """Expand presets into their parents (depth-first, parents first), deduplicated."""
    expanded: list[str] = []

    def visit(name: str) -> None:
        for parent in _PRESET_PARENTS.get(name, ()):
            visit(parent)
        if name not in expanded:
            expanded.append(name)

    for name in names:
        visit(name)
    return expanded


def resolve_extends(document: Mapping[str, Any]) -> dict[str, Any]:
    """Resolve ``extends`` into a single, strictly additive ``security_unit``.

    Parameters
    ----------
    document : Mapping[str, Any]
        Parsed ``gate.yaml`` document.

    Returns
    -------
    dict[str, Any]
        A copy of the document without ``extends`` whose ``security_unit`` holds the
        preset items first (each preset after its parents), then the local items.
        Documents without ``extends`` are returned unchanged (as a copy).

    Raises
    ------
    ValueError
        If ``extends`` is malformed, or the local policy tries to redeclare a preset
        label, reuse a preset id, or disable ``self_protect``.
    """
    resolved = copy.deepcopy(dict(document))
    if "extends" not in resolved:
        return resolved
    names = _expand(_validate_extends(resolved.pop("extends")))

    local_raw = resolved.get("security_unit", {})
    if local_raw is None:
        local_raw = {}
    if not isinstance(local_raw, Mapping):
        raise ValueError("security_unit must be a mapping")
    local = dict(local_raw)
    if local.get("self_protect", True) is not True:
        raise ValueError("security_unit.self_protect cannot be disabled when extending a preset")

    merged: dict[str, Any] = {
        "context_mode": "BLIND",
        "self_protect": True,
        "labels": {},
        "taggers": [],
        "rules": [],
        "probes": [],
    }
    read_only: list[str] = []
    preset_ids: set[str] = set()
    for name in names:
        preset = load_preset(name)
        if "critic_enabled" in preset:  # baseline; a local value overrides it (SPEC.md §20.1)
            merged["critic_enabled"] = preset["critic_enabled"]
        for label, spec in preset.get("labels", {}).items():
            if label in merged["labels"]:
                raise ValueError(f"preset {name} redeclares label {label}")
            merged["labels"][label] = spec
        for section in _ITEM_SECTIONS:
            for item in preset.get(section, []):
                preset_ids.add(str(item.get("id")))
                merged[section].append(item)
        read_only += preset.get("read_only_tools", [])

    labels = local.pop("labels", None) or {}
    if not isinstance(labels, Mapping):
        raise ValueError("security_unit.labels must be a mapping")
    for label, spec in labels.items():
        if label in merged["labels"]:
            raise ValueError(
                f"security_unit.labels.{label} is declared by a preset and cannot be redeclared"
            )
        merged["labels"][label] = spec

    for section in _ITEM_SECTIONS:
        items = local.pop(section, None) or []
        if not isinstance(items, list):
            raise ValueError(f"security_unit.{section} must be a list")
        for item in items:
            item_id = item.get("id") if isinstance(item, Mapping) else None
            if item_id in preset_ids:
                raise ValueError(f"security_unit.{section}: id {item_id!r} is defined by a preset")
            if isinstance(item_id, str) and item_id.startswith(RESERVED_ID_PREFIX):
                raise ValueError(
                    f"security_unit.{section}: id {item_id!r} uses the reserved "
                    f"'{RESERVED_ID_PREFIX}' prefix"
                )
            merged[section].append(item)

    local_read_only = local.pop("read_only_tools", None) or []
    if not isinstance(local_read_only, list):
        raise ValueError("security_unit.read_only_tools must be a list")
    read_only += local_read_only
    if read_only:  # union, first occurrence wins (presets first, then local)
        merged["read_only_tools"] = list(dict.fromkeys(read_only))

    local.pop("self_protect", None)
    merged.update(local)  # context_mode, critic_model, and unknown keys (rejected later)
    resolved["security_unit"] = merged
    return resolved
