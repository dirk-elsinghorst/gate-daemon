"""Comment-preserving edits of ``gate.yaml`` (``SPEC.md`` §28.6).

``edit_policy`` sets scalar values by key path and leaves every other byte alone: comments, blank
lines, quoting, key order, a BOM and line endings. It splices text at the positions PyYAML reports
and then proves the result: the edited document must load to the original plus exactly the requested
changes. Whatever cannot be proven is refused, never guessed.
"""

from __future__ import annotations

import sys
from collections.abc import Mapping
from typing import Any, Final

import yaml

__all__ = ["PolicyEditError", "edit_policy"]

_BOM: Final = "\ufeff"
_DEFAULT_INDENT: Final = 2


class PolicyEditError(ValueError):
    """The policy cannot be edited safely; nothing was changed. Never echoes file contents."""


def _unshared(value: Any) -> Any:
    """Copy ``value`` so that YAML aliases no longer share one object.

    Otherwise setting a key through one alias would also change the expected document at the other
    places, and an edit that silently affects them all would look correct.
    """
    if isinstance(value, dict):
        return {key: _unshared(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_unshared(item) for item in value]
    return value


def _same(left: Any, right: Any) -> bool:
    """Compare two documents strictly: ``1`` is not ``True`` and key order counts."""
    if type(left) is not type(right):
        return False
    if isinstance(left, dict):
        return list(left) == list(right) and all(_same(left[key], right[key]) for key in left)
    if isinstance(left, list):
        return len(left) == len(right) and all(map(_same, left, right))
    return bool(left == right)


def _expected(document: dict[Any, Any], changes: Mapping[tuple[str, ...], object]) -> Any:
    for path, value in changes.items():
        parent = document
        for key in path[:-1]:
            if parent.get(key) is None:
                parent[key] = {}
            parent = parent[key]
            if not isinstance(parent, dict):
                raise PolicyEditError(f"{'.'.join(path)}: {key} is not a mapping")
        parent[path[-1]] = value
    return document


def _scalar(value: object) -> str:
    """Render one scalar on a single line; strings are always double-quoted."""
    style = '"' if isinstance(value, str) else None
    text = yaml.safe_dump(value, default_style=style, allow_unicode=True, width=sys.maxsize)
    return text.split("\n", 1)[0]


def _indent_step(node: yaml.MappingNode) -> int:
    """Return the indentation the file uses for nested mappings."""
    for _, value in node.value:
        if isinstance(value, yaml.MappingNode) and not value.flow_style and value.value:
            step = int(value.start_mark.column - node.start_mark.column)
            if step > 0:
                return step
    return _DEFAULT_INDENT


def _content_end(node: yaml.Node) -> int:
    """Return where the last scalar below ``node`` ends.

    A block collection's own end mark lies behind the comments that follow it.
    """
    while isinstance(node, yaml.CollectionNode) and not node.flow_style and node.value:
        last = node.value[-1]
        node = last[1] if isinstance(last, tuple) else last
    return int(node.end_mark.index)


def _insert_lines(text: str, position: int, lines: list[str], newline: str) -> str:
    """Insert ``lines`` below the line that holds the content before ``position``."""
    while position > 0 and text[position - 1] in " \t\r\n":
        position -= 1
    end = text.find("\n", position)
    if end < 0:
        text += newline
        end = len(text) - 1
    return text[: end + 1] + "".join(line + newline for line in lines) + text[end + 1 :]


def _new_lines(path: tuple[str, ...], value: object, column: int, step: int) -> list[str]:
    *blocks, last = path
    lines = [f"{' ' * (column + step * n)}{key}:" for n, key in enumerate(blocks)]
    return [*lines, f"{' ' * (column + step * len(blocks))}{last}: {_scalar(value)}"]


def _set(text: str, path: tuple[str, ...], value: object, newline: str) -> str:
    root = yaml.compose(text, Loader=yaml.SafeLoader)
    if not isinstance(root, yaml.MappingNode):
        raise PolicyEditError("the policy must be a YAML mapping")
    step = _indent_step(root)
    node: yaml.Node = root
    column = 0
    for depth, key in enumerate(path):
        if isinstance(node, yaml.ScalarNode) and node.start_mark.index == node.end_mark.index:
            # ``key:`` without a value: give it a block of its own.
            lines = _new_lines(path[depth:], value, column + step, step)
            return _insert_lines(text, node.end_mark.index, lines, newline)
        if not isinstance(node, yaml.MappingNode) or node.flow_style:
            raise PolicyEditError(
                f"{'.'.join(path)}: its parent is not a block mapping; write it on separate lines"
            )
        column = int(node.start_mark.column)
        found = [child for name, child in node.value if name.value == key]
        if not found:
            lines = _new_lines(path[depth:], value, column, step)
            return _insert_lines(text, _content_end(node), lines, newline)
        node = found[-1]
    if not isinstance(node, yaml.ScalarNode):
        raise PolicyEditError(f"{'.'.join(path)} is not a single value")
    start, end = int(node.start_mark.index), int(node.end_mark.index)
    if start == end:
        return f"{text[:start]} {_scalar(value)}{text[end:]}"
    return text[:start] + _scalar(value) + text[end:]


def _lookup(document: Any, path: tuple[str, ...]) -> Any:
    for key in path:
        if not isinstance(document, dict) or key not in document:
            return PolicyEditError  # a sentinel that equals no YAML value
        document = document[key]
    return document


def edit_policy(raw: bytes, changes: Mapping[tuple[str, ...], object]) -> bytes:
    """Set scalar values in a policy and change nothing else.

    Parameters
    ----------
    raw : bytes
        Exact policy bytes (UTF-8, with or without a BOM).
    changes : Mapping[tuple[str, ...], object]
        Key path to new scalar value, e.g. ``{("audit", "sign"): True}``. Missing keys and blocks
        are added; a value that is already set is left as written.

    Returns
    -------
    bytes
        The edited policy.

    Raises
    ------
    PolicyEditError
        If the document is not one YAML mapping, or the edit cannot be proven to change only the
        named values (flow mappings, aliases, ...).
    """
    try:
        text = raw.decode("utf-8")
        document = _unshared(yaml.safe_load(text))
        if not isinstance(document, dict):
            raise PolicyEditError("the policy must be a YAML mapping")
        pending = {
            path: value
            for path, value in changes.items()
            if not _same(_lookup(document, path), value)
        }
        expected = _expected(_unshared(document), pending)
        prefix = _BOM if text.startswith(_BOM) else ""
        body = text.removeprefix(_BOM)
        newline = "\r\n" if "\r\n" in body else "\n"
        for path, value in pending.items():
            body = _set(body, path, value, newline)
        edited = (prefix + body).encode("utf-8")
        actual = _unshared(yaml.safe_load(edited.decode("utf-8")))
    except PolicyEditError:
        raise
    except (yaml.YAMLError, ValueError, RecursionError) as exc:
        raise PolicyEditError(f"the policy cannot be edited ({type(exc).__name__})") from None
    if not _same(actual, expected):
        raise PolicyEditError(
            "the policy cannot be edited without changing something else (an alias or an "
            "unusual layout); edit it by hand"
        )
    return edited
