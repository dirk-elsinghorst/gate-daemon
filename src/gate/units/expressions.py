"""CEL ``expr`` conditions for rules and dynamic taggers (``SPEC.md`` §10).

Expressions are compiled once at ``bind()`` time and evaluated against exactly four
read-only variables: ``action``, ``payload``, ``session_labels`` and ``target_labels``
(plus the identity helpers and the pure ``url_has_exfil_shape``, ``SPEC.md`` §26.2).
The payload is copied into strict JSON types first (``bool`` stays ``bool``, strings stay
strings, nothing is coerced), so no host object or callable ever reaches the engine.

Evaluation never raises: a runtime error or a non-``bool`` result is reported as a
fail-closed match together with the error *type* only, never the engine's message (which
may quote payload keys or values).
"""

from __future__ import annotations

import asyncio
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass, field
from typing import Any, Final

import cel

from gate.identity import origin_functions
from gate.urls import url_has_exfil_shape

__all__ = [
    "ADMITTED_FUNCTION",
    "IDENTITY_FUNCTIONS",
    "ORIGIN_FUNCTION",
    "CompiledExpr",
    "ExprInputs",
    "ExprResult",
    "NON_BOOL_RESULT",
    "URL_SHAPE_FUNCTION",
    "compile_expr",
]

NON_BOOL_RESULT: Final = "non-bool result"
ADMITTED_FUNCTION: Final = "admitted"
ORIGIN_FUNCTION: Final = "arg_origin"
#: Pure URL exfil-shape helper (``SPEC.md`` §26.2); needs no ``identity_admission``.
URL_SHAPE_FUNCTION: Final = "url_has_exfil_shape"
#: CEL helpers that need ``identity_admission`` (``SPEC.md`` §14.5, §14.9).
IDENTITY_FUNCTIONS: Final = (ADMITTED_FUNCTION, ORIGIN_FUNCTION)
_MAX_DEPTH: Final = 64
_PASSTHROUGH: Final = (KeyboardInterrupt, SystemExit, GeneratorExit, asyncio.CancelledError)


class ExprConversionError(TypeError):
    """Raised when a payload value has no exact JSON/CEL counterpart."""


@dataclass(frozen=True, slots=True)
class ExprResult:
    """Outcome of evaluating one expression.

    Attributes
    ----------
    matched : bool
        ``True`` if the expression evaluated to ``true`` **or** failed (fail closed).
    error : str or None
        Exception class name, or ``NON_BOOL_RESULT``, when evaluation failed; else ``None``.
    """

    matched: bool
    error: str | None = None


class ExprInputs:
    """Per-event expression inputs; the payload is converted at most once.

    Parameters
    ----------
    action : str
        Tool or action name.
    payload : Mapping[str, Any]
        Original (unredacted) tool arguments.
    session_labels : Collection[str]
        Session labels currently held.
    origins : Mapping[str, str]
        Highest-trust tier per indexed digest, for ``admitted()`` / ``arg_origin()``
        (``SPEC.md`` §14.8, §14.9).
    """

    __slots__ = ("_action", "_payload", "_converted", "_session_labels", "functions")

    def __init__(
        self,
        action: str,
        payload: Mapping[str, Any],
        session_labels: Collection[str],
        origins: Mapping[str, str] | None = None,
    ) -> None:
        self._action = action
        self._payload = payload
        self._converted: dict[str, Any] | None = None
        self._session_labels = sorted(session_labels)
        self.functions: dict[str, Callable[[Any], Any]] = origin_functions(
            {} if origins is None else origins  # no truthiness: a lazy map's len() is O(index)
        )
        self.functions[URL_SHAPE_FUNCTION] = url_has_exfil_shape

    def variables(self, target_labels: Collection[str]) -> dict[str, Any]:
        """Return the four CEL variables for one item.

        Parameters
        ----------
        target_labels : Collection[str]
            Labels carried by the item's targets.

        Returns
        -------
        dict[str, Any]
            Fresh ``action`` / ``payload`` / ``session_labels`` / ``target_labels`` values.

        Raises
        ------
        ExprConversionError
            If the payload holds a value with no exact JSON counterpart.
        """
        if self._converted is None:
            self._converted = _json_map(self._payload, 0)
        return {
            "action": self._action,
            "payload": self._converted,
            "session_labels": list(self._session_labels),
            "target_labels": sorted(target_labels),
        }


@dataclass(frozen=True, slots=True)
class CompiledExpr:
    """A CEL expression compiled at bind time.

    Attributes
    ----------
    source : str
        The expression text from ``gate.yaml``.
    program : cel.Program
        The compiled program (excluded from equality).
    """

    source: str
    program: cel.Program = field(compare=False, repr=False)

    @property
    def identity_functions(self) -> tuple[str, ...]:
        """The identity helpers the expression calls (static analysis, no evaluation)."""
        try:
            used = set(self.program.functions())
        except Exception:  # unknown: assume all, so a disabled floor is caught at bind
            return IDENTITY_FUNCTIONS
        return tuple(name for name in IDENTITY_FUNCTIONS if name in used)

    def evaluate(self, inputs: ExprInputs, target_labels: Collection[str]) -> ExprResult:
        """Evaluate the expression, failing closed on any error.

        Parameters
        ----------
        inputs : ExprInputs
            Per-event inputs.
        target_labels : Collection[str]
            Labels carried by the item's targets.

        Returns
        -------
        ExprResult
            ``matched`` is the boolean result, or ``True`` with ``error`` set when the
            evaluation raised or did not return a ``bool``.
        """
        try:
            context = cel.Context(
                variables=inputs.variables(target_labels), functions=dict(inputs.functions)
            )
            result = self.program.execute(context)
        except _PASSTHROUGH:
            raise
        except BaseException as exc:  # incl. Rust panics surfaced as BaseException
            return ExprResult(matched=True, error=type(exc).__name__)
        if type(result) is not bool:
            return ExprResult(matched=True, error=NON_BOOL_RESULT)
        return ExprResult(matched=result)


def compile_expr(raw: Any, where: str) -> CompiledExpr:
    """Validate and compile an ``expr`` value.

    Parameters
    ----------
    raw : Any
        The raw ``expr`` value from the policy.
    where : str
        Path of the ``expr`` key, used in error messages (e.g. ``security_unit.rules[0].expr``).

    Returns
    -------
    CompiledExpr
        The compiled expression.

    Raises
    ------
    ValueError
        If ``raw`` is not a non-empty string or is not valid CEL.
    """
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{where} must be a non-empty CEL expression string")
    try:
        program = cel.compile(raw)
    except Exception as exc:
        raise ValueError(f"{where} is not a valid CEL expression: {exc}") from exc
    return CompiledExpr(source=raw, program=program)


def _json_value(value: Any, depth: int) -> Any:
    if depth > _MAX_DEPTH:
        raise ExprConversionError("payload nesting too deep")
    if value is None or isinstance(value, bool | str):
        return value
    if isinstance(value, int):
        return int(value)
    if isinstance(value, float):
        return float(value)
    if isinstance(value, list | tuple):
        return [_json_value(item, depth + 1) for item in value]
    if isinstance(value, Mapping):
        return _json_map(value, depth + 1)
    raise ExprConversionError(f"unsupported payload value type {type(value).__name__}")


def _json_map(mapping: Mapping[Any, Any], depth: int) -> dict[str, Any]:
    converted: dict[str, Any] = {}
    for key, item in mapping.items():
        if not isinstance(key, str):
            raise ExprConversionError("payload map keys must be strings")
        converted[key] = _json_value(item, depth)
    return converted
