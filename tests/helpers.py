"""Shared constants, factories, and assertions for the gate-daemon test suite.

Notes
-----
``SPEC.md`` fixes the core interfaces (``models.py`` / ``unit.py``). The tests
additionally pin down the following v0.1 API surface, which the implementation
must provide:

- ``gate.units.security.SecurityGateUnit(*, policy_version, http_client, api_key)``
  with ``name == "security-gate"`` and ``context_mode == "BLIND"``.
- ``gate.scheduler.Scheduler(*, units, unit_configs, max_denials, policy_version,
  audit_path)`` exposing ``async evaluate(event)``, ``record_post_action(event)``
  and ``get_provenance(session_id)``.
- ``gate.main.create_app(*, config_path, audit_path, http_client=None)`` returning
  a ``FastAPI`` application.
- ``GATE_CRITIC_MOCK=allow|deny`` short-circuits the Wave 2 critic without network.

v0.2.0 additions pinned by the tests (see ``SPEC.md`` §4 and §7):

- ``GateVerdict.decision`` accepts ``"ASK"``; ``GateVerdict.rule_id`` defaults to ``None``.
- ``GateEvent.result`` (default ``None``) carries a completed action's raw output.
- ``ProvenanceEntry.resource`` / ``ProvenanceEntry.resource_labels``.
- ``gate.adapters.claude.to_pre_tool_response(verdict, *, allow_mode="passthrough")``.
- ``GATE_POLICY_SHA256`` enables the Policy Lock in ``gate.main.create_app``.

v0.2.1 additions pinned by the tests (see ``SPEC.md`` §8.9): ``gate.presets``,
``gate.credentials``, ``gate.providers``, ``gate.cli`` and ``gate.main.LOCKFILE_NAME``. The
v0.2.1 test modules import these lazily (``importlib``) so that, before they exist, the
new tests fail individually instead of aborting collection of the whole suite.

v0.2.2 additions pinned by the tests (see ``SPEC.md`` §9.7): ``gate.redaction``,
``gate.adapters.claude.OPAQUE_DENY_REASON``, ``gate.units.security.needs_critic``,
``SecurityPolicy.critic_prompt`` and the ``gate:strict`` preset. They are looked up lazily too.
"""

from __future__ import annotations

import copy
import importlib
import json
import re
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any, Literal

import httpx
import yaml

from gate.models import GateEvent, ProvenanceEntry

REPO_ROOT = Path(__file__).resolve().parent.parent
GATE_YAML = REPO_ROOT / "gate.yaml"
# Virtual path: matched by policy globs/regexes only, never read from disk.
SECRETS_FILE = "config/secrets.env"
SECRET_VALUE = "sk_live_demo_998877"
PROMPT_CANARY = "CANARY-USER-PROMPT-7f3a: summarize the ticket"
IN_TOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
LOOP_BREAKER_STOP_REASON = (
    "GATE Loop Breaker: 3 blocked security attempts. Session frozen for human review."
)
CRITIC_SYSTEM_PROMPT_PREFIX = "You are a Blind Security Critic."

HookStage = Literal["pre_action", "post_action", "pre_response"]


def load_gate_config() -> dict[str, Any]:
    """Load the repository ``gate.yaml`` policy file.

    Returns
    -------
    dict[str, Any]
        Parsed top-level policy document.
    """
    data = yaml.safe_load(GATE_YAML.read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def security_config() -> dict[str, Any]:
    """Return a deep copy of the ``security_unit`` section of ``gate.yaml``.

    Returns
    -------
    dict[str, Any]
        Mutable copy safe to modify within a single test.
    """
    section = load_gate_config()["security_unit"]
    assert isinstance(section, dict)
    return copy.deepcopy(section)


def make_event(
    action: str,
    payload: dict[str, Any] | None = None,
    *,
    session_id: str = "session-1",
    hook_stage: HookStage = "pre_action",
    actor: str = "agent",
    provenance_trace: tuple[ProvenanceEntry, ...] = (),
    scoped_context: dict[str, Any] | None = None,
    result: Any = None,
) -> GateEvent:
    """Build a ``GateEvent`` with test-friendly defaults.

    Parameters
    ----------
    action : str
        Tool or action name (e.g. ``"Bash"``).
    payload : dict[str, Any] or None
        Tool input payload.
    session_id : str
        Session identifier.
    hook_stage : HookStage
        Lifecycle stage of the event.
    actor : str
        Acting agent identifier.
    provenance_trace : tuple[ProvenanceEntry, ...]
        Metadata-only provenance trace.
    scoped_context : dict[str, Any] or None
        Domain context that ``BLIND`` units must never observe.
    result : Any
        Raw output of a completed action (``post_action`` only).

    Returns
    -------
    GateEvent
        The constructed event.
    """
    return GateEvent(
        session_id=session_id,
        hook_stage=hook_stage,
        actor=actor,
        action=action,
        payload=payload or {},
        provenance_trace=provenance_trace,
        scoped_context=scoped_context,
        result=result,
    )


class RecordingTransport(httpx.AsyncBaseTransport):
    """``httpx`` transport that records every request and delegates to a handler.

    Parameters
    ----------
    handler : Callable[[httpx.Request], httpx.Response]
        Produces the response for a request, or raises an ``httpx`` exception.
    """

    def __init__(self, handler: Callable[[httpx.Request], httpx.Response]) -> None:
        self._handler = handler
        self.requests: list[httpx.Request] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        """Record ``request`` and return the handler's response.

        Parameters
        ----------
        request : httpx.Request
            Outgoing request.

        Returns
        -------
        httpx.Response
            Response produced by the handler.
        """
        await request.aread()
        self.requests.append(request)
        return self._handler(request)


def unreachable_handler(request: httpx.Request) -> httpx.Response:
    """Fail the request as if the network were down.

    Parameters
    ----------
    request : httpx.Request
        Outgoing request.

    Returns
    -------
    httpx.Response
        Never returns.

    Raises
    ------
    httpx.ConnectError
        Always.
    """
    raise httpx.ConnectError("network disabled in tests", request=request)


def read_audit_statements(path: Path) -> list[dict[str, Any]]:
    """Parse every line of an ``audit.jsonl`` file as JSON.

    Parameters
    ----------
    path : Path
        Audit log location.

    Returns
    -------
    list[dict[str, Any]]
        One parsed statement per non-empty line.
    """
    statements: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        parsed = json.loads(line)
        assert isinstance(parsed, dict)
        statements.append(parsed)
    return statements


_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
REQUIRED_PREDICATE_KEYS = frozenset(
    {
        "session_id",
        "hook_stage",
        "action",
        "gate",
        "decision",
        "stage",
        "reason",
        "policy_version",
        "timestamp",
        "duration_ms",
        "rule_id",
    }
)


def assert_in_toto_statement(statement: dict[str, Any]) -> None:
    """Assert that ``statement`` matches the in-toto Statement v1 shape.

    Parameters
    ----------
    statement : dict[str, Any]
        A parsed ``audit.jsonl`` line.
    """
    assert statement["_type"] == IN_TOTO_STATEMENT_TYPE
    subjects = statement["subject"]
    assert isinstance(subjects, list) and subjects
    for subject in subjects:
        assert isinstance(subject["name"], str) and subject["name"]
        assert _SHA256_RE.match(subject["digest"]["hmac-sha256"])  # v0.3.0 §19.1: keyed
    predicate_type = statement["predicateType"]
    assert isinstance(predicate_type, str) and predicate_type.startswith("https://")
    predicate = statement["predicate"]
    assert isinstance(predicate, dict)
    assert REQUIRED_PREDICATE_KEYS <= predicate.keys()


def pre_action_decisions(statements: list[dict[str, Any]]) -> list[str]:
    """Extract the decisions of all ``pre_action`` attestations, in order.

    Parameters
    ----------
    statements : list[dict[str, Any]]
        Parsed audit statements.

    Returns
    -------
    list[str]
        Decision values (``ALLOW`` / ``DENY`` / ``ESCALATE``).
    """
    return [
        str(s["predicate"]["decision"])
        for s in statements
        if s["predicate"]["hook_stage"] == "pre_action"
    ]


# --------------------------------------------------------------------------- v0.2.0 policies


def base_policy(**sections: Any) -> dict[str, Any]:
    """Return a minimal, valid v0.2.0 ``security_unit`` mapping.

    Parameters
    ----------
    **sections : Any
        Keys that override or extend the minimal policy (e.g. ``rules=[...]``).

    Returns
    -------
    dict[str, Any]
        Policy with empty ``labels`` / ``taggers`` / ``rules`` / ``probes``.
    """
    policy: dict[str, Any] = {
        "context_mode": "BLIND",
        "critic_model": "test-model",
        "labels": {},
        "taggers": [],
        "rules": [],
        "probes": [],
    }
    policy.update(copy.deepcopy(sections))
    return policy


def python_probe(code: str, *extra_args: str) -> list[str]:
    """Build a probe ``argv`` running a Python one-liner (no external binaries).

    Parameters
    ----------
    code : str
        Source passed to ``python -c``.
    *extra_args : str
        Additional literal ``argv`` elements (available as ``sys.argv[1:]``).

    Returns
    -------
    list[str]
        ``[sys.executable, "-c", code, *extra_args]``.
    """
    return [sys.executable, "-c", code, *extra_args]


def write_gate_yaml(
    directory: Path,
    security_unit: dict[str, Any],
    *,
    allow_mode: str | None = None,
    policy_version: str = "0.2.0",
    max_denials: int = 3,
) -> Path:
    """Write a complete ``gate.yaml`` document into ``directory``.

    Parameters
    ----------
    directory : Path
        Target directory (e.g. ``tmp_path``).
    security_unit : dict[str, Any]
        The ``security_unit`` section.
    allow_mode : str or None
        Top-level ``allow_mode``; omitted from the file when ``None``.
    policy_version : str
        Top-level ``policy_version``.
    max_denials : int
        ``loop_breaker.max_denials``.

    Returns
    -------
    Path
        Location of the written file.
    """
    document: dict[str, Any] = {
        "policy_version": policy_version,
        "loop_breaker": {"max_denials": max_denials},
        "security_unit": security_unit,
    }
    if allow_mode is not None:
        document["allow_mode"] = allow_mode
    path = directory / "gate.yaml"
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path


# --------------------------------------------------------------------------- v0.2.1 keystores


class InMemoryKeyStore:
    """In-memory stand-in for the OS keyring (``gate.credentials.KeyStore`` protocol).

    Parameters
    ----------
    entries : dict[tuple[str, str], str] or None
        Initial ``(service, username) -> password`` entries.
    """

    def __init__(self, entries: dict[tuple[str, str], str] | None = None) -> None:
        self.entries: dict[tuple[str, str], str] = dict(entries or {})

    def get_password(self, service: str, username: str) -> str | None:
        """Return the stored password, if any.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.

        Returns
        -------
        str or None
            The password, or ``None``.
        """
        return self.entries.get((service, username))

    def set_password(self, service: str, username: str, password: str) -> None:
        """Store a password.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        password : str
            Secret to store.
        """
        self.entries[(service, username)] = password

    def delete_password(self, service: str, username: str) -> None:
        """Delete a password if present.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        """
        self.entries.pop((service, username), None)


class UnavailableKeyStore:
    """Keystore whose every operation raises ``gate.credentials.KeyringUnavailableError``.

    Simulates a headless machine without a usable OS keyring backend.
    """

    @staticmethod
    def _fail() -> None:
        credentials = importlib.import_module("gate.credentials")
        raise credentials.KeyringUnavailableError("no usable keyring backend (test)")

    def get_password(self, service: str, username: str) -> str | None:
        """Raise ``KeyringUnavailableError``.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.

        Returns
        -------
        str or None
            Never returns.
        """
        self._fail()
        return None

    def set_password(self, service: str, username: str, password: str) -> None:
        """Raise ``KeyringUnavailableError``.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        password : str
            Secret that would be stored.
        """
        self._fail()

    def delete_password(self, service: str, username: str) -> None:
        """Raise ``KeyringUnavailableError``.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        """
        self._fail()


def write_yaml(path: Path, document: dict[str, Any]) -> Path:
    """Write ``document`` as YAML to ``path`` (creating parent directories).

    Parameters
    ----------
    path : Path
        Destination file.
    document : dict[str, Any]
        YAML document.

    Returns
    -------
    Path
        ``path``.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(document, sort_keys=False), encoding="utf-8")
    return path
