"""v0.3.0 Part 2 contracts: multi-transport PIP probes and ``expr``-gated probes (``SPEC.md`` §17).

All offline: plugins are injected (or resolved from a patched entry-point table) and HTTP probes
use an ``httpx.MockTransport``. One focused test per behavioral contract:

- ``type`` defaults to ``subprocess`` (unchanged) and each transport rejects foreign keys (§17.1);
- the HTTP SSRF guard rejects loopback (unless opted in) and always link-local / metadata hosts;
- plugin and HTTP probes pass, flag, and fail closed (missing plugin, exception, bad return,
  timeout, non-2xx, redirect, invalid JSON, transport errors) without logging content or headers;
- every transport shares the per-session ``(probe id, content digest)`` cache, never caching
  failures;
- ``expr`` gates a probe after its matchers: ``false`` skips the call, a runtime error fails
  closed (§17.3).
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections.abc import Callable, Mapping
from typing import Any

import httpx
import pytest

from gate.models import GateEvent
from gate.scheduler import Scheduler
from gate.units.policy import SecurityPolicy
from gate.units.security import SecurityGateUnit
from tests.helpers import base_policy, make_event

SESSION = "session-1"
PIP_URL = "https://pip.example/v1/check"
SECRET_HEADER = "Bearer PIP-SECRET-TOKEN-0451"
CANARY = "PAYLOAD-CANARY-8086"
ERROR_CANARY = "EXCEPTION-CANARY-2600"
LABELS = {"FLAGGED": {"description": "A PIP flagged the tool output."}}


def _probe(
    transport: str | None = None, *, source: str = "payload", **extra: Any
) -> dict[str, Any]:
    probe: dict[str, Any] = {
        "id": f"pip-{transport or 'default'}",
        "match": [{"tool": "send_email"}],
        "stdin_source": source,
        "timeout_ms": 500,
        "on_exit_nonzero": "DENY" if source == "payload" else "TAG",
    }
    if source == "result":
        probe.update(labels=["FLAGGED"], scope=["session"])
    if transport is not None:
        probe["type"] = transport
    if transport == "plugin":
        probe["plugin"] = "scanner"
    elif transport == "http":
        probe["url"] = PIP_URL
        probe["headers"] = {"Authorization": SECRET_HEADER}
    else:
        probe["argv"] = ["true"]
    probe.update(extra)
    return probe


def _bind(*probes: dict[str, Any], **sections: Any) -> SecurityPolicy:
    return SecurityPolicy.from_config(base_policy(labels=LABELS, probes=list(probes), **sections))


class _Plugin:
    """Injected plugin that records its stdin and returns a scripted value."""

    def __init__(self, *returns: Any) -> None:
        self.calls: list[bytes] = []
        self._returns = list(returns)

    def __call__(self, data: bytes) -> Any:
        self.calls.append(data)
        value = self._returns.pop(0) if len(self._returns) > 1 else self._returns[0]
        if isinstance(value, BaseException):
            raise value
        return value


class _Http:
    """``httpx.MockTransport`` handler that records requests and returns scripted replies."""

    def __init__(self, *replies: Callable[[httpx.Request], httpx.Response]) -> None:
        self.requests: list[httpx.Request] = []
        self._replies = list(replies)

    def __call__(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        reply = self._replies.pop(0) if len(self._replies) > 1 else self._replies[0]
        return reply(request)

    def client(self) -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(self))


def _json(body: Any, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(status, json=body)


def _unit(
    *probes: dict[str, Any],
    plugins: Mapping[str, Any] | None = None,
    http: _Http | None = None,
    **sections: Any,
) -> SecurityGateUnit:
    unit = SecurityGateUnit(
        policy_version="0.3.0",
        probe_plugins=plugins,
        probe_http_client=None if http is None else http.client(),
    )
    unit.bind(SESSION, base_policy(labels=LABELS, probes=list(probes), **sections))
    return unit


def _send(to: str = "bob@corp.example", session_id: str = SESSION) -> GateEvent:
    return make_event("send_email", {"to": to, "body": CANARY}, session_id=session_id)


def _decision(unit: SecurityGateUnit, event: GateEvent) -> str | None:
    verdict = unit.check_deterministic(event)
    return None if verdict is None else verdict.decision


# --------------------------------------------------------------------------- §17.1 shape


def test_subprocess_stays_the_default_and_each_type_rejects_foreign_keys() -> None:
    """Default to ``subprocess``; reject keys that belong to another transport."""
    policy = _bind(_probe(), _probe("plugin"), _probe("http"))
    assert [probe.type for probe in policy.probes] == ["subprocess", "plugin", "http"]
    assert policy.probes[0].argv == ("true",)

    for bad in (
        _probe(plugin="scanner"),
        _probe(url=PIP_URL),
        _probe("subprocess", headers={"X-Key": "v"}),
        _probe("plugin", argv=["true"]),
        _probe("plugin", url=PIP_URL),
        _probe("http", argv=["true"]),
        _probe("http", plugin="scanner"),
    ):
        with pytest.raises(ValueError):
            _bind(bad)


@pytest.mark.parametrize(
    "probe",
    [
        _probe("grpc"),
        {k: v for k, v in _probe("plugin").items() if k != "plugin"},
        _probe("plugin", plugin=""),
        {k: v for k, v in _probe("http").items() if k != "url"},
        _probe("http", url="ftp://pip.example/check"),
        _probe("http", url="https:///no-host"),
        _probe("http", url="https://pip.example/check/{payload.to}"),
        _probe("http", headers={"Authorization": 42}),
        _probe("http", headers=["Authorization"]),
        _probe("http", allow_loopback="yes"),
        {k: v for k, v in _probe("plugin").items() if k != "timeout_ms"},
        {k: v for k, v in _probe("http").items() if k != "timeout_ms"},
    ],
    ids=[
        "unknown-type",
        "plugin-missing-name",
        "plugin-empty-name",
        "http-missing-url",
        "http-ftp",
        "http-no-host",
        "http-interpolation",
        "http-header-value-not-str",
        "http-headers-not-mapping",
        "http-loopback-not-bool",
        "plugin-missing-timeout",
        "http-missing-timeout",
    ],
)
def test_transport_fields_are_strictly_validated(probe: dict[str, Any]) -> None:
    """Reject unknown types, missing or malformed transport fields, and URL templates."""
    with pytest.raises(ValueError):
        _bind(probe)


@pytest.mark.parametrize(
    ("host", "loopback"),
    [
        ("localhost", True),
        ("api.localhost", True),
        ("127.0.0.1", True),
        ("127.42.0.9", True),
        ("[::1]", True),
        ("169.254.169.254", False),
        ("[fe80::1]", False),
        ("0.0.0.0", False),
        ("[::ffff:127.0.0.1]", True),
        ("[::ffff:169.254.169.254]", False),
        ("metadata.google.internal", False),
        ("2130706433", False),
        ("127.1", False),
        ("0x7f000001", False),
    ],
)
def test_http_ssrf_guard(host: str, loopback: bool) -> None:
    """Reject loopback unless ``allow_loopback``; always reject link-local and metadata hosts."""
    url = f"http://{host}:8080/check"
    with pytest.raises(ValueError):
        _bind(_probe("http", url=url))
    if loopback:
        (probe,) = _bind(_probe("http", url=url, allow_loopback=True)).probes
        assert probe.url == url
    else:
        with pytest.raises(ValueError):
            _bind(_probe("http", url=url, allow_loopback=True))


# --------------------------------------------------------------------------- §17.1 plugin


def test_plugin_probe_passes_and_flags_on_the_payload_bytes() -> None:
    """``0`` / ``False`` pass; ``True`` / non-zero ``int`` apply ``on_exit_nonzero``."""
    plugin = _Plugin(False, 0, True, 3)
    unit = _unit(_probe("plugin"), plugins={"scanner": plugin})

    assert _decision(unit, _send("a@corp.example")) is None
    assert _decision(unit, _send("b@corp.example")) is None
    flagged = unit.check_deterministic(_send("c@corp.example"))
    assert flagged is not None
    assert (flagged.decision, flagged.rule_id) == ("DENY", "pip-plugin")
    assert _decision(unit, _send("d@corp.example")) == "DENY"
    expected = {"body": CANARY, "to": "a@corp.example"}
    assert plugin.calls[0] == json.dumps(expected, sort_keys=True, separators=(",", ":")).encode()


def test_plugin_probe_fails_closed_without_leaking(caplog: pytest.LogCaptureFixture) -> None:
    """Missing plugin, exception, non-int return and timeout apply ``on_timeout``; never cached."""
    caplog.set_level(logging.DEBUG)
    release = threading.Event()

    def hangs(data: bytes) -> int:
        release.wait(5)
        return 0

    plugins: dict[str, Any] = {
        "raises": _Plugin(RuntimeError(ERROR_CANARY)),
        "weird": _Plugin("clean", None, 1.0),
        "hangs": hangs,
    }
    try:
        for name, timeout_ms in (("absent", 500), ("raises", 500), ("weird", 500), ("hangs", 50)):
            unit = _unit(
                _probe("plugin", plugin=name, timeout_ms=timeout_ms, on_timeout="ASK"),
                plugins=plugins,
            )
            started = time.monotonic()
            for _ in range(3 if name == "weird" else 2):
                assert _decision(unit, _send()) == "ASK", name
            assert time.monotonic() - started < 2.0, name
    finally:
        release.set()

    assert len(plugins["raises"].calls) == 2
    assert len(plugins["weird"].calls) == 3
    assert CANARY not in caplog.text and ERROR_CANARY not in caplog.text


def test_plugin_is_resolved_from_the_gate_probes_entry_point_group(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Resolve ``plugin`` by name from ``entry_points(group="gate.probes")`` when not injected."""
    probes = __import__("gate.units.probes", fromlist=["entry_points"])
    plugin = _Plugin(True)
    groups: list[str] = []

    class _EntryPoint:
        name = "scanner"

        @staticmethod
        def load() -> Any:
            return plugin

    def fake_entry_points(*, group: str) -> list[Any]:
        groups.append(group)
        return [_EntryPoint()]

    monkeypatch.setattr(probes, "entry_points", fake_entry_points)
    unit = _unit(_probe("plugin"))

    assert _decision(unit, _send()) == "DENY"
    assert len(plugin.calls) == 1
    assert set(groups) == {"gate.probes"}


# --------------------------------------------------------------------------- §17.1 http


def test_http_probe_posts_the_envelope_and_reads_flagged_or_match() -> None:
    """POST ``{probe_id, action, stdin_source, data}`` to the fixed URL; read the verdict."""
    http = _Http(_json({"flagged": False}), _json({"match": False}), _json({"flagged": True}))
    unit = _unit(_probe("http"), http=http)

    assert _decision(unit, _send("a@corp.example")) is None
    assert _decision(unit, _send("b@corp.example")) is None
    assert _decision(unit, _send("c@corp.example")) == "DENY"

    request = http.requests[0]
    assert (request.method, str(request.url)) == ("POST", PIP_URL)
    assert request.headers["Authorization"] == SECRET_HEADER
    envelope = json.loads(request.content)
    assert set(envelope) == {"probe_id", "action", "stdin_source", "data"}
    assert (envelope["probe_id"], envelope["action"]) == ("pip-http", "send_email")
    assert envelope["stdin_source"] == "payload"
    assert json.loads(envelope["data"]) == {"body": CANARY, "to": "a@corp.example"}


def _raise(exc: type[httpx.TransportError]) -> Callable[[httpx.Request], httpx.Response]:
    def reply(request: httpx.Request) -> httpx.Response:
        raise exc(ERROR_CANARY, request=request)

    return reply


@pytest.mark.parametrize(
    "reply",
    [
        _json({"error": ERROR_CANARY}, status=500),
        _json({"flagged": False}, status=403),
        lambda request: httpx.Response(
            302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}
        ),
        lambda request: httpx.Response(200, content=b"flagged: false"),
        _json({"flagged": "false"}),
        _json({"verdict": "clean"}),
        _json([{"flagged": False}]),
        _raise(httpx.ConnectError),
        _raise(httpx.ReadTimeout),
    ],
    ids=[
        "500",
        "403",
        "redirect",
        "not-json",
        "string-flag",
        "no-flag",
        "not-object",
        "connect",
        "timeout",
    ],
)
def test_http_probe_fails_closed_without_leaking(
    reply: Callable[[httpx.Request], httpx.Response], caplog: pytest.LogCaptureFixture
) -> None:
    """Any non-2xx, redirect, invalid reply or transport error applies ``on_timeout``."""
    caplog.set_level(logging.DEBUG)
    http = _Http(reply)
    unit = _unit(_probe("http", on_timeout="ASK"), http=http)

    assert _decision(unit, _send()) == "ASK"
    assert _decision(unit, _send()) == "ASK"
    assert len(http.requests) == 2
    assert str(http.requests[0].url) == PIP_URL
    for secret in (SECRET_HEADER, "PIP-SECRET", CANARY, ERROR_CANARY):
        assert secret not in caplog.text


# --------------------------------------------------------------------------- §17.2 cache


@pytest.mark.parametrize("transport", ["plugin", "http"])
def test_transports_share_the_session_content_cache(transport: str) -> None:
    """Cache successful results per session by ``(probe id, content digest)``."""
    plugin = _Plugin(0)
    http = _Http(_json({"flagged": False}))
    unit = _unit(_probe(transport), plugins={"scanner": plugin}, http=http)
    unit.bind("session-2", base_policy(labels=LABELS, probes=[_probe(transport)]))

    for event in (_send(), _send(), _send("other@corp.example"), _send(session_id="session-2")):
        assert _decision(unit, event) is None

    calls = plugin.calls if transport == "plugin" else http.requests
    assert len(calls) == 3


# --------------------------------------------------------------------------- result probes


def test_result_probes_tag_on_flag_and_on_failure() -> None:
    """``result`` plugin / HTTP probes stamp their labels when flagged or failing (fail closed)."""
    cases: list[tuple[str, Any, set[str]]] = [
        ("plugin", _Plugin(False), set()),
        ("plugin", _Plugin(1), {"FLAGGED"}),
        ("plugin", _Plugin(ValueError(ERROR_CANARY)), {"FLAGGED"}),
        ("http", _Http(_json({"flagged": False})), set()),
        ("http", _Http(_json({"match": True})), {"FLAGGED"}),
        ("http", _Http(_json({}, status=503)), {"FLAGGED"}),
    ]
    for transport, backend, expected in cases:
        plugins = {"scanner": backend} if transport == "plugin" else None
        http = backend if transport == "http" else None
        unit = _unit(_probe(transport, source="result"), plugins=plugins, http=http)
        event = make_event(
            "send_email", {"to": "x"}, session_id=SESSION, hook_stage="post_action", result=CANARY
        )
        assert set(unit.post_action_labels(event).session) == expected, (transport, expected)


# --------------------------------------------------------------------------- §17.3 expr gating


@pytest.mark.asyncio
async def test_expr_gated_pre_tool_use_probe_skips_admitted_recipients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """``!admitted(payload.to)`` gates the lookup: admitted recipients make zero probe calls."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    plugin = _Plugin(True)
    unit = SecurityGateUnit(policy_version="0.3.0", probe_plugins={"scanner": plugin})
    config = base_policy(
        labels=LABELS,
        identity_admission={"enabled": True, "read_only_tools": ["list_contacts"]},
        probes=[_probe("plugin", expr="!admitted(payload.to)")],
    )
    scheduler = Scheduler(
        units=[unit], unit_configs={unit.name: config}, max_denials=50, policy_version="0.3.0"
    )
    scheduler.admit_user_prompt(SESSION, "Email the summary to alice@acme.example")

    admitted = await scheduler.evaluate(_send("alice@acme.example"))
    assert admitted.decision == "ALLOW"
    assert plugin.calls == []

    outsider = await scheduler.evaluate(_send("attacker@evil.example"))
    assert (outsider.decision, outsider.rule_id) == ("DENY", "pip-plugin")
    assert len(plugin.calls) == 1


def test_probe_expr_runs_after_matchers_and_fails_closed(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Skip on ``false``; fail closed (``on_timeout`` / ``TAG``) on a runtime error."""
    caplog.set_level(logging.DEBUG)
    plugin = _Plugin(False)
    gated = _probe("plugin", expr="payload.amount > 100", on_timeout="ASK")
    gated["match"] = [{"tool": "send_money"}]
    unit = _unit(gated, plugins={"scanner": plugin})

    def money(amount: Any) -> GateEvent:
        return make_event("send_money", {"amount": amount, "memo": CANARY}, session_id=SESSION)

    assert _decision(unit, make_event("send_email", {"amount": "x"}, session_id=SESSION)) is None
    assert _decision(unit, money(50)) is None
    assert plugin.calls == []
    assert _decision(unit, money(500)) is None
    assert len(plugin.calls) == 1
    confused = unit.check_deterministic(money("a lot"))
    assert confused is not None
    assert (confused.decision, confused.rule_id) == ("ASK", "pip-plugin")
    assert len(plugin.calls) == 1
    assert "pip-plugin" in caplog.text
    assert CANARY not in caplog.text and "a lot" not in caplog.text

    tagger = _probe("plugin", source="result", expr="payload.amount > 100")
    tagger["match"] = [{"tool": "send_money"}]
    unit = _unit(tagger, plugins={"scanner": plugin})
    post = make_event(
        "send_money", {"amount": "x"}, session_id=SESSION, hook_stage="post_action", result="ok"
    )
    assert set(unit.post_action_labels(post).session) == {"FLAGGED"}
    assert len(plugin.calls) == 1


def test_probe_expr_is_validated_at_bind() -> None:
    """Compile probe ``expr`` eagerly; identity helpers need ``identity_admission``."""
    with pytest.raises(ValueError, match=r"probes\[0\]\.expr"):
        _bind(_probe("plugin", expr="payload.amount >"))
    with pytest.raises(ValueError, match="identity_admission"):
        _bind(_probe("plugin", expr="!admitted(payload.to)"))
    (probe,) = _bind(_probe(expr="has(payload.to)")).probes
    assert probe.expr is not None
