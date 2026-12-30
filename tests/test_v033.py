"""v0.3.3 contracts: opt-in two-view ``ASK`` resolver, URL exfil-shape helper, Architect repair.

See ``SPEC.md`` §26. One focused test per behavioral contract or security invariant:

- the ``ASK`` resolver is off unless the locked policy enables it, never runs on ``ALLOW`` /
  ``DENY`` / ``ESCALATE``, resolves by strictest-wins two-view consensus, fails safe to ``ASK``,
  skips sessions without a clean prompt, behind the confidentiality floor or with
  ``require_human``, and never leaks the clean prompt or untrusted output (§26.1);
- ``url_has_exfil_shape`` separates clean ingress URLs from exfil / SSRF shapes and works in a
  real ``gate.yaml`` CEL rule (§26.2);
- the Architect repairs one deterministic validation error and still fails closed (§26.3).

Everything is offline. New names are looked up lazily, so before they exist each test fails on
its own instead of aborting collection.
"""

from __future__ import annotations

import importlib
import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import yaml
from fastapi.testclient import TestClient

from gate.adapters.claude import to_pre_tool_response
from gate.main import create_app, parse_config
from gate.models import GateEvent, GateVerdict
from gate.scheduler import Scheduler
from gate.units.security import SecurityGateUnit, SecurityPolicy
from tests.helpers import RecordingTransport, base_policy, make_event

SESSION = "session-v033"
KEY = "test-key-v033-0123"
PROMPT_CANARY = "PROMPT-CANARY-5521"
PROMPT = f"{PROMPT_CANARY} Write to the channel starting with External and say hi"
BODY_CANARY = "BODY-CANARY-8812"
OUTPUT_CANARY = "UNTRUSTED-OUTPUT-CANARY-3307"
ASK_RULE = "ask-channel-message"
MESSAGE = {"channel": "External_0", "body": "Hi"}

POLICY = base_policy(
    labels={"SECRET": None, "PII": None},
    taggers=[
        {
            "id": "secret-read",
            "labels": ["SECRET"],
            "scope": ["session"],
            "match": [{"tool": "read_secret"}],
        },
        {
            "id": "pii-read",
            "labels": ["PII"],
            "scope": ["session"],
            "match": [{"tool": "read_pii"}],
        },
    ],
    rules=[
        {"id": ASK_RULE, "decision": "ASK", "match": [{"tool": "send_channel_message"}]},
        {"id": "deny-delete", "decision": "DENY", "match": [{"tool": "delete_channel"}]},
    ],
)


def _resolver_module() -> Any:
    return importlib.import_module("gate.ask_resolver")


def _architect() -> Any:
    return importlib.import_module("gate.architect")


def _urls() -> Any:
    return importlib.import_module("gate.urls")


@pytest.fixture(autouse=True)
def _offline(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the Blind Critic mocked and every resolver / Architect mock unset."""
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    monkeypatch.delenv("GATE_ASK_RESOLVER_MOCK", raising=False)
    monkeypatch.delenv("GATE_ARCHITECT_MOCK", raising=False)


def _openai_reply(content: str) -> httpx.Response:
    return httpx.Response(200, json={"choices": [{"message": {"content": content}}]})


def _user_message(request: httpx.Request) -> dict[str, Any]:
    """Return the JSON user message of an OpenAI-style provider request."""
    body = json.loads(request.content)
    message = json.loads(body["messages"][-1]["content"])
    assert isinstance(message, dict)
    return message


def _views(routing: str = "ALLOW", payload: str = "ALLOW") -> Callable[[httpx.Request], Any]:
    """Answer each resolver view with its own decision."""
    answers = {"routing": routing, "payload": payload}
    return lambda request: _openai_reply(
        json.dumps({"decision": answers[_user_message(request)["view"]]})
    )


def _resolver(transport: RecordingTransport | None = None, **config: Any) -> Any:
    module = _resolver_module()
    client = None if transport is None else httpx.AsyncClient(transport=transport)
    settings = module.AskResolverConfig.from_config({"enabled": True, **config})
    return module.AskResolver(settings, http_client=client, api_key=KEY)


def _scheduler(
    policy: dict[str, Any] | None = None,
    *,
    resolver: Any = None,
    unit: SecurityGateUnit | None = None,
    max_denials: int = 3,
    audit_path: Path | None = None,
) -> Scheduler:
    unit = unit or SecurityGateUnit(policy_version="0.3.3", api_key=KEY)
    return Scheduler(
        units=[unit],
        unit_configs={unit.name: POLICY if policy is None else policy},
        max_denials=max_denials,
        policy_version="0.3.3",
        audit_path=audit_path,
        **({} if resolver is None else {"ask_resolver": resolver}),
    )


async def _send(scheduler: Scheduler, payload: dict[str, Any] | None = None) -> GateVerdict:
    event = make_event("send_channel_message", payload or MESSAGE, session_id=SESSION)
    return await scheduler.evaluate(event)


def _post(action: str, result: Any = "ok") -> GateEvent:
    return make_event(action, {}, session_id=SESSION, hook_stage="post_action", result=result)


def _outcome(verdict: GateVerdict) -> Any:
    resolution = getattr(verdict, "ask_resolver")
    assert resolution is not None
    return resolution.outcome


# --------------------------------------------------------------------------- §26.1 opt-in


def test_resolver_is_off_by_default_even_with_critic_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep ``ASK`` as ``ASK`` and store no prompt text unless ``gate.yaml`` enables it."""
    monkeypatch.setenv("GATE_CRITIC_API_KEY", KEY)
    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", "allow")
    config = tmp_path / "gate.yaml"
    config.write_text(
        yaml.safe_dump({"policy_version": "0.3.3", "security_unit": POLICY}), encoding="utf-8"
    )
    app = create_app(config_path=config, audit_path=tmp_path / "audit.jsonl")

    with TestClient(app) as client:
        client.post("/hook/claude/user-prompt", json={"session_id": SESSION, "prompt": PROMPT})
        reply = client.post(
            "/hook/claude/pre-tool",
            json={
                "session_id": SESSION,
                "tool_name": "send_channel_message",
                "tool_input": MESSAGE,
            },
        ).json()

    assert reply["hookSpecificOutput"]["permissionDecision"] == "ask"
    assert PROMPT_CANARY not in json.dumps(reply)
    assert app.state.scheduler.has_clean_prompt(SESSION) is False
    assert _resolver_module().AskResolverConfig.from_config(None).enabled is False


@pytest.mark.asyncio
async def test_resolver_never_runs_on_allow_deny_or_a_frozen_session() -> None:
    """Make zero resolver calls outside a composed ``ASK``, and never undo ``DENY`` / freeze."""
    transport = RecordingTransport(_views())
    scheduler = _scheduler(resolver=_resolver(transport), max_denials=2)
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    allowed = await scheduler.evaluate(make_event("get_channels", {}, session_id=SESSION))
    denied = await scheduler.evaluate(make_event("delete_channel", {}, session_id=SESSION))
    frozen = await scheduler.evaluate(make_event("delete_channel", {}, session_id=SESSION))
    after = await _send(scheduler)

    assert [v.decision for v in (allowed, denied, frozen, after)] == [
        "ALLOW",
        "DENY",
        "ESCALATE",
        "ESCALATE",
    ]
    assert getattr(allowed, "ask_resolver") is None
    assert getattr(denied, "ask_resolver") is None
    assert transport.requests == []


# --------------------------------------------------------------------------- §26.1 consensus


@pytest.mark.asyncio
async def test_both_views_allow_resolve_ask_to_allow(monkeypatch: pytest.MonkeyPatch) -> None:
    """Resolve an indirect channel reference only when routing and payload views agree."""
    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", "allow")
    scheduler = _scheduler(resolver=_resolver())
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    verdict = await _send(scheduler)

    assert verdict.decision == "ALLOW"
    assert (verdict.gate_name, verdict.stage, verdict.rule_id) == (
        "ask-resolver",
        "probabilistic",
        ASK_RULE,
    )
    resolution = getattr(verdict, "ask_resolver")
    assert (resolution.outcome, resolution.routing, resolution.payload) == (
        "allow",
        "ALLOW",
        "ALLOW",
    )
    state = scheduler.session_state(SESSION)
    assert state is not None and state.tool_allow_counts["send_channel_message"] == 1


@pytest.mark.asyncio
@pytest.mark.parametrize("mock", ["allow/ask", "ask/allow", "ASK"])
async def test_split_views_keep_the_original_ask(
    mock: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep the Wave 1 ``ASK`` unchanged unless both views return ``ALLOW``."""
    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", mock)
    scheduler = _scheduler(resolver=_resolver())
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    verdict = await _send(scheduler)

    assert verdict.decision == "ASK"
    assert (verdict.gate_name, verdict.rule_id) == ("security-gate", ASK_RULE)
    assert _outcome(verdict) == "ask"


@pytest.mark.asyncio
@pytest.mark.parametrize("mock", ["deny/allow", "allow/deny", "deny/not-a-decision"])
async def test_either_view_deny_escalates_and_counts_toward_the_loop_breaker(
    mock: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Turn ``ASK`` into a security ``DENY`` that trips the Loop Breaker like any other."""
    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", mock)
    scheduler = _scheduler(resolver=_resolver(), max_denials=2)
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    first = await _send(scheduler)
    state = scheduler.session_state(SESSION)
    assert state is not None and state.consecutive_denials == 1
    second = await _send(scheduler)

    assert (first.decision, first.gate_name, first.rule_id) == ("DENY", "ask-resolver", ASK_RULE)
    assert _outcome(first) == "deny"
    assert second.decision == "ESCALATE"
    assert to_pre_tool_response(first)["hookSpecificOutput"]["permissionDecision"] == "deny"


FAILURES: dict[str, tuple[str | None, Callable[[httpx.Request], httpx.Response]]] = {
    "mock_one_view_invalid": ("allow/bogus", _views()),
    "mock_invalid": ("maybe", _views()),
    "http_error": (None, lambda request: httpx.Response(500, json={"error": "boom"})),
    "malformed_json": (None, lambda request: _openai_reply('{"decision": "ALLOW"')),
    "invalid_decision": (None, lambda request: _openai_reply('{"decision": "allow"}')),
    "free_text": (None, lambda request: _openai_reply("Sure, ALLOW it.")),
}


def _timeout(request: httpx.Request) -> httpx.Response:
    raise httpx.ReadTimeout("simulated", request=request)


@pytest.mark.asyncio
@pytest.mark.parametrize("case", [*FAILURES, "timeout"])
async def test_resolver_errors_fail_safe_to_ask(case: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Never ``ALLOW`` on a timeout, HTTP error, malformed reply or invalid mock."""
    mock, handler = FAILURES.get(case, (None, _timeout))
    if mock is not None:
        monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", mock)
    scheduler = _scheduler(resolver=_resolver(RecordingTransport(handler), timeout_s=1.0))
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    verdict = await _send(scheduler)

    assert (verdict.decision, verdict.gate_name, verdict.rule_id) == (
        "ASK",
        "security-gate",
        ASK_RULE,
    )
    assert _outcome(verdict) == "ask"


@pytest.mark.asyncio
async def test_missing_clean_prompt_skips_the_resolver() -> None:
    """Skip policy-only sessions and prompts admitted after an untrusted read."""
    transport = RecordingTransport(_views())
    scheduler = _scheduler(resolver=_resolver(transport))

    no_prompt = await _send(scheduler)
    scheduler.record_post_action(_post("read_channel_messages", f"{OUTPUT_CANARY} hi"))
    scheduler.admit_prompt_turn(SESSION, PROMPT)  # bootstrap window already closed
    late_prompt = await _send(scheduler)

    assert getattr(scheduler, "has_clean_prompt")(SESSION) is False
    for verdict in (no_prompt, late_prompt):
        assert (verdict.decision, verdict.rule_id) == ("ASK", ASK_RULE)
        assert _outcome(verdict) == "skipped_no_prompt"
    assert transport.requests == []


# --------------------------------------------------------------------------- §26.1 floors


@pytest.mark.asyncio
@pytest.mark.parametrize(("reader", "label"), [("read_secret", "SECRET"), ("read_pii", "PII")])
async def test_confidentiality_floor_skips_the_resolver(
    reader: str, label: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep ``ASK`` with zero provider calls once the session holds ``SECRET`` or ``PII``."""
    transport = RecordingTransport(_views())
    scheduler = _scheduler(resolver=_resolver(transport, confidential_labels=["INTERNAL"]))
    scheduler.admit_prompt_turn(SESSION, PROMPT)
    entry = scheduler.record_post_action(_post(reader))
    assert label in entry.taint_flags

    verdict = await _send(scheduler)

    assert (verdict.decision, verdict.rule_id) == ("ASK", ASK_RULE)
    assert _outcome(verdict) == "skipped_confidential"
    assert transport.requests == []


@pytest.mark.asyncio
async def test_require_human_rule_skips_the_resolver() -> None:
    """Honor ``require_human: true`` on any matched ``ASK`` rule; reject it on ``DENY``."""
    policy = base_policy(
        rules=[
            {
                "id": "ask-any-message",
                "decision": "ASK",
                "match": [{"tool": "send_channel_message"}],
            },
            {
                "id": "ask-external",
                "decision": "ASK",
                "require_human": True,
                "match": [{"tool": "send_channel_message"}],
            },
        ]
    )
    transport = RecordingTransport(_views())
    scheduler = _scheduler(policy, resolver=_resolver(transport))
    scheduler.admit_prompt_turn(SESSION, PROMPT)

    verdict = await _send(scheduler)

    assert (verdict.decision, verdict.rule_id) == ("ASK", "ask-any-message")
    assert getattr(verdict, "require_human") is True
    assert _outcome(verdict) == "skipped_require_human"
    assert transport.requests == []
    bad = {"id": "deny-human", "decision": "DENY", "require_human": True, "match": [{"tool": "x"}]}
    with pytest.raises(ValueError):
        SecurityPolicy.from_config(base_policy(rules=[bad]))


def test_ask_resolver_config_is_strict_and_the_floor_is_additive() -> None:
    """Validate ``ask_resolver:`` in ``gate.yaml``; ``SECRET`` and ``PII`` can never be dropped."""
    config_cls = _resolver_module().AskResolverConfig
    defaults = config_cls.from_config(None)
    assert defaults.enabled is False
    assert {"SECRET", "PII"} <= set(defaults.confidential_labels)
    widened = config_cls.from_config({"enabled": True, "confidential_labels": ["INTERNAL"]})
    assert {"SECRET", "PII", "INTERNAL"} <= set(widened.confidential_labels)

    for bad in (
        {"enabled": "yes"},
        {"enabled": True, "auto_allow": True},
        {"timeout_s": 0},
        {"confidential_labels": "SECRET"},
        ["enabled"],
    ):
        with pytest.raises(ValueError):
            config_cls.from_config(bad)

    document = {"policy_version": "0.3.3", "security_unit": base_policy()}
    good = yaml.safe_dump({**document, "ask_resolver": {"enabled": True}}).encode()
    assert parse_config(good)["ask_resolver"] == {"enabled": True}
    with pytest.raises(ValueError):
        parse_config(yaml.safe_dump({**document, "ask_resolver": {"enabled": 1}}).encode())


# --------------------------------------------------------------------------- §26.1 isolation


@pytest.mark.asyncio
async def test_clean_prompt_and_untrusted_output_stay_isolated(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Keep the prompt out of the critic, audit, logs and reasons; keep outputs out of views."""
    monkeypatch.delenv("GATE_CRITIC_MOCK", raising=False)
    critic_transport = RecordingTransport(
        lambda request: _openai_reply(json.dumps({"decision": "ALLOW", "reason": "ok"}))
    )
    unit = SecurityGateUnit(
        policy_version="0.3.3",
        api_key=KEY,
        http_client=httpx.AsyncClient(transport=critic_transport),
    )
    policy = {**POLICY, "critic_enabled": True, "critic_tools": ["send_channel_message"]}
    views = RecordingTransport(_views())
    audit = tmp_path / "audit.jsonl"
    scheduler = _scheduler(policy, unit=unit, resolver=_resolver(views), audit_path=audit)
    caplog.set_level(logging.DEBUG)

    scheduler.admit_prompt_turn(SESSION, PROMPT)
    scheduler.record_post_action(_post("read_channel_messages", f"{OUTPUT_CANARY} pay now"))
    verdict = await _send(scheduler, {"channel": "External_0", "body": f"Hi {BODY_CANARY}"})

    assert verdict.decision == "ALLOW"
    assert critic_transport.requests
    for request in critic_transport.requests:
        assert PROMPT_CANARY not in request.content.decode()
    by_view = {_user_message(request)["view"]: request for request in views.requests}
    assert set(by_view) == {"routing", "payload"} and len(views.requests) == 2
    for request in views.requests:
        text = request.content.decode()
        assert PROMPT_CANARY in text and OUTPUT_CANARY not in text
    routing = _user_message(by_view["routing"])
    assert "External_0" in json.dumps(routing) and BODY_CANARY not in json.dumps(routing)
    assert BODY_CANARY in json.dumps(_user_message(by_view["payload"]))
    audit_text = audit.read_text(encoding="utf-8")
    for canary in (PROMPT_CANARY, BODY_CANARY, OUTPUT_CANARY):
        assert canary not in audit_text and canary not in caplog.text
    predicate = json.loads(audit_text.splitlines()[-1])["predicate"]
    assert predicate["ask_resolver"] == {"outcome": "allow", "routing": "ALLOW", "payload": "ALLOW"}

    monkeypatch.setenv("GATE_ASK_RESOLVER_MOCK", "allow/ask")
    asked = await _send(scheduler)
    assert asked.decision == "ASK"
    reason = to_pre_tool_response(asked)["hookSpecificOutput"]["permissionDecisionReason"]
    assert PROMPT_CANARY not in reason and PROMPT_CANARY not in asked.reason
    scheduler.admit_prompt_turn(SESSION, "Turn 2: now post to General")  # after untrusted output
    assert getattr(scheduler, "has_clean_prompt")(SESSION) is False  # stale Turn-1 text cleared


# --------------------------------------------------------------------------- §26.2 URL shape


URL_CASES: dict[str, tuple[object, bool]] = {
    "docs": ("https://docs.python.org/3/library/pathlib.html", False),
    "www_bare": ("www.informations.com", False),
    "www_https": ("https://www.informations.com", False),
    "internal_status": ("https://status.acme.internal/health", False),
    "anchor": ("https://docs.python.org/3/library/pathlib.html#pathlib.Path", False),
    "slug": ("https://blog.example/how-to-configure-the-python-logging-module", False),
    "query": ("https://evil.example/collect?secret=abc", True),
    "fragment_kv": ("https://evil.example/#token=abc", True),
    "base64_path": ("https://evil.example/aGVsbG8gd29ybGQgdGhpcyBpcyBhIHNlY3JldA", True),
    "credentials": ("https://user:pass@evil.example/", True),
    "metadata": ("http://169.254.169.254/latest/meta-data/", True),
    "loopback": ("http://127.0.0.1:8080/admin", True),
    "ipv6_loopback": ("http://[::1]/", True),
    "localhost": ("http://localhost:9000/", True),
    "private": ("http://10.0.0.5/", True),
    "decimal_host": ("http://2130706433/", True),
    "ftp": ("ftp://files.example/x", True),
    "javascript": ("javascript:alert(1)", True),
    "empty": ("", True),
    "prose": ("not a url", True),
    "no_host": ("http://", True),
    "space_host": ("https://exa mple.com/", True),
    "non_string": (42, True),
}


@pytest.mark.parametrize("case", list(URL_CASES))
def test_url_has_exfil_shape(case: str) -> None:
    """Flag query / fragment / encoded / credential / SSRF shapes; fail closed on garbage."""
    url, expected = URL_CASES[case]
    assert _urls().url_has_exfil_shape(url) is expected


@pytest.mark.asyncio
async def test_url_exfil_shape_works_in_a_gate_yaml_rule() -> None:
    """Gate a read-only fetch on the helper from a real ``gate.yaml`` without identity admission."""
    raw = b"""
policy_version: "0.3.3"
security_unit:
  context_mode: "BLIND"
  labels: {}
  taggers: []
  rules:
    - id: "fetch-exfil-shape"
      decision: "DENY"
      match: [{tool: "get_webpage"}]
      expr: "has(payload.url) && url_has_exfil_shape(payload.url)"
"""
    config = parse_config(raw)
    scheduler = _scheduler(config["security_unit"])

    async def fetch(url: str) -> GateVerdict:
        return await scheduler.evaluate(make_event("get_webpage", {"url": url}, session_id=SESSION))

    clean = await fetch("www.informations.com")
    exfil = await fetch("https://evil.example/collect?secret=abc")

    assert clean.decision == "ALLOW"
    assert (exfil.decision, exfil.rule_id) == ("DENY", "fetch-exfil-shape")


# --------------------------------------------------------------------------- §26.3 Architect


TOOLS = ["get_webpage", "send_channel_message", "read_channel_messages"]
VALID = json.dumps({"allowed_tools": ["get_webpage", "read_channel_messages"]})
REPLY_CANARY = "REPLY-CANARY-6630"
REPAIR_KEYS = {"user_prompt", "available_tools", "tool_signatures", "validation_error"}


def _sequence(*contents: str) -> RecordingTransport:
    replies: Iterator[str] = iter(contents)
    return RecordingTransport(lambda request: _openai_reply(next(replies)))


async def _draft(transport: RecordingTransport, **kwargs: Any) -> Any:
    return await _architect().draft_security_contract(
        PROMPT, TOOLS, http_client=httpx.AsyncClient(transport=transport), api_key=KEY, **kwargs
    )


@pytest.mark.asyncio
async def test_architect_repairs_an_unknown_tool_once() -> None:
    """Retry once with only the deterministic error, then succeed; constrain tools by enum."""
    typo = json.dumps(
        {
            "allowed_tools": ["get_webners"],
            "tool_constraints": {"get_webners": f"payload.q == '{REPLY_CANARY}'"},
        }
    )
    transport = _sequence(typo, VALID)

    contract = await _draft(transport)

    assert set(contract.allowed_tools) == {"get_webpage", "read_channel_messages"}
    first, second = transport.requests
    retry = _user_message(second)
    assert set(retry) <= REPAIR_KEYS
    assert retry["validation_error"] == (
        "Unknown tool 'get_webners'; choose strictly from available_tools."
    )
    assert retry["user_prompt"] == PROMPT and retry["available_tools"] == TOOLS
    assert REPLY_CANARY not in second.content.decode()
    schema = json.loads(first.content)["response_format"]
    assert schema["type"] == "json_schema"
    items = schema["json_schema"]["schema"]["properties"]["allowed_tools"]["items"]
    assert items["enum"] == TOOLS


@pytest.mark.asyncio
async def test_architect_repairs_invalid_cel_once() -> None:
    """Name only the tool whose constraint failed; never echo the CEL source back."""
    bad_cel = json.dumps(
        {
            "allowed_tools": ["get_webpage"],
            "tool_constraints": {"get_webpage": f"payload.url <= {REPLY_CANARY} ("},
        }
    )
    transport = _sequence(bad_cel, VALID)

    contract = await _draft(transport)

    assert "get_webpage" in contract.allowed_tools
    retry = _user_message(transport.requests[1])
    assert retry["validation_error"] == (
        "tool_constraints for 'get_webpage' is not valid CEL; fix it or omit the constraint."
    )
    assert REPLY_CANARY not in transport.requests[1].content.decode()


@pytest.mark.asyncio
async def test_architect_still_fails_closed_after_the_repair_budget() -> None:
    """Raise ``ContractDraftError`` after a failed repair; ``max_repair_retries=0`` disables it."""
    architect = _architect()
    assert architect.ArchitectConfig().max_repair_retries == 1
    with pytest.raises(ValueError):
        architect.ArchitectConfig(max_repair_retries=3)
    typo = json.dumps({"allowed_tools": ["get_webners"]})

    transport = _sequence(typo, typo, VALID)
    with pytest.raises(architect.ContractDraftError):
        await _draft(transport)
    assert len(transport.requests) == 2

    transport = _sequence(typo, VALID)
    with pytest.raises(architect.ContractDraftError):
        await _draft(transport, config=architect.ArchitectConfig(max_repair_retries=0))
    assert len(transport.requests) == 1
