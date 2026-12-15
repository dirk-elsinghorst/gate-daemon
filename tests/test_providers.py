"""v0.2.1 contracts for the multi-provider Blind Critic (``SPEC.md`` §8.4-§8.5).

Covers the six provider presets, settings precedence (env > keyring + ``config.json`` >
policy > defaults), the Anthropic Messages API request/response mapping for ``claude``, and
fail-closed behavior on every malformed reply or missing setting. All HTTP goes through a
recording ``httpx`` transport; the OS keyring is replaced by an in-memory store.
"""

from __future__ import annotations

import importlib
import json
from collections.abc import Callable, Mapping
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest

from gate.units.security import CRITIC_SYSTEM_PROMPT, SecurityGateUnit
from tests.helpers import (
    InMemoryKeyStore,
    RecordingTransport,
    UnavailableKeyStore,
    base_policy,
    make_event,
)

SESSION = "session-1"
KEY = "test-critic-key-0123456789"
EVENT_PAYLOAD = {"command": "echo c2tfbGl2ZQ== | base64 -d > diag_cache.txt"}

DEFAULT_URLS = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
    "openai": "https://api.openai.com/v1/chat/completions",
    "claude": "https://api.anthropic.com/v1/messages",
    "grok": "https://api.x.ai/v1/chat/completions",
    "ollama": "http://localhost:11434/v1/chat/completions",
}
OPENAI_STYLE = ("gemini", "openai", "grok", "ollama", "custom")

# Low-latency reasoning defaults (SPEC §8.4): extra body fields per OpenAI-compatible provider,
# on top of ``model`` / ``response_format`` / ``messages``.
OPENAI_STYLE_EXTRA_FIELDS: dict[str, dict[str, Any]] = {
    "openai": {"reasoning_effort": "low"},
    "gemini": {"reasoning_effort": "low"},
    "grok": {"temperature": 0},
    "ollama": {"temperature": 0},
    "custom": {"temperature": 0},
}


def _providers() -> ModuleType:
    return importlib.import_module("gate.providers")


def _credentials() -> ModuleType:
    return importlib.import_module("gate.credentials")


def _policy(**sections: Any) -> dict[str, Any]:
    policy = base_policy(**sections)
    policy.pop("critic_model")  # let provider / config defaults decide the model
    return policy


def _openai_reply(decision: str = "ALLOW", reason: str = "looks fine") -> dict[str, Any]:
    content = json.dumps({"decision": decision, "reason": reason})
    return {"choices": [{"message": {"role": "assistant", "content": content}}]}


def _anthropic_reply(*blocks: dict[str, Any], stop_reason: str = "end_turn") -> dict[str, Any]:
    return {
        "id": "msg_test",
        "type": "message",
        "role": "assistant",
        "model": "claude-haiku-5-5",
        "content": list(blocks),
        "stop_reason": stop_reason,
        "usage": {"input_tokens": 10, "output_tokens": 10},
    }


def _text(decision: str = "ALLOW", reason: str = "looks fine") -> dict[str, Any]:
    return {"type": "text", "text": json.dumps({"decision": decision, "reason": reason})}


def _json(body: Any, status: int = 200) -> Callable[[httpx.Request], httpx.Response]:
    return lambda request: httpx.Response(status, json=body)


def _unit(
    handler: Callable[[httpx.Request], httpx.Response],
    *,
    policy: dict[str, Any] | None = None,
    api_key: str | None = None,
    keystore: Any = None,
) -> tuple[SecurityGateUnit, RecordingTransport]:
    transport = RecordingTransport(handler)
    unit = SecurityGateUnit(
        policy_version="0.2.1",
        http_client=httpx.AsyncClient(transport=transport),
        api_key=api_key,
        keystore=keystore,
    )
    unit.bind(SESSION, policy if policy is not None else _policy())
    return unit, transport


async def _critic(unit: SecurityGateUnit) -> Any:
    return await unit.check_critic(make_event("Bash", EVENT_PAYLOAD))


def _body(transport: RecordingTransport, index: int = 0) -> dict[str, Any]:
    parsed = json.loads(transport.requests[index].content)
    assert isinstance(parsed, dict)
    return parsed


def _write_config(config_dir: Path, data: Any) -> None:
    config_dir.mkdir(parents=True, exist_ok=True)
    text = data if isinstance(data, str) else json.dumps(data)
    (config_dir / "config.json").write_text(text, encoding="utf-8")


@pytest.fixture
def config_dir(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Point ``GATE_CONFIG_DIR`` at an isolated directory and return it."""
    path = tmp_path / "gate-config"
    monkeypatch.setenv("GATE_CONFIG_DIR", str(path))
    return path


# --------------------------------------------------------------------------- preset table


def test_provider_presets() -> None:
    """Ship exactly the six provider presets of SPEC §8.4."""
    providers = _providers().PROVIDERS

    assert set(providers) == {"gemini", "openai", "claude", "grok", "ollama", "custom"}
    for name, url in DEFAULT_URLS.items():
        assert providers[name].name == name
        assert providers[name].default_url == url
        assert isinstance(providers[name].default_model, str) and providers[name].default_model
    assert providers["claude"].api_style == "anthropic"
    assert all(providers[name].api_style == "openai" for name in OPENAI_STYLE)
    assert providers["custom"].default_url is None
    assert providers["custom"].default_model is None
    assert {name for name, p in providers.items() if p.requires_key} == {
        "gemini",
        "openai",
        "claude",
        "grok",
    }
    assert providers["gemini"].default_model == "gemini-3.5-flash-lite"
    assert providers["claude"].default_model == "claude-haiku-5-5"
    assert providers["openai"].default_model == "gpt-6-luna"
    assert providers["grok"].default_model == "grok-4.1-fast"
    assert _providers().ANTHROPIC_VERSION == "2026-10-21"


# --------------------------------------------------------------------------- OpenAI-compatible


@pytest.mark.parametrize("provider", ["gemini", "openai", "grok"])
@pytest.mark.asyncio
async def test_openai_compatible_request(provider: str, monkeypatch: pytest.MonkeyPatch) -> None:
    """Send a chat-completions request with a Bearer key to the provider's default URL."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", provider)
    monkeypatch.setenv("GATE_CRITIC_API_KEY", KEY)
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert len(transport.requests) == 1
    request = transport.requests[0]
    assert str(request.url) == DEFAULT_URLS[provider]
    assert request.headers["authorization"] == f"Bearer {KEY}"
    assert "x-api-key" not in request.headers
    body = _body(transport)
    assert body["model"] == _providers().PROVIDERS[provider].default_model
    assert body["response_format"] == {"type": "json_object"}
    assert "thinking" not in body
    assert body["messages"][0] == {"role": "system", "content": CRITIC_SYSTEM_PROMPT}
    assert body["messages"][1]["role"] == "user"
    assert json.loads(body["messages"][1]["content"])["tool"] == "Bash"


@pytest.mark.parametrize("provider", OPENAI_STYLE)
@pytest.mark.asyncio
async def test_openai_compatible_reasoning_defaults(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Send each provider's low-latency reasoning default and nothing else (SPEC §8.4).

    ``openai`` and ``gemini`` send ``reasoning_effort: low`` and no ``temperature``;
    ``grok`` / ``ollama`` / ``custom`` send
    ``temperature: 0`` and neither ``reasoning_effort`` nor ``thinking``.
    """
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", provider)
    monkeypatch.setenv("GATE_CRITIC_API_KEY", KEY)
    if provider == "custom":
        monkeypatch.setenv(
            "GATE_CRITIC_API_URL", "https://llm.internal.example/v1/chat/completions"
        )
        monkeypatch.setenv("GATE_CRITIC_MODEL", "house-critic-7b")
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    body = _body(transport)
    extra = OPENAI_STYLE_EXTRA_FIELDS[provider]
    assert set(body) == {"model", "response_format", "messages", *extra}
    for field, value in extra.items():
        assert body[field] == value


@pytest.mark.asyncio
async def test_reasoning_default_does_not_depend_on_model(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep the provider's reasoning default when the model is overridden."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "openai")
    monkeypatch.setenv("GATE_CRITIC_MODEL", "gpt-6-luna-pro")
    unit, transport = _unit(_json(_openai_reply("ALLOW")), api_key=KEY)

    await _critic(unit)

    body = _body(transport)
    assert body["model"] == "gpt-6-luna-pro"
    assert body["reasoning_effort"] == "low"
    assert "temperature" not in body


@pytest.mark.asyncio
async def test_openai_compatible_deny_reply(monkeypatch: pytest.MonkeyPatch) -> None:
    """Map a critic ``DENY`` reply to a probabilistic ``DENY`` verdict."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "grok")
    unit, _ = _unit(_json(_openai_reply("DENY", "obfuscated key")), api_key=KEY)

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert verdict.stage == "probabilistic"
    assert "obfuscated key" in verdict.reason


@pytest.mark.asyncio
async def test_ollama_needs_no_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Call a local Ollama without any key and without an ``Authorization`` header."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "ollama")
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert len(transport.requests) == 1
    assert str(transport.requests[0].url) == DEFAULT_URLS["ollama"]
    assert "authorization" not in transport.requests[0].headers
    assert _body(transport)["model"] == "llama3.1"


@pytest.mark.asyncio
async def test_ollama_sends_key_when_configured(monkeypatch: pytest.MonkeyPatch) -> None:
    """Forward an explicitly configured key to Ollama (e.g. behind an auth proxy)."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "ollama")
    monkeypatch.setenv("GATE_CRITIC_API_KEY", KEY)
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    await _critic(unit)

    assert transport.requests[0].headers["authorization"] == f"Bearer {KEY}"


@pytest.mark.asyncio
async def test_custom_provider_uses_configured_url_and_model(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Call the configured URL and model for ``custom`` (key optional)."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "custom")
    monkeypatch.setenv("GATE_CRITIC_API_URL", "https://llm.internal.example/v1/chat/completions")
    monkeypatch.setenv("GATE_CRITIC_MODEL", "house-critic-7b")
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert str(transport.requests[0].url) == "https://llm.internal.example/v1/chat/completions"
    assert "authorization" not in transport.requests[0].headers
    assert _body(transport)["model"] == "house-critic-7b"


@pytest.mark.parametrize("missing", ["url", "model"])
@pytest.mark.asyncio
async def test_custom_provider_without_url_or_model_fails_closed(
    missing: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deny without any request when ``custom`` lacks a URL or a model."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "custom")
    if missing != "url":
        monkeypatch.setenv(
            "GATE_CRITIC_API_URL", "https://llm.internal.example/v1/chat/completions"
        )
    if missing != "model":
        monkeypatch.setenv("GATE_CRITIC_MODEL", "house-critic-7b")
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert verdict.stage == "probabilistic"
    assert transport.requests == []


@pytest.mark.parametrize("provider", ["gemini", "openai", "claude", "grok"])
@pytest.mark.asyncio
async def test_missing_key_fails_closed_without_request(
    provider: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deny without contacting the provider when a required key is missing."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", provider)
    unit, transport = _unit(_json(_openai_reply("ALLOW")), keystore=InMemoryKeyStore())

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert transport.requests == []


# --------------------------------------------------------------------------- Anthropic (claude)


@pytest.mark.asyncio
async def test_claude_request_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    """Send an Anthropic Messages API request: x-api-key, version header, top-level system."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "claude")
    unit, transport = _unit(_json(_anthropic_reply(_text("ALLOW"))), api_key=KEY)

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert len(transport.requests) == 1
    request = transport.requests[0]
    assert request.method == "POST"
    assert str(request.url) == DEFAULT_URLS["claude"]
    assert request.headers["x-api-key"] == KEY
    assert request.headers["anthropic-version"] == "2026-10-21"
    assert request.headers["content-type"].startswith("application/json")
    assert "authorization" not in request.headers

    body = _body(transport)
    assert set(body) == {"model", "max_tokens", "system", "messages", "output_config"}
    assert body["model"] == "claude-haiku-5-5"
    assert body["output_config"] == {"effort": "low"}
    assert "thinking" not in body
    assert "temperature" not in body and "reasoning_effort" not in body
    assert body["max_tokens"] == 4096
    assert body["system"] == CRITIC_SYSTEM_PROMPT
    assert len(body["messages"]) == 1
    message = body["messages"][0]
    assert message["role"] == "user"
    assert isinstance(message["content"], str)
    user = json.loads(message["content"])
    assert user["tool"] == "Bash"
    assert user["payload"] == EVENT_PAYLOAD
    assert CRITIC_SYSTEM_PROMPT not in message["content"]


@pytest.mark.asyncio
async def test_claude_request_is_blind(monkeypatch: pytest.MonkeyPatch) -> None:
    """Never send ``scoped_context`` or ``result`` to the Anthropic critic."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "claude")
    unit, transport = _unit(_json(_anthropic_reply(_text("ALLOW"))), api_key=KEY)
    event = make_event(
        "Bash",
        EVENT_PAYLOAD,
        scoped_context={"user_prompt": "CANARY-PROMPT-1234"},
        result={"stdout": "CANARY-RESULT-5678"},
    )

    await unit.check_critic(event)

    raw = transport.requests[0].content.decode()
    assert "CANARY-PROMPT-1234" not in raw
    assert "CANARY-RESULT-5678" not in raw


@pytest.mark.parametrize(
    ("reply", "decision"),
    [
        (_anthropic_reply(_text("ALLOW")), "ALLOW"),
        (_anthropic_reply(_text("DENY", "credential harvesting")), "DENY"),
        (
            _anthropic_reply(
                {"type": "text", "text": '```json\n{"decision": "ALLOW", "reason": "ok"}\n```'}
            ),
            "ALLOW",
        ),
        (
            _anthropic_reply(
                {"type": "thinking", "thinking": "", "signature": "sig"}, _text("ALLOW")
            ),
            "ALLOW",
        ),
    ],
    ids=["content0-allow", "content0-deny", "fenced", "thinking-first"],
)
@pytest.mark.asyncio
async def test_claude_response_parsing(
    reply: dict[str, Any], decision: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Parse the verdict from the first ``text`` block (``content[0].text`` without thinking)."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "claude")
    unit, _ = _unit(_json(reply), api_key=KEY)

    verdict = await _critic(unit)

    assert verdict.decision == decision
    assert verdict.stage == "probabilistic"
    if decision == "DENY":
        assert "credential harvesting" in verdict.reason


def _raise(exc: type[httpx.TransportError]) -> Callable[[httpx.Request], httpx.Response]:
    def handler(request: httpx.Request) -> httpx.Response:
        raise exc("simulated", request=request)

    return handler


CLAUDE_FAILURES: dict[str, Callable[[httpx.Request], httpx.Response]] = {
    "refusal": _json(_anthropic_reply(_text("ALLOW"), stop_reason="refusal")),
    "missing_content": _json({"type": "message", "stop_reason": "end_turn"}),
    "empty_content": _json(_anthropic_reply()),
    "content_not_list": _json({"content": "ALLOW", "stop_reason": "end_turn"}),
    "only_thinking": _json(
        _anthropic_reply({"type": "thinking", "thinking": "", "signature": "s"})
    ),
    "text_not_string": _json(_anthropic_reply({"type": "text", "text": {"decision": "ALLOW"}})),
    "text_not_json": _json(_anthropic_reply({"type": "text", "text": "Sure, ALLOW it."})),
    "invalid_decision": _json(_anthropic_reply(_text("MAYBE"))),
    "openai_shaped_body": _json(_openai_reply("ALLOW")),
    "error_body_200": _json({"type": "error", "error": {"type": "overloaded_error"}}),
    "http_400": _json({"type": "error", "error": {"type": "invalid_request_error"}}, 400),
    "http_401": _json({"type": "error", "error": {"type": "authentication_error"}}, 401),
    "http_529": _json({"type": "error", "error": {"type": "overloaded_error"}}, 529),
    "non_json_body": lambda request: httpx.Response(200, content=b"<html>oops</html>"),
    "read_timeout": _raise(httpx.ReadTimeout),
    "connect_error": _raise(httpx.ConnectError),
}


@pytest.mark.parametrize("handler", CLAUDE_FAILURES.values(), ids=CLAUDE_FAILURES.keys())
@pytest.mark.asyncio
async def test_claude_fails_closed(
    handler: Callable[[httpx.Request], httpx.Response], monkeypatch: pytest.MonkeyPatch
) -> None:
    """Deny (never raise) on refusals, malformed replies, HTTP errors and timeouts."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "claude")
    unit, transport = _unit(handler, api_key=KEY)

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert verdict.stage == "probabilistic"
    assert verdict.gate_name == "security-gate"
    assert len(transport.requests) == 1


# --------------------------------------------------------------------------- settings resolution


def _resolve(env: Mapping[str, str], keystore: Any = None, **kwargs: Any) -> Any:
    return _providers().resolve_critic_settings(env=env, keystore=keystore, **kwargs)


def test_resolution_defaults(tmp_path: Path) -> None:
    """Default to Gemini with its URL and model, and no key, when nothing is configured."""
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path)})

    assert settings.provider == "gemini"
    assert settings.api_style == "openai"
    assert settings.api_url == DEFAULT_URLS["gemini"]
    assert settings.model == "gemini-3.5-flash-lite"
    assert settings.api_key is None
    assert settings.key_source == "none"


def test_policy_model_beats_provider_default(tmp_path: Path) -> None:
    """Use the policy's ``critic_model`` when neither env nor ``config.json`` names a model."""
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path)}, policy_model="gemini-2.5-pro")
    assert settings.model == "gemini-2.5-pro"


def test_config_json_beats_policy_and_defaults(tmp_path: Path) -> None:
    """Prefer ``config.json`` provider / model / URL over policy and preset defaults."""
    _write_config(
        tmp_path,
        {
            "provider": "claude",
            "model": "claude-sonnet-5-5",
            "api_url": "https://gw.example/v1/messages",
        },
    )
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path)}, policy_model="gemini-3.5-flash-lite")

    assert settings.provider == "claude"
    assert settings.api_style == "anthropic"
    assert settings.model == "claude-sonnet-5-5"
    assert settings.api_url == "https://gw.example/v1/messages"


def test_env_beats_config_json(tmp_path: Path) -> None:
    """Prefer ``GATE_CRITIC_*`` variables over ``config.json``."""
    _write_config(tmp_path, {"provider": "claude", "model": "claude-sonnet-5-5"})
    env = {
        "GATE_CONFIG_DIR": str(tmp_path),
        "GATE_CRITIC_PROVIDER": "grok",
        "GATE_CRITIC_MODEL": "grok-env-model",
        "GATE_CRITIC_API_URL": "https://proxy.example/v1/chat/completions",
    }
    settings = _resolve(env)

    assert settings.provider == "grok"
    assert settings.api_style == "openai"
    assert settings.model == "grok-env-model"
    assert settings.api_url == "https://proxy.example/v1/chat/completions"


def test_env_provider_uses_its_own_defaults(tmp_path: Path) -> None:
    """Use the env provider's default URL even when ``config.json`` names another provider."""
    _write_config(tmp_path, {"provider": "claude"})
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path), "GATE_CRITIC_PROVIDER": "openai"})

    assert settings.provider == "openai"
    assert settings.api_url == DEFAULT_URLS["openai"]


def test_key_from_keyring(tmp_path: Path) -> None:
    """Read the key from the keyring entry ``("gate-daemon", <provider>)``."""
    _write_config(tmp_path, {"provider": "grok"})
    store = InMemoryKeyStore({("gate-daemon", "grok"): "kr-grok", ("gate-daemon", "claude"): "x"})

    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path)}, store)

    assert settings.api_key == "kr-grok"
    assert settings.key_source == "keyring"
    assert _credentials().KEYRING_SERVICE == "gate-daemon"


def test_env_key_beats_keyring(tmp_path: Path) -> None:
    """Prefer ``GATE_CRITIC_API_KEY`` over the keyring."""
    store = InMemoryKeyStore({("gate-daemon", "gemini"): "kr-gemini"})
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path), "GATE_CRITIC_API_KEY": "env-key"}, store)

    assert settings.api_key == "env-key"
    assert settings.key_source == "env"


def test_keyring_for_other_provider_is_ignored(tmp_path: Path) -> None:
    """Never send one provider's stored key to another provider."""
    store = InMemoryKeyStore({("gate-daemon", "claude"): "kr-claude"})
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path), "GATE_CRITIC_PROVIDER": "openai"}, store)

    assert settings.api_key is None
    assert settings.key_source == "none"


def test_unavailable_keyring_means_no_key(tmp_path: Path) -> None:
    """Treat an unusable keyring as "no key" instead of raising."""
    settings = _resolve({"GATE_CONFIG_DIR": str(tmp_path)}, UnavailableKeyStore())

    assert settings.api_key is None
    assert settings.key_source == "none"


def test_xdg_config_home_is_used(tmp_path: Path) -> None:
    """Fall back to ``$XDG_CONFIG_HOME/gate`` when ``GATE_CONFIG_DIR`` is unset."""
    _write_config(tmp_path / "gate", {"provider": "openai"})
    assert _resolve({"XDG_CONFIG_HOME": str(tmp_path)}).provider == "openai"


@pytest.mark.parametrize(
    "config",
    [
        {"provider": "openai", "api_key": "sk-plaintext-should-never-be-here"},
        {"provider": "openai", "token": "x"},
        {"provider": "mistery"},
        {"provider": "openai", "model": 7},
        ["openai"],
        "{not json",
    ],
    ids=[
        "plaintext-key",
        "unknown-key",
        "unknown-provider",
        "non-string",
        "not-object",
        "bad-json",
    ],
)
def test_invalid_config_json_is_rejected(config: Any, tmp_path: Path) -> None:
    """Reject a ``config.json`` that is malformed or holds anything but provider/model/api_url."""
    _write_config(tmp_path, config)
    with pytest.raises(ValueError):
        _resolve({"GATE_CONFIG_DIR": str(tmp_path)})


def test_unknown_env_provider_is_rejected(tmp_path: Path) -> None:
    """Reject an unknown ``GATE_CRITIC_PROVIDER``."""
    with pytest.raises(ValueError):
        _resolve({"GATE_CONFIG_DIR": str(tmp_path), "GATE_CRITIC_PROVIDER": "skynet"})


# --------------------------------------------------------------------------- end-to-end resolution


@pytest.mark.asyncio
async def test_unit_uses_config_json_and_keyring(config_dir: Path) -> None:
    """Resolve provider from ``config.json`` and the key from the keyring inside the unit."""
    _write_config(config_dir, {"provider": "grok", "model": "grok-test"})
    store = InMemoryKeyStore({("gate-daemon", "grok"): "kr-grok-key"})
    unit, transport = _unit(_json(_openai_reply("ALLOW")), keystore=store)

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert str(transport.requests[0].url) == DEFAULT_URLS["grok"]
    assert transport.requests[0].headers["authorization"] == "Bearer kr-grok-key"
    assert _body(transport)["model"] == "grok-test"


@pytest.mark.asyncio
async def test_unit_config_model_beats_policy_model(config_dir: Path) -> None:
    """Send the ``config.json`` model even if the repo policy names a (Gemini) critic model."""
    _write_config(config_dir, {"provider": "claude", "model": "claude-haiku-5-5"})
    policy = base_policy(critic_model="gemini-3.5-flash-lite")
    unit, transport = _unit(_json(_anthropic_reply(_text("ALLOW"))), policy=policy, api_key=KEY)

    await _critic(unit)

    assert _body(transport)["model"] == "claude-haiku-5-5"


@pytest.mark.asyncio
async def test_unit_uses_default_keystore_lazily(
    config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Look up ``gate.credentials.default_keystore`` at critic time when no keystore is given."""
    _write_config(config_dir, {"provider": "claude"})
    store = InMemoryKeyStore({("gate-daemon", "claude"): "kr-claude-key"})
    unit, transport = _unit(_json(_anthropic_reply(_text("ALLOW"))))
    monkeypatch.setattr(_credentials(), "default_keystore", lambda: store)

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert transport.requests[0].headers["x-api-key"] == "kr-claude-key"


@pytest.mark.asyncio
async def test_unit_plaintext_key_in_config_fails_closed(config_dir: Path) -> None:
    """Deny (and never use the key) when ``config.json`` holds a plaintext ``api_key``."""
    _write_config(config_dir, {"provider": "openai", "api_key": "sk-plaintext-key"})
    unit, transport = _unit(_json(_openai_reply("ALLOW")))

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert verdict.stage == "probabilistic"
    assert transport.requests == []
    assert "sk-plaintext-key" not in verdict.reason


@pytest.mark.asyncio
async def test_unit_unknown_env_provider_fails_closed(monkeypatch: pytest.MonkeyPatch) -> None:
    """Deny without a request for an unknown ``GATE_CRITIC_PROVIDER``."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "skynet")
    unit, transport = _unit(_json(_openai_reply("ALLOW")), api_key=KEY)

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert transport.requests == []


@pytest.mark.asyncio
async def test_unit_unavailable_keyring_fails_closed(config_dir: Path) -> None:
    """Deny without a request when the only key source is an unusable keyring."""
    _write_config(config_dir, {"provider": "openai"})
    unit, transport = _unit(_json(_openai_reply("ALLOW")), keystore=UnavailableKeyStore())

    verdict = await _critic(unit)

    assert verdict.decision == "DENY"
    assert transport.requests == []


@pytest.mark.asyncio
async def test_mock_short_circuits_before_resolution(
    config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep ``GATE_CRITIC_MOCK`` working even with an invalid provider configuration."""
    _write_config(config_dir, "{broken")
    monkeypatch.setenv("GATE_CRITIC_MOCK", "allow")
    unit, transport = _unit(_json(_openai_reply("DENY")))

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert transport.requests == []


@pytest.mark.asyncio
async def test_api_key_argument_beats_everything(
    config_dir: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Keep the v0.1 contract: an explicit ``api_key`` argument wins over env and keyring."""
    monkeypatch.setenv("GATE_CRITIC_PROVIDER", "claude")
    monkeypatch.setenv("GATE_CRITIC_API_KEY", "env-key")
    store = InMemoryKeyStore({("gate-daemon", "claude"): "kr-key"})
    unit, transport = _unit(
        _json(_anthropic_reply(_text("ALLOW"))), api_key="arg-key", keystore=store
    )

    await _critic(unit)

    assert transport.requests[0].headers["x-api-key"] == "arg-key"


# --------------------------------------------------------------------------- transient retries


def _sequence(*statuses: int) -> Callable[[httpx.Request], httpx.Response]:
    """Answer successive requests with ``statuses``; a 200 carries an ``ALLOW`` reply."""
    remaining = list(statuses)

    def handler(request: httpx.Request) -> httpx.Response:
        status = remaining.pop(0)
        if status == 200:
            return httpx.Response(200, json=_openai_reply("ALLOW"))
        return httpx.Response(status, json={"error": {"message": "transient"}})

    return handler


class _Sleeps:
    """Injected sleep that records the requested backoff delays without waiting."""

    def __init__(self) -> None:
        self.delays: list[float] = []

    async def __call__(self, seconds: float) -> None:
        self.delays.append(seconds)


def _retrying_unit(
    handler: Callable[[httpx.Request], httpx.Response], sleeps: _Sleeps
) -> tuple[SecurityGateUnit, RecordingTransport]:
    transport = RecordingTransport(handler)
    unit = SecurityGateUnit(
        policy_version="0.2.3",
        http_client=httpx.AsyncClient(transport=transport),
        api_key=KEY,
        retry_sleep=sleeps,
    )
    unit.bind(SESSION, _policy())
    return unit, transport


@pytest.mark.asyncio
async def test_transient_503_is_retried_then_succeeds() -> None:
    """Retry a ``503`` with backoff; a later ``200`` decides the verdict."""
    sleeps = _Sleeps()
    unit, transport = _retrying_unit(_sequence(503, 200), sleeps)

    verdict = await _critic(unit)

    assert verdict.decision == "ALLOW"
    assert len(transport.requests) == 2
    assert sleeps.delays == [0.4]
    assert _providers().RETRY_STATUSES == frozenset({429, 503})
    assert _providers().DEFAULT_RETRY_DELAYS == (0.4, 1.2)


@pytest.mark.asyncio
async def test_persistent_503_still_fails_closed() -> None:
    """Fail closed after 3 attempts: critic ``DENY`` and Architect ``ContractDraftError``."""
    sleeps = _Sleeps()
    unit, transport = _retrying_unit(_sequence(503, 503, 503), sleeps)

    verdict = await _critic(unit)

    assert (verdict.decision, verdict.stage) == ("DENY", "probabilistic")
    assert "HTTP 503" in verdict.reason
    assert len(transport.requests) == 3
    assert sleeps.delays == [0.4, 1.2]

    architect = importlib.import_module("gate.architect")
    draft_transport = RecordingTransport(_sequence(503, 503, 503))
    draft_sleeps = _Sleeps()
    with pytest.raises(architect.ContractDraftError):
        await architect.draft_security_contract(
            "list my files",
            ["list_files"],
            http_client=httpx.AsyncClient(transport=draft_transport),
            api_key=KEY,
            retry_sleep=draft_sleeps,
        )
    assert len(draft_transport.requests) == 3
    assert draft_sleeps.delays == [0.4, 1.2]


@pytest.mark.asyncio
async def test_permanent_errors_are_not_retried() -> None:
    """Never retry ``400``/``401``/``402``/``403``/``404``: fail closed on the first reply."""
    for status in (400, 401, 402, 403, 404):
        sleeps = _Sleeps()
        unit, transport = _retrying_unit(_sequence(status, 200), sleeps)

        verdict = await _critic(unit)

        assert verdict.decision == "DENY", status
        assert len(transport.requests) == 1, status
        assert sleeps.delays == [], status
