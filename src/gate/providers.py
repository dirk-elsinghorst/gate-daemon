"""Blind Critic provider presets, settings resolution, and request/reply mapping.

See ``SPEC.md`` §8.4. Six presets are supported: OpenAI-compatible chat completions
(``gemini``, ``openai``, ``grok``, ``ollama``, ``custom``) and the Anthropic Messages API
(``claude``). Settings resolve as env > user ``config.json`` (+ OS keyring for the key) >
policy ``critic_model`` > preset defaults. Every resolution problem raises ``ValueError``
(or yields a missing value) so that the caller can fail closed. ``post_with_retry`` retries
brief ``429`` / ``503`` spikes with short backoff and is shared by the Blind Critic and the
Architect (``SPEC.md`` §8.4).
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final, Literal

import httpx

from gate import credentials
from gate.credentials import KeyStore

RETRY_STATUSES: Final = frozenset({429, 503})
DEFAULT_RETRY_DELAYS: Final = (0.4, 1.2)
_LOG: Final = logging.getLogger(__name__)

Sleep = Callable[[float], Awaitable[None]]
ApiStyle = Literal["openai", "anthropic"]
KeySource = Literal["env", "keyring", "none"]
ValueSource = Literal["env", "config", "policy", "default", "none"]

ANTHROPIC_VERSION: Final = "2026-10-21"
ANTHROPIC_MAX_TOKENS: Final = 4096
DEFAULT_PROVIDER: Final = "gemini"
#: Presets whose endpoint honors a ``response_format`` JSON Schema (``SPEC.md`` §26.3).
JSON_SCHEMA_PRESETS: Final = frozenset({"openai", "gemini"})
CONFIG_FILE: Final = "config.json"
CONFIG_KEYS: Final = frozenset({"provider", "model", "api_url"})


@dataclass(frozen=True, slots=True)
class ProviderPreset:
    """Built-in Blind Critic provider definition.

    Attributes
    ----------
    name : str
        Provider name (also the keyring username).
    api_style : ApiStyle
        ``"openai"`` (chat completions) or ``"anthropic"`` (Messages API).
    default_url : str or None
        Endpoint used when none is configured.
    default_model : str or None
        Model used when none is configured.
    requires_key : bool
        Whether a missing API key fails closed without a request.
    body_defaults : Mapping[str, Any]
        Low-latency reasoning / sampling fields added to every request body.
    """

    name: str
    api_style: ApiStyle
    default_url: str | None
    default_model: str | None
    requires_key: bool
    body_defaults: Mapping[str, Any]


_LOW_REASONING: Final[Mapping[str, Any]] = {"reasoning_effort": "low"}
_ZERO_TEMPERATURE: Final[Mapping[str, Any]] = {"temperature": 0}

PROVIDERS: Final[Mapping[str, ProviderPreset]] = {
    preset.name: preset
    for preset in (
        ProviderPreset(
            "gemini",
            "openai",
            "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions",
            "gemini-3.5-flash-lite",
            True,
            _LOW_REASONING,
        ),
        ProviderPreset(
            "openai",
            "openai",
            "https://api.openai.com/v1/chat/completions",
            "gpt-6-luna",
            True,
            _LOW_REASONING,
        ),
        ProviderPreset(
            "claude",
            "anthropic",
            "https://api.anthropic.com/v1/messages",
            "claude-haiku-5-5",
            True,
            {"output_config": {"effort": "low"}},
        ),
        ProviderPreset(
            "grok",
            "openai",
            "https://api.x.ai/v1/chat/completions",
            "grok-4.1-fast",
            True,
            _ZERO_TEMPERATURE,
        ),
        ProviderPreset(
            "ollama",
            "openai",
            "http://localhost:11434/v1/chat/completions",
            "llama3.1",
            False,
            _ZERO_TEMPERATURE,
        ),
        ProviderPreset("custom", "openai", None, None, False, _ZERO_TEMPERATURE),
    )
}


@dataclass(frozen=True, slots=True)
class CriticSettings:
    """Resolved Blind Critic settings.

    Attributes
    ----------
    provider : str
        Provider name.
    api_style : ApiStyle
        Request/reply mapping to use.
    api_url : str or None
        Endpoint (``None`` if unresolved, e.g. ``custom`` without a URL).
    model : str or None
        Model (``None`` if unresolved).
    api_key : str or None
        API key (never logged or printed).
    key_source : KeySource
        Where the key came from.
    provider_source, url_source, model_source : ValueSource
        Where each value came from (for ``gate config show``).
    """

    provider: str
    api_style: ApiStyle
    api_url: str | None
    model: str | None
    api_key: str | None
    key_source: KeySource
    provider_source: ValueSource = "default"
    url_source: ValueSource = "default"
    model_source: ValueSource = "default"

    @property
    def preset(self) -> ProviderPreset:
        """Return the provider preset.

        Returns
        -------
        ProviderPreset
            Preset for ``provider``.
        """
        return PROVIDERS[self.provider]


def config_dir(env: Mapping[str, str]) -> Path:
    """Return the user config directory.

    Parameters
    ----------
    env : Mapping[str, str]
        Environment variables.

    Returns
    -------
    Path
        ``$GATE_CONFIG_DIR``, else ``$XDG_CONFIG_HOME/gate``, else ``~/.config/gate``.
    """
    explicit = env.get("GATE_CONFIG_DIR")
    if explicit:
        return Path(explicit)
    xdg = env.get("XDG_CONFIG_HOME")
    if xdg:
        return Path(xdg) / "gate"
    return Path.home() / ".config" / "gate"


def load_user_config(env: Mapping[str, str]) -> dict[str, str]:
    """Load and validate the user ``config.json`` (provider metadata only).

    Parameters
    ----------
    env : Mapping[str, str]
        Environment variables (used to locate the config directory).

    Returns
    -------
    dict[str, str]
        The validated mapping, or ``{}`` if the file does not exist.

    Raises
    ------
    ValueError
        If the file is unreadable, not a JSON object, holds a key other than
        ``provider`` / ``model`` / ``api_url`` (e.g. a plaintext ``api_key``), a
        non-string value, or an unknown provider. Messages never echo values.
    """
    path = config_dir(env) / CONFIG_FILE
    if not path.exists():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"{path} is not valid JSON ({type(exc).__name__})") from None
    if not isinstance(data, dict):
        raise ValueError(f"{path} must contain a JSON object")
    unknown = sorted(set(data) - CONFIG_KEYS)
    if unknown:
        raise ValueError(
            f"{path} has unsupported keys {unknown}; it may only hold provider/model/api_url "
            "(API keys belong in the OS keyring or GATE_CRITIC_API_KEY)"
        )
    for key, value in data.items():
        if not isinstance(value, str) or not value:
            raise ValueError(f"{path}: '{key}' must be a non-empty string")
    if "provider" in data and data["provider"] not in PROVIDERS:
        raise ValueError(f"{path}: unknown provider (expected one of {sorted(PROVIDERS)})")
    return dict(data)


def _env(env: Mapping[str, str], name: str) -> str | None:
    value = env.get(name)
    return value if value else None


def resolve_critic_settings(
    *,
    env: Mapping[str, str],
    keystore: KeyStore | None,
    policy_model: str | None = None,
) -> CriticSettings:
    """Resolve provider, URL, model and key (``SPEC.md`` §8.4 precedence).

    ``config.json`` ``model`` / ``api_url`` only apply to the provider they were saved
    for, so switching providers via ``GATE_CRITIC_PROVIDER`` never sends one provider's
    model or endpoint to another.

    Parameters
    ----------
    env : Mapping[str, str]
        Environment variables.
    keystore : KeyStore or None
        Keyring to consult for the key; ``None`` skips the keyring.
    policy_model : str or None
        ``security_unit.critic_model``, if the policy sets one.

    Returns
    -------
    CriticSettings
        Resolved settings. An unusable keyring yields ``key_source="none"``.

    Raises
    ------
    ValueError
        On an unknown provider or an invalid ``config.json``.
    """
    user = load_user_config(env)
    provider_source: ValueSource
    env_provider = _env(env, "GATE_CRITIC_PROVIDER")
    if env_provider is not None:
        if env_provider not in PROVIDERS:
            raise ValueError(f"GATE_CRITIC_PROVIDER must be one of {sorted(PROVIDERS)}")
        provider, provider_source = env_provider, "env"
    elif "provider" in user:
        provider, provider_source = user["provider"], "config"
    else:
        provider, provider_source = DEFAULT_PROVIDER, "default"
    preset = PROVIDERS[provider]
    config_applies = user.get("provider", provider) == provider

    api_url: str | None
    url_source: ValueSource
    if (value := _env(env, "GATE_CRITIC_API_URL")) is not None:
        api_url, url_source = value, "env"
    elif config_applies and "api_url" in user:
        api_url, url_source = user["api_url"], "config"
    elif preset.default_url is not None:
        api_url, url_source = preset.default_url, "default"
    else:
        api_url, url_source = None, "none"

    model: str | None
    model_source: ValueSource
    if (value := _env(env, "GATE_CRITIC_MODEL")) is not None:
        model, model_source = value, "env"
    elif config_applies and "model" in user:
        model, model_source = user["model"], "config"
    elif policy_model:
        model, model_source = policy_model, "policy"
    elif preset.default_model is not None:
        model, model_source = preset.default_model, "default"
    else:
        model, model_source = None, "none"

    api_key: str | None = None
    key_source: KeySource = "none"
    if (value := _env(env, "GATE_CRITIC_API_KEY")) is not None:
        api_key, key_source = value, "env"
    elif keystore is not None:
        try:
            stored = keystore.get_password(credentials.KEYRING_SERVICE, provider)
        except credentials.KeyringUnavailableError:
            stored = None
        if stored:
            api_key, key_source = stored, "keyring"

    return CriticSettings(
        provider=provider,
        api_style=preset.api_style,
        api_url=api_url,
        model=model,
        api_key=api_key,
        key_source=key_source,
        provider_source=provider_source,
        url_source=url_source,
        model_source=model_source,
    )


def resolve_from_environment(
    keystore: KeyStore | None, policy_model: str | None = None
) -> CriticSettings:
    """Resolve settings from ``os.environ``.

    Parameters
    ----------
    keystore : KeyStore or None
        Keyring to consult.
    policy_model : str or None
        Policy ``critic_model``.

    Returns
    -------
    CriticSettings
        Resolved settings.
    """
    return resolve_critic_settings(env=os.environ, keystore=keystore, policy_model=policy_model)


def build_request(
    settings: CriticSettings,
    system_prompt: str,
    user_message: str,
    *,
    json_schema: Mapping[str, Any] | None = None,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build the critic HTTP request for the resolved provider.

    Parameters
    ----------
    settings : CriticSettings
        Resolved settings (URL and model must be set; key per provider).
    system_prompt : str
        Blind Critic system prompt.
    user_message : str
        Serialized, metadata-only critic input.
    json_schema : Mapping[str, Any] or None
        Optional non-strict JSON Schema for the reply (``SPEC.md`` §26.3). Sent only to the
        ``JSON_SCHEMA_PRESETS`` (as ``response_format: json_schema``); every other preset keeps
        its body unchanged.

    Returns
    -------
    tuple[str, dict[str, str], dict[str, Any]]
        ``(url, headers, json_body)``.

    Raises
    ------
    ValueError
        If the URL, model, or a required key is missing.
    """
    preset = settings.preset
    if settings.api_url is None:
        raise ValueError(f"no critic API URL configured for provider '{preset.name}'")
    if settings.model is None:
        raise ValueError(f"no critic model configured for provider '{preset.name}'")
    if preset.requires_key and not settings.api_key:
        raise ValueError(f"no critic API key configured for provider '{preset.name}'")
    body: dict[str, Any] = {"model": settings.model}
    headers: dict[str, str] = {}
    if preset.api_style == "anthropic":
        headers["x-api-key"] = settings.api_key or ""
        headers["anthropic-version"] = ANTHROPIC_VERSION
        body["max_tokens"] = ANTHROPIC_MAX_TOKENS
        body["system"] = system_prompt
        body["messages"] = [{"role": "user", "content": user_message}]
    else:
        if settings.api_key:
            headers["Authorization"] = f"Bearer {settings.api_key}"
        body["response_format"] = {"type": "json_object"}
        if json_schema is not None and preset.name in JSON_SCHEMA_PRESETS:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": "security_contract",
                    "strict": False,
                    "schema": json.loads(json.dumps(json_schema)),
                },
            }
        body["messages"] = [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_message},
        ]
    body.update(json.loads(json.dumps(preset.body_defaults)))
    return settings.api_url, headers, body


async def default_sleep(seconds: float) -> None:
    """Sleep for the retry backoff (module-level so test suites can replace it).

    Parameters
    ----------
    seconds : float
        Delay in seconds.
    """
    await asyncio.sleep(seconds)


async def post_with_retry(
    client: httpx.AsyncClient,
    url: str,
    *,
    json_body: Mapping[str, Any],
    headers: Mapping[str, str],
    timeout: float | None = None,
    retry_delays: Sequence[float] = DEFAULT_RETRY_DELAYS,
    sleep: Sleep | None = None,
) -> httpx.Response:
    """POST to an LLM provider, retrying only transient ``429`` / ``503`` replies.

    Each entry of ``retry_delays`` allows one more attempt after sleeping that many seconds
    (default: 3 attempts, after 0.4 s and 1.2 s). Any other status, including permanent
    ``400``/``401``/``402``/``403``/``404`` errors, is returned at once. Transport errors
    (timeouts, refused connections) propagate without retry: the caller's deadline already
    bounds them, and the caller fails closed. Only the status and attempt number are logged.

    Parameters
    ----------
    client : httpx.AsyncClient
        Client to send with.
    url : str
        Provider endpoint.
    json_body : Mapping[str, Any]
        Request body.
    headers : Mapping[str, str]
        Request headers (never logged).
    timeout : float or None
        Per-attempt timeout; ``None`` uses the client's.
    retry_delays : Sequence[float]
        Backoff before each retry, in seconds.
    sleep : Sleep or None
        Awaitable sleep (injectable for tests); ``default_sleep`` when ``None``.

    Returns
    -------
    httpx.Response
        The first non-transient reply, or the last reply once retries are exhausted.
    """
    pause = sleep or default_sleep
    attempts = len(retry_delays) + 1
    for attempt in range(1, attempts + 1):
        if timeout is None:
            response = await client.post(url, json=dict(json_body), headers=dict(headers))
        else:
            response = await client.post(
                url, json=dict(json_body), headers=dict(headers), timeout=timeout
            )
        if response.status_code not in RETRY_STATUSES or attempt == attempts:
            return response
        delay = retry_delays[attempt - 1]
        _LOG.info(
            "LLM provider returned HTTP %d (attempt %d/%d); retrying in %.1fs.",
            response.status_code,
            attempt,
            attempts,
            delay,
        )
        await pause(delay)
    raise AssertionError("unreachable")  # pragma: no cover


def extract_reply_text(api_style: ApiStyle, data: Any) -> str:
    """Return the critic's raw reply text from a decoded response body.

    Parameters
    ----------
    api_style : ApiStyle
        Response mapping to apply.
    data : Any
        Decoded JSON response body.

    Returns
    -------
    str
        ``choices[0].message.content`` (OpenAI-compatible) or the ``text`` of the first
        ``text`` content block (Anthropic).

    Raises
    ------
    ValueError
        On a refusal or any unexpected shape.
    """
    if api_style == "openai":
        try:
            content = data["choices"][0]["message"]["content"]
        except (KeyError, IndexError, TypeError) as exc:
            raise ValueError("critic response missing choices[0].message.content") from exc
        if not isinstance(content, str):
            raise ValueError("critic message content is not a string")
        return content
    if not isinstance(data, Mapping):
        raise ValueError("critic response is not a JSON object")
    if data.get("stop_reason") == "refusal":
        raise ValueError("critic refused to answer")
    blocks = data.get("content")
    if not isinstance(blocks, list) or not blocks:
        raise ValueError("critic response has no content blocks")
    for block in blocks:
        if isinstance(block, Mapping) and block.get("type") == "text":
            text = block.get("text")
            if not isinstance(text, str):
                raise ValueError("critic text block is not a string")
            return text
    raise ValueError("critic response has no text block")
