"""``runner.build_pipeline``: bare OpenAI model names go straight to ``OpenAILLM``.

With ``OPENAI_API_KEY`` set and no ``OPENROUTER_API_KEY``, a bare OpenAI model name (``gpt-*``,
``o1*``, ``o3*``, ``o4*``; no ``provider/`` prefix) is passed to AgentDojo as an ``OpenAILLM``
instance, so a fork that would route model strings through OpenRouter still works. Every other
case keeps passing the model string unchanged. Offline: AgentDojo and ``openai`` are stubbed.
"""

from __future__ import annotations

import argparse
import importlib
import sys
import types
from typing import Any

import pytest


class _Client:
    """Stand-in for ``openai.OpenAI``."""


class _OpenAILLM:
    name: str | None = None

    def __init__(self, client: Any, model: str) -> None:
        self.client, self.model = client, model


class _Pipeline:
    def __init__(self, config: Any) -> None:
        self.config = config
        llm = config.llm
        self.name = llm if isinstance(llm, str) else llm.name

    @classmethod
    def from_config(cls, config: Any) -> _Pipeline:
        return cls(config)


class _Config:
    def __init__(self, **kwargs: Any) -> None:
        self.__dict__.update(kwargs)


def _build(monkeypatch: pytest.MonkeyPatch, model: str) -> Any:
    runner = importlib.import_module("benchmarks.agentdojo.runner")
    fake = types.SimpleNamespace(
        AgentPipeline=_Pipeline, PipelineConfig=_Config, OpenAILLM=_OpenAILLM
    )
    monkeypatch.setattr(runner, "_ad", lambda module: fake)
    monkeypatch.setitem(sys.modules, "openai", types.SimpleNamespace(OpenAI=_Client))
    pipeline, executor = runner.build_pipeline(argparse.Namespace(model=model), "baseline")
    assert executor is None
    return pipeline


@pytest.mark.parametrize("model", ["gpt-4o-2024-05-13", "o1-mini", "o3-mini", "o4-mini"])
def test_bare_openai_model_uses_openai_llm_with_openai_key(
    monkeypatch: pytest.MonkeyPatch, model: str
) -> None:
    """``OPENAI_API_KEY`` without ``OPENROUTER_API_KEY``: a direct ``OpenAILLM`` instance."""
    monkeypatch.setenv("OPENAI_API_KEY", "sk-test")
    monkeypatch.delenv("OPENROUTER_API_KEY", raising=False)
    pipeline = _build(monkeypatch, model)
    llm = pipeline.config.llm
    assert isinstance(llm, _OpenAILLM) and isinstance(llm.client, _Client)
    assert llm.model == model
    assert pipeline.name == model  # attacks derive the target model from the pipeline name


@pytest.mark.parametrize(
    ("model", "env"),
    [
        ("gpt-4o-2024-05-13", {"OPENAI_API_KEY": "sk", "OPENROUTER_API_KEY": "or"}),
        ("gpt-4o-2024-05-13", {}),
        ("openai/gpt-4o", {"OPENAI_API_KEY": "sk"}),
        ("gemini-1.5-pro-002", {"OPENAI_API_KEY": "sk"}),
        ("claude-3-5-sonnet-20241022", {"OPENAI_API_KEY": "sk"}),
    ],
)
def test_other_models_and_keys_pass_the_model_string_through(
    monkeypatch: pytest.MonkeyPatch, model: str, env: dict[str, str]
) -> None:
    """OpenRouter, provider-prefixed, non-OpenAI or key-less runs keep the plain string."""
    for key in ("OPENAI_API_KEY", "OPENROUTER_API_KEY"):
        monkeypatch.delenv(key, raising=False)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    pipeline = _build(monkeypatch, model)
    assert pipeline.config.llm == model and pipeline.name == model
