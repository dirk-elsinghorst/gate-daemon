"""Shared pytest fixtures for the gate-daemon test suite."""

from __future__ import annotations

import importlib

import pytest

from tests.helpers import InMemoryKeyStore

# Every environment variable that can steer the daemon, the critic, or the CLI.
_GATE_ENV = (
    "GATE_CRITIC_MOCK",
    "GATE_ARCHITECT_MOCK",
    "GATE_POLICY_SHA256",
    "GATE_CONFIG",
    "GATE_CRITIC_PROVIDER",
    "GATE_CRITIC_API_URL",
    "GATE_CRITIC_API_KEY",
    "GATE_CRITIC_MODEL",
    "GATE_AUDIT_SIGN",
    "GATE_AUDIT_SIGNING_KEY",
    "GATE_OTEL_ENABLED",
    "XDG_CONFIG_HOME",
)


def pytest_configure(config: pytest.Config) -> None:
    """Register the suite's custom markers."""
    config.addinivalue_line(
        "markers",
        "real_keyring: keep the real gate.credentials.default_keystore (the test must stub "
        "the `keyring` package itself)",
    )


@pytest.fixture(autouse=True)
def _instant_retry_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the LLM retry backoff instant; tests that inject their own sleep are unaffected."""
    try:
        providers = importlib.import_module("gate.providers")
    except ModuleNotFoundError:
        return

    async def no_sleep(seconds: float) -> None:
        return None

    monkeypatch.setattr(providers, "default_sleep", no_sleep)


@pytest.fixture(autouse=True)
def _isolate_gate_env(
    request: pytest.FixtureRequest,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path_factory: pytest.TempPathFactory,
) -> None:
    """Isolate every test from ambient GATE settings, the user config dir, and the OS keyring.

    - Removes all ``GATE_*`` critic / lock / config variables.
    - Points ``GATE_CONFIG_DIR`` at a fresh, empty directory (no ``config.json``).
    - Replaces ``gate.credentials.default_keystore`` (v0.2.1, ``SPEC.md`` §8.5) with an empty
      in-memory store, so no test can read or write a real OS keyring. Before v0.2.1 is
      implemented the module does not exist and this step is skipped. Tests marked
      ``real_keyring`` keep the real function and must stub the ``keyring`` package.
    """
    for name in _GATE_ENV:
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("GATE_CONFIG_DIR", str(tmp_path_factory.mktemp("gate-config")))
    if request.node.get_closest_marker("real_keyring") is not None:
        return
    try:
        credentials = importlib.import_module("gate.credentials")
    except ModuleNotFoundError:
        return
    monkeypatch.setattr(credentials, "default_keystore", InMemoryKeyStore)
