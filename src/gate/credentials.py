"""OS keyring access for Blind Critic API keys (``SPEC.md`` §8.5).

API keys live only in the OS keyring (service ``gate-daemon``, username = provider name)
or in ``GATE_CRITIC_API_KEY``. They are never written to ``config.json``, the audit log,
the ledger, logs, or CLI output. The ``keyring`` package is imported lazily so that a
missing or unusable backend (e.g. headless CI) surfaces as ``KeyringUnavailableError``
instead of an import-time crash. Callers look up ``default_keystore`` as a module
attribute at call time so tests can substitute an in-memory store.
"""

from __future__ import annotations

import importlib
from typing import Any, Final, Protocol

KEYRING_SERVICE: Final = "gate-daemon"


class KeyringUnavailableError(RuntimeError):
    """Raised when no usable OS keyring backend is available."""


class KeyStore(Protocol):
    """Minimal keyring interface (mirrors the ``keyring`` package API)."""

    def get_password(self, service: str, username: str) -> str | None:
        """Return the stored secret, or ``None``.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.

        Returns
        -------
        str or None
            The secret, if stored.
        """
        ...

    def set_password(self, service: str, username: str, password: str) -> None:
        """Store a secret.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        password : str
            Secret to store.
        """
        ...

    def delete_password(self, service: str, username: str) -> None:
        """Delete a secret.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        """
        ...


class _KeyringAdapter:
    """``KeyStore`` backed by the ``keyring`` package, normalizing backend errors."""

    def __init__(self, module: Any) -> None:
        self._keyring = module
        errors = importlib.import_module("keyring.errors")
        self._errors: tuple[type[BaseException], ...] = (errors.KeyringError,)

    def _call(self, name: str, *args: str) -> Any:
        try:
            return getattr(self._keyring, name)(*args)
        except self._errors as exc:
            # Never include the exception text: some backends echo arguments.
            raise KeyringUnavailableError(
                f"OS keyring backend failed ({type(exc).__name__})"
            ) from None

    def get_password(self, service: str, username: str) -> str | None:
        """Return the stored secret, or ``None``.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.

        Returns
        -------
        str or None
            The secret, if stored.
        """
        value = self._call("get_password", service, username)
        return value if isinstance(value, str) else None

    def set_password(self, service: str, username: str, password: str) -> None:
        """Store a secret.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        password : str
            Secret to store.
        """
        self._call("set_password", service, username, password)

    def delete_password(self, service: str, username: str) -> None:
        """Delete a secret.

        Parameters
        ----------
        service : str
            Keyring service name.
        username : str
            Keyring username.
        """
        self._call("delete_password", service, username)


def _backend_usable(backend: Any) -> bool:
    module = type(backend).__module__
    if module.startswith(("keyring.backends.fail", "keyring.backends.null")):
        return False
    if module.startswith("keyring.backends.chainer"):
        return bool(getattr(backend, "backends", ()))
    priority = getattr(backend, "priority", 1)
    return not isinstance(priority, int | float) or priority > 0


def default_keystore() -> KeyStore:
    """Return a ``KeyStore`` backed by the active OS keyring.

    Returns
    -------
    KeyStore
        Adapter around the ``keyring`` package.

    Raises
    ------
    KeyringUnavailableError
        If ``keyring`` cannot be imported or its active backend is unusable.
    """
    try:
        module = importlib.import_module("keyring")
        backend = module.get_keyring()
    except Exception as exc:  # ImportError, or a broken backend configuration
        raise KeyringUnavailableError(
            f"no usable OS keyring backend ({type(exc).__name__})"
        ) from None
    if not _backend_usable(backend):
        raise KeyringUnavailableError("no usable OS keyring backend is configured")
    return _KeyringAdapter(module)
