"""``PolicyLockUnit``: fail-closed stand-in used when the Policy Lock check fails.

When ``GATE_POLICY_SHA256`` does not match the policy file, the daemon still
starts but evaluates every action with this unit, which denies everything in
Wave 1 (``SPEC.md`` §7.9). Staying up matters: an unreachable hook server fails
open in harnesses that do not block on hook failure.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any, Final

from gate.models import GateEvent, GateVerdict
from gate.unit import GateUnit

POLICY_LOCK_GATE: Final = "policy-lock"
POLICY_LOCK_RULE: Final = "builtin:policy-lock"
LOCKED_POLICY_VERSION: Final = "locked"


class PolicyLockUnit(GateUnit):
    """BLIND unit that denies every action while the policy is untrusted.

    Parameters
    ----------
    reason : str
        Reason reported on every verdict.
    """

    def __init__(self, reason: str) -> None:
        self.name = POLICY_LOCK_GATE
        self.context_mode = "BLIND"
        self.policy_version = LOCKED_POLICY_VERSION
        self._reason = reason

    def bind(self, session_id: str, config: Mapping[str, Any]) -> None:
        """Accept any session; the untrusted policy is never parsed.

        Parameters
        ----------
        session_id : str
            Session to bind.
        config : Mapping[str, Any]
            Ignored.
        """

    def check_deterministic(self, event: GateEvent) -> GateVerdict | None:
        """Deny unconditionally.

        Parameters
        ----------
        event : GateEvent
            Sanitized event.

        Returns
        -------
        GateVerdict
            A ``DENY`` verdict attributed to ``builtin:policy-lock``.
        """
        return self._deny()

    async def check_critic(self, event: GateEvent) -> GateVerdict:
        """Deny unconditionally (never reached after a Wave 1 ``DENY``).

        Parameters
        ----------
        event : GateEvent
            Sanitized event.

        Returns
        -------
        GateVerdict
            A ``DENY`` verdict attributed to ``builtin:policy-lock``.
        """
        return self._deny()

    def _deny(self) -> GateVerdict:
        return GateVerdict(
            gate_name=self.name,
            decision="DENY",
            stage="deterministic",
            reason=self._reason,
            policy_version=self.policy_version,
            rule_id=POLICY_LOCK_RULE,
        )
