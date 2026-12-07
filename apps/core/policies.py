"""Centralized server-side authorization policy foundation (fail-closed).

Phase 1 establishes the policy contract used in Phase 2+ to enforce G1–G4
across all document, share, preview, and revocation endpoints.
"""
from dataclasses import dataclass
from typing import Protocol


@dataclass(frozen=True, slots=True)
class AuthorizationDecision:
    """Immutable outcome of a server-side policy evaluation."""

    allowed: bool
    reason: str
    policy_code: str = "DEFAULT_DENY"


class AuthorizationPolicy(Protocol):
    """Protocol for centralized resource authorization policies."""

    def evaluate(self, *, actor, action: str, resource=None) -> AuthorizationDecision:
        """Evaluate whether `actor` may perform `action` on `resource`."""
        ...


def deny_by_default(reason: str = "Explicit authorization required.") -> AuthorizationDecision:
    """Return a fail-closed denial decision."""
    return AuthorizationDecision(allowed=False, reason=reason, policy_code="DEFAULT_DENY")
