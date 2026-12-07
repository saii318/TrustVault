"""Backward-compatible ledger contract name (Phase 1 artifact)."""
from apps.audit.services import compute_event_hash, record_audit_event, verify_audit_chain  # noqa: F401
