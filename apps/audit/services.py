"""Audit event recording and hash-chain helpers."""
from __future__ import annotations

import hashlib
import json
import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from django.conf import settings
from django.db import connection, transaction
from django.utils import timezone

from apps.audit.models import AuditEvent

# Stable 64-bit transaction-level advisory lock key for serializing audit appends.
AUDIT_LEDGER_ADVISORY_LOCK_ID = 7283910451234567


def _client_ip(request) -> str | None:
    """Extract client IP without trusting arbitrary X-Forwarded-For headers."""
    if request is None:
        return None
    remote_addr = request.META.get("REMOTE_ADDR")
    if getattr(settings, "TRUST_X_FORWARDED_FOR", False):
        trusted_proxies = set(getattr(settings, "TRUSTED_PROXY_IPS", ()))
        if remote_addr and remote_addr in trusted_proxies:
            forwarded = (request.META.get("HTTP_X_FORWARDED_FOR") or "").split(",")[0].strip()
            if forwarded:
                return forwarded
    return remote_addr


def _canonical_payload(*, previous_hash: str, event: AuditEvent) -> str:
    payload = {
        "id": str(event.id),
        "chain_index": event.chain_index,
        "previous_hash": previous_hash or "",
        "actor_id": str(event.actor_id) if event.actor_id else "",
        "actor_email": event.actor_email or "",
        "action": event.action,
        "target_type": event.target_type,
        "target_id": event.target_id,
        "outcome": event.outcome,
        "ip_address": str(event.ip_address) if event.ip_address else "",
        "user_agent": event.user_agent or "",
        "metadata": event.metadata or {},
        "created_at": event.created_at.isoformat() if event.created_at else "",
    }
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_event_hash(*, previous_hash: str, event: AuditEvent) -> str:
    return hashlib.sha256(_canonical_payload(previous_hash=previous_hash, event=event).encode("utf-8")).hexdigest()


@transaction.atomic
def record_audit_event(
    *,
    actor=None,
    action: str,
    target_type: str = "",
    target_id: str = "",
    outcome: str = AuditEvent.Outcome.SUCCESS,
    request=None,
    metadata: dict[str, Any] | None = None,
) -> AuditEvent:
    """Append an immutable audit event with a single INSERT under advisory lock."""
    if connection.vendor == "postgresql":
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s);", [AUDIT_LEDGER_ADVISORY_LOCK_ID])

    actor_id = None
    actor_email = ""
    if actor is not None:
        if getattr(actor, "is_authenticated", False):
            actor_id = actor.pk
        actor_email = getattr(actor, "email", "") or ""

    last = AuditEvent.objects.order_by("-chain_index", "-created_at", "-id").first()
    previous_hash = last.event_hash if last else ""
    next_chain_index = (last.chain_index + 1) if (last and last.chain_index is not None) else 1

    event_id = uuid.uuid4()
    created_at = timezone.now()

    event = AuditEvent(
        id=event_id,
        chain_index=next_chain_index,
        actor_id=actor_id,
        actor_email=actor_email,
        action=action,
        target_type=target_type,
        target_id=str(target_id or ""),
        outcome=outcome,
        ip_address=_client_ip(request),
        user_agent=((request.META.get("HTTP_USER_AGENT") if request else "") or "")[:512],
        metadata=metadata or {},
        previous_hash=previous_hash,
        created_at=created_at,
    )
    event.event_hash = compute_event_hash(previous_hash=previous_hash, event=event)
    event.save(force_insert=True)
    return event


@dataclass(frozen=True, slots=True)
class LedgerVerificationResult:
    status: str  # "valid", "invalid", "incomplete"
    verified_at: datetime
    records_checked: int
    head_hash: str
    first_error: str | None
    errors: list[str]

    @property
    def is_valid(self) -> bool:
        return self.status == "valid"


@transaction.atomic
def verify_audit_chain_detailed(limit: int | None = None) -> LedgerVerificationResult:
    """Verify full hash-chain integrity under advisory lock without mutating rows."""
    if connection.vendor == "postgresql":
        with connection.cursor() as cur:
            cur.execute("SELECT pg_advisory_xact_lock(%s);", [AUDIT_LEDGER_ADVISORY_LOCK_ID])

    total_count = AuditEvent.objects.count()
    qs = AuditEvent.objects.order_by("chain_index", "created_at", "id")
    if limit is not None:
        qs = qs[:limit]

    errors: list[str] = []
    previous_hash = ""
    expected_index = 1
    seen_indices: set[int] = set()
    checked = 0
    head_hash = ""

    for ev in qs.iterator(chunk_size=500):
        checked += 1
        if ev.chain_index is None:
            errors.append(f"{ev.id}: missing chain_index")
        else:
            if ev.chain_index in seen_indices:
                errors.append(f"{ev.id}: duplicate chain_index {ev.chain_index}")
            seen_indices.add(ev.chain_index)
            if ev.chain_index != expected_index:
                errors.append(f"{ev.id}: chain_index gap/order mismatch (expected {expected_index}, got {ev.chain_index})")
            expected_index = ev.chain_index + 1

        if ev.previous_hash != previous_hash:
            errors.append(f"{ev.id}: previous_hash mismatch")

        expected_hash = compute_event_hash(previous_hash=ev.previous_hash, event=ev)
        if ev.event_hash != expected_hash:
            errors.append(f"{ev.id}: event_hash mismatch")

        previous_hash = ev.event_hash
        head_hash = ev.event_hash

    if errors:
        status = "invalid"
    elif limit is not None and checked < total_count:
        status = "incomplete"
    else:
        status = "valid"

    return LedgerVerificationResult(
        status=status,
        verified_at=timezone.now(),
        records_checked=checked,
        head_hash=head_hash,
        first_error=errors[0] if errors else None,
        errors=errors,
    )


def verify_audit_chain(limit: int | None = None) -> tuple[bool, list[str]]:
    """Verify hash chain integrity in deterministic chronological order."""
    res = verify_audit_chain_detailed(limit=limit)
    return (res.status == "valid"), res.errors
