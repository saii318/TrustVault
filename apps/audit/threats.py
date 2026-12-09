"""Deterministic, rule-based Threat Monitor detection engine.

All rules operate on actual AuditEvent records and use documented thresholds.
Heuristic alerts indicate suspicious activity and never auto-block users.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta

from django.db.models import Q
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.documents.models import Document

# Configurable detection thresholds
DENIED_DOC_THRESHOLD = 5
DENIED_DOC_WINDOW_MINUTES = 5

DENIED_DOWNLOAD_THRESHOLD = 3
DENIED_DOWNLOAD_WINDOW_MINUTES = 5

AUTH_FAILURE_THRESHOLD = 5
AUTH_FAILURE_WINDOW_MINUTES = 10

HIGH_ACTIVITY_THRESHOLD = 20
HIGH_ACTIVITY_WINDOW_MINUTES = 1

DENIED_DOC_ACTIONS = (
    "document.view_denied",
    "document.manage_denied",
    "grant.create_denied",
    "grant.revoke_denied",
    "document.delete_denied",
)
ACCESS_ACTIVITY_ACTIONS = ("document.metadata_viewed", "document.page_rendered")


@dataclass(frozen=True, slots=True)
class ThreatAlert:
    category: str
    severity: str  # Critical, High, Medium, Low
    reason: str
    event_count: int
    detected_at: datetime
    document_id: str
    actor_label: str
    recommendation: str


def detect_threat_alerts(*, user, now: datetime | None = None) -> list[ThreatAlert]:
    """Evaluate deterministic threat rules scoped strictly to `user`'s authorization."""
    now = now or timezone.now()
    is_admin = bool(user and user.is_authenticated and (user.is_staff or user.is_superuser))

    owned_ids = [
        str(doc_id)
        for doc_id in Document.objects.filter(owner=user).values_list("id", flat=True)
    ]

    alerts: list[ThreatAlert] = []

    if is_admin:
        doc_scope_q = Q(target_type="document")
    elif owned_ids:
        doc_scope_q = Q(target_type="document", target_id__in=owned_ids)
    else:
        doc_scope_q = Q(pk__isnull=True)  # Empty queryset

    # 1. Critical: Any document integrity failure
    integrity_events = list(
        AuditEvent.objects.filter(doc_scope_q, action="document.integrity_failed").order_by("-created_at")[:25]
    )
    if integrity_events:
        grouped: dict[str, list[AuditEvent]] = {}
        for ev in integrity_events:
            grouped.setdefault(ev.target_id or "unknown", []).append(ev)
        for doc_id, evs in grouped.items():
            alerts.append(
                ThreatAlert(
                    category="Integrity Failure",
                    severity="Critical",
                    reason="Stored file SHA-256 hash failed verification against original fingerprint.",
                    event_count=len(evs),
                    detected_at=evs[0].created_at,
                    document_id=doc_id,
                    actor_label=evs[0].actor_email or "system",
                    recommendation="Block delivery, inspect private storage, and re-upload verified original.",
                )
            )

    # 2. High: >= 3 denied download attempts within 5 minutes
    dl_since = now - timedelta(minutes=DENIED_DOWNLOAD_WINDOW_MINUTES)
    dl_events = list(
        AuditEvent.objects.filter(
            doc_scope_q,
            action="document.download_denied",
            created_at__gte=dl_since,
        ).order_by("-created_at")
    )
    dl_groups: dict[tuple[str, str], list[AuditEvent]] = {}
    for ev in dl_events:
        dl_groups.setdefault((ev.target_id, ev.actor_email or "anonymous"), []).append(ev)
    for (doc_id, actor), evs in dl_groups.items():
        if len(evs) >= DENIED_DOWNLOAD_THRESHOLD:
            alerts.append(
                ThreatAlert(
                    category="Repeated Denied Downloads",
                    severity="High",
                    reason=f"{len(evs)} denied original-download attempts in {DENIED_DOWNLOAD_WINDOW_MINUTES} minutes.",
                    event_count=len(evs),
                    detected_at=evs[0].created_at,
                    document_id=doc_id,
                    actor_label=actor,
                    recommendation="Review recipient grant status and consider revoking access.",
                )
            )

    # 3. High: >= 5 denied document/management requests within 5 minutes
    doc_since = now - timedelta(minutes=DENIED_DOC_WINDOW_MINUTES)
    denied_doc_events = list(
        AuditEvent.objects.filter(
            doc_scope_q,
            action__in=DENIED_DOC_ACTIONS,
            created_at__gte=doc_since,
        ).order_by("-created_at")
    )
    doc_groups: dict[tuple[str, str], list[AuditEvent]] = {}
    for ev in denied_doc_events:
        doc_groups.setdefault((ev.target_id, ev.actor_email or "anonymous"), []).append(ev)
    for (doc_id, actor), evs in doc_groups.items():
        if len(evs) >= DENIED_DOC_THRESHOLD:
            alerts.append(
                ThreatAlert(
                    category="Repeated Denied Document Access",
                    severity="High",
                    reason=f"{len(evs)} denied document/management requests in {DENIED_DOC_WINDOW_MINUTES} minutes.",
                    event_count=len(evs),
                    detected_at=evs[0].created_at,
                    document_id=doc_id,
                    actor_label=actor,
                    recommendation="Verify whether a revoked recipient or unauthorized user is probing URLs.",
                )
            )

    # 4. Medium (Admin-only): >= 5 authentication failures within 10 minutes
    if is_admin:
        auth_since = now - timedelta(minutes=AUTH_FAILURE_WINDOW_MINUTES)
        auth_events = list(
            AuditEvent.objects.filter(
                action="auth.login_failed",
                created_at__gte=auth_since,
            ).order_by("-created_at")
        )
        auth_groups: dict[str, list[AuditEvent]] = {}
        for ev in auth_events:
            target_email = (ev.metadata or {}).get("email") or "unknown"
            auth_groups.setdefault(target_email, []).append(ev)
        for target_email, evs in auth_groups.items():
            if len(evs) >= AUTH_FAILURE_THRESHOLD:
                alerts.append(
                    ThreatAlert(
                        category="Repeated Authentication Failures",
                        severity="Medium",
                        reason=f"{len(evs)} failed login attempts in {AUTH_FAILURE_WINDOW_MINUTES} minutes.",
                        event_count=len(evs),
                        detected_at=evs[0].created_at,
                        document_id="-",
                        actor_label=target_email,
                        recommendation="Monitor for credential stuffing; Allauth rate limits remain active.",
                    )
                )

    # 5. Low: >= 20 document access events within 1 minute (high-activity signal only)
    act_since = now - timedelta(minutes=HIGH_ACTIVITY_WINDOW_MINUTES)
    act_events = list(
        AuditEvent.objects.filter(
            doc_scope_q,
            action__in=ACCESS_ACTIVITY_ACTIONS,
            created_at__gte=act_since,
        ).order_by("-created_at")
    )
    act_groups: dict[tuple[str, str], list[AuditEvent]] = {}
    for ev in act_events:
        act_groups.setdefault((ev.target_id, ev.actor_email or "anonymous"), []).append(ev)
    for (doc_id, actor), evs in act_groups.items():
        if len(evs) >= HIGH_ACTIVITY_THRESHOLD:
            alerts.append(
                ThreatAlert(
                    category="High Document Access Activity",
                    severity="Low",
                    reason=f"{len(evs)} page/metadata views in {HIGH_ACTIVITY_WINDOW_MINUTES} minute (high-activity signal, not confirmed abuse).",
                    event_count=len(evs),
                    detected_at=evs[0].created_at,
                    document_id=doc_id,
                    actor_label=actor,
                    recommendation="Confirm normal multi-page reading vs automated scraping.",
                )
            )

    severity_rank = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}
    alerts.sort(key=lambda a: (severity_rank.get(a.severity, 9), -a.detected_at.timestamp()))
    return alerts
