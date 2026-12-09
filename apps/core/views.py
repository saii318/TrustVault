"""Core views for TrustVault: dashboard analytics, threat monitor, access map, and emergency lockdown."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q, Sum
from django.db.models.functions import TruncDate
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_http_methods

from apps.audit.models import AuditEvent
from apps.audit.threats import detect_threat_alerts
from apps.documents.models import AccessGrant, Document
from apps.documents.services import execute_emergency_lockdown


@require_GET
def home_view(request):
    """Render landing/dashboard."""
    if request.user.is_authenticated:
        return dashboard_view(request)
    context = {
        "page_title": "Zero-Trust Document Security",
        "phase_label": "Platform Active",
    }
    return render(request, "core/home.html", context)


@login_required
@require_GET
def dashboard_view(request):
    now = timezone.now()
    owned_docs = Document.objects.filter(owner=request.user, is_active=True, deleted_at__isnull=True)
    owned_ids = [str(doc_id) for doc_id in owned_docs.values_list("id", flat=True)]

    agg = owned_docs.aggregate(
        total_bytes=Sum("size_bytes"),
        verified_count=Count("id", filter=Q(last_integrity_ok=True)),
        failed_integrity_count=Count("id", filter=Q(last_integrity_ok=False)),
    )

    grant_agg = AccessGrant.objects.filter(
        document__owner=request.user,
        document__is_active=True,
        document__deleted_at__isnull=True,
    ).aggregate(
        active_count=Count(
            "id",
            filter=Q(revoked_at__isnull=True) & (Q(expires_at__isnull=True) | Q(expires_at__gt=now)),
        ),
        revoked_count=Count("id", filter=Q(revoked_at__isnull=False)),
        expired_count=Count("id", filter=Q(revoked_at__isnull=True, expires_at__lte=now)),
    )

    is_admin = request.user.is_staff or request.user.is_superuser
    audit_scope = (
        Q(actor=request.user) | Q(target_type="document", target_id__in=owned_ids)
        if not is_admin
        else Q(pk__isnull=False)
    )

    recent_events = AuditEvent.objects.filter(
        Q(actor=request.user) | Q(target_type="document", target_id__in=owned_ids)
    ).order_by("-chain_index", "-created_at", "-id")[:8]

    since_7d = (now - timezone.timedelta(days=6)).date()
    denied_count = AuditEvent.objects.filter(
        audit_scope,
        outcome="denied",
        created_at__gte=now - timezone.timedelta(days=7),
    ).count()

    shared_with_me_count = (
        Document.objects.filter(
            is_active=True,
            deleted_at__isnull=True,
            access_grants__grantee_email__iexact=request.user.email,
            access_grants__revoked_at__isnull=True,
        )
        .filter(Q(access_grants__expires_at__isnull=True) | Q(access_grants__expires_at__gt=now))
        .exclude(owner=request.user)
        .distinct()
        .count()
    )

    daily_uploads = {
        row["day"].strftime("%Y-%m-%d"): row["count"]
        for row in owned_docs.filter(created_at__date__gte=since_7d)
        .annotate(day=TruncDate("created_at"))
        .values("day")
        .annotate(count=Count("id"))
    }
    daily_access = {
        (row["day"].strftime("%Y-%m-%d"), row["outcome"]): row["count"]
        for row in AuditEvent.objects.filter(
            Q(actor=request.user) | Q(target_type="document", target_id__in=owned_ids),
            created_at__date__gte=since_7d,
        )
        .annotate(day=TruncDate("created_at"))
        .values("day", "outcome")
        .annotate(count=Count("id"))
    }
    chart_labels = [(since_7d + timezone.timedelta(days=i)).strftime("%Y-%m-%d") for i in range(7)]
    chart_values = [daily_uploads.get(lbl, 0) for lbl in chart_labels]
    access_success = [daily_access.get((lbl, "success"), 0) for lbl in chart_labels]
    access_denied = [daily_access.get((lbl, "denied"), 0) for lbl in chart_labels]

    context = {
        "page_title": "Security Dashboard",
        "owned_count": len(owned_ids),
        "active_grant_count": grant_agg["active_count"] or 0,
        "revoked_grant_count": grant_agg["revoked_count"] or 0,
        "expired_grant_count": grant_agg["expired_count"] or 0,
        "shared_with_me_count": shared_with_me_count,
        "denied_count_7d": denied_count,
        "total_storage_bytes": agg["total_bytes"] or 0,
        "verified_count": agg["verified_count"] or 0,
        "failed_integrity_count": agg["failed_integrity_count"] or 0,
        "recent_events": recent_events,
        "recent_uploads": owned_docs.order_by("-created_at")[:5],
        "chart_data": {
            "labels": chart_labels,
            "values": chart_values,
            "access_success": access_success,
            "access_denied": access_denied,
            "grant_distribution": [
                grant_agg["active_count"] or 0,
                grant_agg["revoked_count"] or 0,
                grant_agg["expired_count"] or 0,
            ],
        },
    }
    return render(request, "core/dashboard.html", context)


@login_required
@require_GET
def threat_monitor_view(request):
    """Intelligent rule-based Threat Monitor scoped to authorized records."""
    is_admin = bool(request.user.is_staff or request.user.is_superuser)
    severity_filter = (request.GET.get("severity") or "all").strip().lower()
    category_filter = (request.GET.get("category") or "all").strip()

    all_alerts = detect_threat_alerts(user=request.user)
    categories = sorted({a.category for a in all_alerts})

    alerts = all_alerts
    if severity_filter in {"critical", "high", "medium", "low"}:
        alerts = [a for a in alerts if a.severity.lower() == severity_filter]
    if category_filter != "all":
        alerts = [a for a in alerts if a.category == category_filter]

    if is_admin:
        qs = AuditEvent.objects.all()
    else:
        owned_ids = [str(x) for x in Document.objects.filter(owner=request.user).values_list("id", flat=True)]
        qs = AuditEvent.objects.filter(target_type="document", target_id__in=owned_ids)

    qs = qs.filter(Q(outcome="denied") | Q(outcome="error") | Q(action="auth.login_failed"))
    events = qs.order_by("-chain_index", "-created_at")[:100]
    by_day = (
        qs.filter(created_at__gte=timezone.now() - timezone.timedelta(days=14))
        .annotate(day=TruncDate("created_at"))
        .values("day")
        .annotate(count=Count("id"))
        .order_by("day")
    )
    return render(
        request,
        "core/threat_monitor.html",
        {
            "page_title": "Intelligent Threat Monitor",
            "alerts": alerts,
            "categories": categories,
            "severity_filter": severity_filter,
            "category_filter": category_filter,
            "is_admin": is_admin,
            "events": events,
            "by_day": list(by_day),
        },
    )


def _build_access_map_payload(request) -> dict:
    """Build owner-scoped Live Access Map data (never exposes unrelated users or docs)."""
    doc_filter = (request.GET.get("document") or "").strip()
    recipient_filter = (request.GET.get("recipient") or "").strip().lower()
    perm_filter = (request.GET.get("permission") or "all").strip().lower()
    status_filter = (request.GET.get("status") or "all").strip().lower()

    owned_docs = list(
        Document.objects.filter(owner=request.user, is_active=True, deleted_at__isnull=True)
        .order_by("-created_at")
    )
    doc_options = [{"id": str(d.id), "title": d.title} for d in owned_docs]

    grants_qs = (
        AccessGrant.objects.select_related("document")
        .filter(
            document__owner=request.user,
            document__is_active=True,
            document__deleted_at__isnull=True,
        )
        .order_by("-created_at")
    )
    if doc_filter:
        grants_qs = grants_qs.filter(document_id=doc_filter)
    if recipient_filter:
        grants_qs = grants_qs.filter(grantee_email__icontains=recipient_filter)
    if perm_filter in {AccessGrant.Permission.VIEW_ONLY, AccessGrant.Permission.DOWNLOAD}:
        grants_qs = grants_qs.filter(permission=perm_filter)

    rows = []
    for g in grants_qs:
        st = g.status
        if status_filter in {"active", "expired", "revoked"} and st != status_filter:
            continue
        rows.append(
            {
                "grant_id": str(g.id),
                "document_id": str(g.document_id),
                "document_title": g.document.title,
                "recipient_email": g.grantee_email,
                "permission": g.permission,
                "permission_label": g.get_permission_display(),
                "status": st,
                "expires_at": g.expires_at.strftime("%Y-%m-%d %H:%M UTC") if g.expires_at else "Manual revocation",
            }
        )

    return {
        "owner_email": request.user.email,
        "documents": doc_options,
        "grants": rows,
        "filters": {
            "document": doc_filter,
            "recipient": recipient_filter,
            "permission": perm_filter,
            "status": status_filter,
        },
    }


@login_required
@require_GET
def access_map_view(request):
    """Render owner-scoped interactive Live Access Map and accessible table."""
    payload = _build_access_map_payload(request)
    return render(
        request,
        "core/access_map.html",
        {
            "page_title": "Live Access Map",
            "map_payload": payload,
            "documents": payload["documents"],
            "grants": payload["grants"],
            "filters": payload["filters"],
        },
    )


@login_required
@require_GET
def access_map_data_view(request):
    """Authorized JSON endpoint for Live Access Map graph data."""
    payload = _build_access_map_payload(request)
    resp = JsonResponse(payload)
    resp["Cache-Control"] = "private, no-store, max-age=0"
    resp["X-Content-Type-Options"] = "nosniff"
    return resp


@login_required
@require_http_methods(["GET", "POST"])
def emergency_lockdown_view(request):
    """Bulk outgoing-grant revocation for the authenticated owner's documents."""
    now = timezone.now()
    active_qs = (
        AccessGrant.objects.filter(
            document__owner=request.user,
            document__is_active=True,
            document__deleted_at__isnull=True,
            revoked_at__isnull=True,
        )
        .filter(Q(expires_at__isnull=True) | Q(expires_at__gt=now))
    )

    if request.method == "POST":
        confirmation = (request.POST.get("confirmation") or "").strip()
        if confirmation != "LOCKDOWN":
            messages.error(request, "Type LOCKDOWN exactly to confirm emergency bulk revocation.")
            return redirect("core:emergency_lockdown")

        result = execute_emergency_lockdown(request=request, owner=request.user)
        if result["executed"]:
            messages.warning(
                request,
                f"Emergency Lockdown executed: revoked {result['revoked_grants']} active grant(s) "
                f"across {result['affected_documents']} document(s) for {result['unique_recipients']} recipient(s).",
            )
        else:
            messages.info(request, "No active outgoing grants found; nothing was modified.")
        return redirect("core:emergency_lockdown")

    summary = active_qs.aggregate(
        active_outgoing_grants=Count("id"),
        affected_documents=Count("document_id", distinct=True),
        unique_recipients=Count("grantee_email", distinct=True),
    )
    return render(
        request,
        "core/lockdown.html",
        {
            "page_title": "Emergency Lockdown",
            "active_outgoing_grants": summary["active_outgoing_grants"] or 0,
            "affected_documents": summary["affected_documents"] or 0,
            "unique_recipients": summary["unique_recipients"] or 0,
        },
    )


@require_GET
def health_view(request):
    """Lightweight unprivileged health endpoint."""
    return JsonResponse({"status": "ok", "service": "trustvault"})
