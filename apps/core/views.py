"""Core views for TrustVault."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Count, Q
from django.db.models.functions import TruncDate
from django.http import JsonResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_GET, require_POST

from apps.audit.models import AuditEvent
from apps.audit.services import record_audit_event
from apps.documents.models import AccessGrant, Document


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
    owned_docs = Document.objects.filter(owner=request.user)
    active_grants = AccessGrant.objects.filter(document__owner=request.user, revoked_at__isnull=True).filter(
        Q(expires_at__isnull=True) | Q(expires_at__gt=now)
    )
    recent_events = AuditEvent.objects.filter(Q(actor=request.user) | Q(actor_email__iexact=request.user.email)).order_by("-created_at")[:8]
    denied_count = AuditEvent.objects.filter(action__endswith="_denied", created_at__gte=now - timezone.timedelta(days=7)).count() if (request.user.is_staff or request.user.is_superuser) else AuditEvent.objects.filter(actor=request.user, outcome="denied", created_at__gte=now - timezone.timedelta(days=7)).count()
    context = {
        "page_title": "Security Dashboard",
        "owned_count": owned_docs.count(),
        "active_grant_count": active_grants.count(),
        "recent_events": recent_events,
        "denied_count_7d": denied_count,
        "shared_with_me_count": Document.objects.filter(
            access_grants__grantee_email__iexact=request.user.email,
            access_grants__revoked_at__isnull=True,
        ).filter(Q(access_grants__expires_at__isnull=True) | Q(access_grants__expires_at__gt=now)).exclude(owner=request.user).distinct().count(),
    }
    return render(request, "core/dashboard.html", context)


@login_required
@require_GET
def threat_monitor_view(request):
    """Simple threat monitor: denied/failed auth events."""
    if not (request.user.is_staff or request.user.is_superuser):
        qs = AuditEvent.objects.filter(Q(actor=request.user) | Q(actor_email__iexact=request.user.email))
    else:
        qs = AuditEvent.objects.all()
    qs = qs.filter(Q(outcome="denied") | Q(action__startswith="auth.login_failed") | Q(action__endswith="_denied"))
    events = qs.order_by("-created_at")[:100]
    by_day = (
        qs.filter(created_at__gte=timezone.now() - timezone.timedelta(days=14))
        .annotate(day=TruncDate("created_at"))
        .values("day")
        .annotate(count=Count("id"))
        .order_by("day")
    )
    return render(request, "core/threat_monitor.html", {"events": events, "by_day": list(by_day), "page_title": "Threat Monitor"})


@login_required
@require_GET
def access_map_view(request):
    """Live access map/list: recent document access events for owned docs."""
    owned_ids = list(Document.objects.filter(owner=request.user).values_list("id", flat=True))
    events = AuditEvent.objects.filter(target_type="document", target_id__in=[str(x) for x in owned_ids]).order_by("-created_at")[:100]
    return render(request, "core/access_map.html", {"events": events, "page_title": "Live Access Map"})


@login_required
@require_POST
def emergency_lockdown_view(request):
    """Emergency lockdown: disable own account sessions by flagging account."""
    user = request.user
    if not user.is_locked_down:
        user.is_locked_down = True
        user.save(update_fields=["is_locked_down", "updated_at"])
        record_audit_event(actor=user, action="account.lockdown_enabled", target_type="user", target_id=str(user.pk), request=request, metadata={"self_initiated": True})
    messages.warning(request, "Emergency lockdown enabled for your account. Contact an administrator to restore access.")
    return redirect("core:home")


@require_GET
def health_view(request):
    """Lightweight unprivileged health endpoint."""
    return JsonResponse({"status": "ok", "service": "trustvault"})
