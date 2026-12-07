"""Signal handlers for audit logging."""
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from apps.audit.services import record_audit_event


@receiver(user_logged_in)
def on_user_logged_in(sender, request, user, **kwargs):
    record_audit_event(actor=user, action="auth.login_success", target_type="user", target_id=str(user.pk), request=request)


@receiver(user_logged_out)
def on_user_logged_out(sender, request, user, **kwargs):
    if user:
        record_audit_event(actor=user, action="auth.logout", target_type="user", target_id=str(getattr(user, "pk", "")), request=request)


@receiver(user_login_failed)
def on_user_login_failed(sender, credentials, request, **kwargs):
    email = (credentials or {}).get("email", "") or (credentials or {}).get("username", "")
    record_audit_event(actor=None, action="auth.login_failed", target_type="user", target_id="", outcome="denied", request=request, metadata={"email": email})
