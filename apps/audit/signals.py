"""Signal handlers for TrustVault authentication audit logging."""
from allauth.account.signals import email_confirmed, password_reset, user_signed_up
from django.contrib.auth.signals import user_logged_in, user_logged_out, user_login_failed
from django.dispatch import receiver

from apps.audit.services import record_audit_event


@receiver(user_logged_in)
def on_user_logged_in(sender, request, user, **kwargs):
    """Emit exactly one login audit event (differentiating Google OAuth vs local)."""
    is_google = bool(request and "/accounts/google/" in (request.path or ""))
    action = "auth.google_login_success" if is_google else "auth.login_success"
    record_audit_event(
        actor=user,
        action=action,
        target_type="user",
        target_id=str(user.pk),
        request=request,
        metadata={"provider": "google"} if is_google else {"provider": "email"},
    )


@receiver(user_logged_out)
def on_user_logged_out(sender, request, user, **kwargs):
    if user:
        record_audit_event(
            actor=user,
            action="auth.logout",
            target_type="user",
            target_id=str(getattr(user, "pk", "")),
            request=request,
        )


@receiver(user_login_failed)
def on_user_login_failed(sender, credentials, request, **kwargs):
    email = (credentials or {}).get("email", "") or (credentials or {}).get("login", "") or (credentials or {}).get("username", "")
    record_audit_event(
        actor=None,
        action="auth.login_failed",
        target_type="user",
        target_id="",
        outcome="denied",
        request=request,
        metadata={"email": str(email)[:254]},
    )


@receiver(user_signed_up)
def on_user_signed_up(sender, request, user, **kwargs):
    sociallogin = kwargs.get("sociallogin")
    provider = getattr(getattr(sociallogin, "account", None), "provider", "email")
    record_audit_event(
        actor=user,
        action="auth.registered",
        target_type="user",
        target_id=str(user.pk),
        request=request,
        metadata={"provider": provider},
    )


@receiver(email_confirmed)
def on_email_confirmed(sender, request, email_address, **kwargs):
    record_audit_event(
        actor=email_address.user,
        action="auth.email_verified",
        target_type="user",
        target_id=str(email_address.user_id),
        request=request,
    )


@receiver(password_reset)
def on_password_reset(sender, request, user, **kwargs):
    record_audit_event(
        actor=user,
        action="auth.password_reset",
        target_type="user",
        target_id=str(user.pk),
        request=request,
    )
