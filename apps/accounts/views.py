"""Account management views for TrustVault."""
from django.conf import settings
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.shortcuts import redirect, render
from django.views.decorators.http import require_http_methods

from apps.accounts.forms import AccountSettingsForm
from apps.audit.services import record_audit_event


@login_required
@require_http_methods(["GET", "POST"])
def account_settings_view(request):
    """Display and update user profile settings."""
    if request.method == "POST":
        form = AccountSettingsForm(request.POST)
        if form.is_valid():
            full_name = form.cleaned_data["full_name"].strip()
            request.user.display_name = full_name
            parts = full_name.split(None, 1)
            request.user.first_name = parts[0][:150] if parts else ""
            request.user.last_name = parts[1][:150] if len(parts) > 1 else ""
            request.user.save(update_fields=["display_name", "first_name", "last_name"])
            record_audit_event(
                actor=request.user,
                action="account.profile_updated",
                target_type="user",
                target_id=str(request.user.pk),
                request=request,
            )
            messages.success(request, "Account profile updated.")
            return redirect("accounts:settings")
    else:
        form = AccountSettingsForm(initial={"full_name": request.user.display_name})

    email_verified = request.user.emailaddress_set.filter(verified=True).exists()
    return render(
        request,
        "account/settings.html",
        {
            "form": form,
            "email_verified": email_verified,
            "google_oauth_configured": getattr(settings, "GOOGLE_OAUTH_CONFIGURED", False),
        },
    )
