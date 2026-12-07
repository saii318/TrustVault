"""Allauth adapters enforcing TrustVault authentication security invariants."""
from allauth.account.adapter import DefaultAccountAdapter
from allauth.core.exceptions import ImmediateHttpResponse
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter
from django.contrib import messages
from django.shortcuts import redirect


class TrustVaultAccountAdapter(DefaultAccountAdapter):
    """Standard account adapter for email/password authentication."""

    def is_open_for_signup(self, request) -> bool:
        return True

    def respond_user_inactive(self, request, user):
        messages.error(request, "This account is inactive. Contact an administrator.")
        return redirect("account_login")


class TrustVaultSocialAccountAdapter(DefaultSocialAccountAdapter):
    """Social account adapter ensuring OAuth logins never escalate or auto-link privileges."""

    def is_open_for_signup(self, request, sociallogin) -> bool:
        return True

    def pre_social_login(self, request, sociallogin):
        """Require verified provider email and block unsafe automatic account linking."""
        if request and getattr(request, "user", None) and request.user.is_authenticated:
            # Explicit authenticated account linking is allowed via /accounts/3rdparty/.
            return

        verified_emails = [e for e in sociallogin.email_addresses if e.verified and e.email]
        if not verified_emails:
            messages.error(request, "Google sign-in requires a verified email address.")
            raise ImmediateHttpResponse(redirect("account_login"))

    def save_user(self, request, sociallogin, form=None):
        user = super().save_user(request, sociallogin, form=form)
        # Never grant admin/staff privileges via Google or any external OAuth provider.
        if user.is_staff or user.is_superuser:
            user.is_staff = False
            user.is_superuser = False
            user.save(update_fields=["is_staff", "is_superuser"])
        return user
