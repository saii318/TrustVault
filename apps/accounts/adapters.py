"""Allauth adapters enforcing TrustVault authentication security invariants."""
from allauth.account.adapter import DefaultAccountAdapter
from allauth.socialaccount.adapter import DefaultSocialAccountAdapter


class TrustVaultAccountAdapter(DefaultAccountAdapter):
    """Standard account adapter for email/password authentication."""

    def is_open_for_signup(self, request) -> bool:
        return True


class TrustVaultSocialAccountAdapter(DefaultSocialAccountAdapter):
    """Social account adapter ensuring OAuth logins never escalate privileges."""

    def save_user(self, request, sociallogin, form=None):
        user = super().save_user(request, sociallogin, form=form)
        # Never grant admin/staff privileges via Google or any external OAuth provider.
        if user.is_staff or user.is_superuser:
            user.is_staff = False
            user.is_superuser = False
            user.save(update_fields=["is_staff", "is_superuser"])
        return user
