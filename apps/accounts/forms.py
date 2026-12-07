"""Account forms for TrustVault."""
from django import forms


class TrustVaultSignupForm(forms.Form):
    """Collects full name during Allauth email registration."""

    full_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full name",
        widget=forms.TextInput(
            attrs={
                "autocomplete": "name",
                "placeholder": "Jane Doe",
            }
        ),
    )

    def signup(self, request, user):
        """Persist full name onto the custom User model."""
        full_name = (self.cleaned_data.get("full_name") or "").strip()
        user.display_name = full_name
        parts = full_name.split(None, 1)
        user.first_name = parts[0][:150] if parts else ""
        user.last_name = parts[1][:150] if len(parts) > 1 else ""
        user.save(update_fields=["display_name", "first_name", "last_name"])


class AccountSettingsForm(forms.Form):
    """Allow authenticated users to update their display name."""

    full_name = forms.CharField(
        max_length=150,
        required=True,
        label="Full name",
    )
