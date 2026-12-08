"""Forms for document vault and secure sharing."""
from datetime import timedelta

from django import forms
from django.conf import settings
from django.utils import timezone

from apps.documents.models import AccessGrant, Document


_DARK_INPUT_CLASS = (
    "w-full rounded-lg bg-[#111827] border border-[#334155] px-3.5 py-2 text-sm "
    "text-[#F8FAFC] placeholder-[#94A3B8] focus:outline-none focus:border-[#50E3B5]"
)
_DARK_SELECT_CLASS = (
    "w-full rounded-lg bg-[#111827] border border-[#334155] px-3 py-2 text-sm "
    "text-[#F8FAFC] focus:outline-none focus:border-[#50E3B5]"
)


class DocumentUploadForm(forms.ModelForm):
    class Meta:
        model = Document
        fields = ["title", "description", "classification", "file"]
        widgets = {
            "title": forms.TextInput(attrs={"class": _DARK_INPUT_CLASS, "placeholder": "Confidential Board Briefing"}),
            "description": forms.Textarea(attrs={"class": _DARK_INPUT_CLASS, "rows": 2, "placeholder": "Optional security context or summary"}),
            "classification": forms.Select(attrs={"class": _DARK_SELECT_CLASS}),
            "file": forms.ClearableFileInput(attrs={"accept": ".pdf,.png,.jpg,.jpeg,application/pdf,image/png,image/jpeg"}),
        }

    def clean_file(self):
        f = self.cleaned_data.get("file")
        if not f:
            return f
        max_bytes = getattr(settings, "MAX_DOCUMENT_UPLOAD_BYTES", 20 * 1024 * 1024)
        size = getattr(f, "size", 0) or 0
        if size <= 0:
            raise forms.ValidationError("Uploaded file cannot be empty.")
        if size > max_bytes:
            raise forms.ValidationError(f"Maximum file size is {max_bytes // (1024 * 1024)} MB.")
        return f


class AccessGrantForm(forms.ModelForm):
    EXPIRY_CHOICES = [
        ("never", "Until manually revoked"),
        ("1h", "1 hour"),
        ("24h", "24 hours"),
        ("7d", "7 days"),
        ("custom", "Custom UTC date/time"),
    ]

    permission = forms.ChoiceField(
        choices=AccessGrant.Permission.choices,
        required=False,
        initial=AccessGrant.Permission.VIEW_ONLY,
        widget=forms.Select(attrs={"class": _DARK_SELECT_CLASS}),
    )
    expiry_preset = forms.ChoiceField(
        choices=EXPIRY_CHOICES,
        required=False,
        initial="never",
        label="Expiration",
        widget=forms.Select(attrs={"class": _DARK_SELECT_CLASS, "x-model": "preset"}),
    )
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local", "class": _DARK_INPUT_CLASS}),
        help_text="Used when Custom expiration is selected.",
    )

    class Meta:
        model = AccessGrant
        fields = ["grantee_email", "permission", "expires_at"]
        widgets = {
            "grantee_email": forms.EmailInput(attrs={"class": _DARK_INPUT_CLASS, "placeholder": "recipient@example.com"}),
            "permission": forms.Select(attrs={"class": _DARK_SELECT_CLASS}),
        }

    def clean_grantee_email(self):
        return (self.cleaned_data.get("grantee_email") or "").strip().lower()

    def clean_permission(self):
        perm = self.cleaned_data.get("permission") or AccessGrant.Permission.VIEW_ONLY
        if perm not in AccessGrant.Permission.values:
            raise forms.ValidationError("Invalid permission level.")
        return perm

    def clean(self):
        cleaned = super().clean()
        preset = cleaned.get("expiry_preset") or "never"
        custom_dt = cleaned.get("expires_at")
        now = timezone.now()

        if preset == "1h":
            cleaned["expires_at"] = now + timedelta(hours=1)
        elif preset == "24h":
            cleaned["expires_at"] = now + timedelta(hours=24)
        elif preset == "7d":
            cleaned["expires_at"] = now + timedelta(days=7)
        elif preset == "custom":
            if not custom_dt:
                self.add_error("expires_at", "Provide a future expiration date/time for custom expiry.")
            elif timezone.is_naive(custom_dt):
                cleaned["expires_at"] = timezone.make_aware(custom_dt, timezone.get_current_timezone())
        elif custom_dt:
            if timezone.is_naive(custom_dt):
                cleaned["expires_at"] = timezone.make_aware(custom_dt, timezone.get_current_timezone())
        else:
            cleaned["expires_at"] = None

        final_dt = cleaned.get("expires_at")
        if final_dt is not None and final_dt <= now:
            self.add_error("expires_at", "Expiration must be in the future.")
        return cleaned
