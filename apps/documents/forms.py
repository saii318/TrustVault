"""Forms for document vault."""
from django import forms
from django.conf import settings

from apps.documents.models import AccessGrant, Document


class DocumentUploadForm(forms.ModelForm):
    class Meta:
        model = Document
        fields = ["title", "description", "classification", "file"]
        widgets = {
            "title": forms.TextInput(attrs={"placeholder": "Confidential Board Briefing"}),
            "description": forms.Textarea(attrs={"rows": 2, "placeholder": "Optional security context or summary"}),
            "classification": forms.Select(),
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
    permission = forms.ChoiceField(
        choices=AccessGrant.Permission.choices,
        required=False,
        initial=AccessGrant.Permission.VIEW_ONLY,
    )
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local"}),
        help_text="Optional. Leave blank for no expiry.",
    )

    class Meta:
        model = AccessGrant
        fields = ["grantee_email", "permission", "expires_at"]
        widgets = {
            "grantee_email": forms.EmailInput(attrs={"placeholder": "recipient@example.com"}),
            "permission": forms.Select(),
        }

    def clean_grantee_email(self):
        return (self.cleaned_data.get("grantee_email") or "").strip().lower()

    def clean_permission(self):
        return self.cleaned_data.get("permission") or AccessGrant.Permission.VIEW_ONLY
