"""Forms for document vault."""
from django import forms

from apps.documents.models import AccessGrant, Document


class DocumentUploadForm(forms.ModelForm):
    class Meta:
        model = Document
        fields = ["title", "classification", "file"]
        widgets = {
            "title": forms.TextInput(attrs={"class": "input", "placeholder": "Document title"}),
            "classification": forms.Select(attrs={"class": "input"}),
            "file": forms.ClearableFileInput(attrs={"class": "input", "accept": "application/pdf"}),
        }

    def clean_file(self):
        f = self.cleaned_data.get("file")
        if not f:
            return f
        content_type = getattr(f, "content_type", "") or ""
        name = (getattr(f, "name", "") or "").lower()
        if content_type != "application/pdf" and not name.endswith(".pdf"):
            raise forms.ValidationError("Only PDF files are supported.")
        if getattr(f, "size", 0) > 15 * 1024 * 1024:
            raise forms.ValidationError("Maximum file size is 15 MB.")
        return f


class AccessGrantForm(forms.ModelForm):
    expires_at = forms.DateTimeField(
        required=False,
        widget=forms.DateTimeInput(attrs={"type": "datetime-local", "class": "input"}),
        help_text="Optional. Leave blank for no expiry.",
    )

    class Meta:
        model = AccessGrant
        fields = ["grantee_email", "expires_at"]
        widgets = {
            "grantee_email": forms.EmailInput(attrs={"class": "input", "placeholder": "recipient@example.com"}),
        }

    def clean_grantee_email(self):
        return (self.cleaned_data.get("grantee_email") or "").strip().lower()
