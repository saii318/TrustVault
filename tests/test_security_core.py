"""Phase 2+ core security tests (SQLite test profile)."""
import io
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.audit.services import verify_audit_chain
from apps.documents.models import AccessGrant, Document
from apps.documents.services import create_access_grant, revoke_access_grant


def _make_pdf_bytes():
    # Minimal valid one-page PDF.
    return b"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 300 144] /Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >> endobj
4 0 obj << /Length 44 >> stream
BT /F1 18 Tf 20 80 Td (TrustVault Test) Tj ET
endstream endobj
5 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj
xref
0 6
0000000000 65535 f 
0000000010 00000 n 
0000000062 00000 n 
0000000119 00000 n 
0000000241 00000 n 
0000000336 00000 n 
trailer << /Root 1 0 R /Size 6 >>
startxref
406
%%EOF
"""


@pytest.mark.django_db
def test_owner_can_upload_document_and_hash_is_recorded():
    User = get_user_model()
    owner = User.objects.create_user(email="owner@example.com", password="StrongPassword!123")
    client = Client()
    client.force_login(owner)
    pdf = SimpleUploadedFile("secret.pdf", _make_pdf_bytes(), content_type="application/pdf")
    resp = client.post(reverse("documents:vault"), {"title": "Secret", "classification": "confidential", "file": pdf})
    assert resp.status_code == 302
    doc = Document.objects.get(title="Secret")
    assert doc.owner_id == owner.id
    assert len(doc.sha256_hash) == 64
    assert AuditEvent.objects.filter(action="document.uploaded", target_id=str(doc.id)).exists()


@pytest.mark.django_db
def test_access_grant_required_and_revocation_is_immediate():
    User = get_user_model()
    owner = User.objects.create_user(email="owner2@example.com", password="StrongPassword!123")
    other = User.objects.create_user(email="other@example.com", password="StrongPassword!123")
    doc = Document.objects.create(
        owner=owner,
        title="Doc",
        classification="confidential",
        original_filename="a.pdf",
        file=SimpleUploadedFile("a.pdf", _make_pdf_bytes(), content_type="application/pdf"),
        mime_type="application/pdf",
        size_bytes=10,
        sha256_hash="a" * 64,
        page_count=1,
    )

    client = Client()
    client.force_login(other)
    denied = client.get(reverse("documents:detail", args=[doc.pk]))
    assert denied.status_code == 403

    # owner grants
    owner_client = Client()
    owner_client.force_login(owner)
    resp = owner_client.post(reverse("documents:grant_create", args=[doc.pk]), {"grantee_email": "other@example.com"})
    assert resp.status_code == 302
    grant = AccessGrant.objects.get(document=doc, grantee_email="other@example.com")
    assert grant.is_effective

    allowed = client.get(reverse("documents:detail", args=[doc.pk]))
    assert allowed.status_code == 200

    revoke = owner_client.post(reverse("documents:grant_revoke", args=[doc.pk, grant.pk]), {"reason": "test"})
    assert revoke.status_code == 302
    grant.refresh_from_db()
    assert grant.revoked_at is not None

    denied_again = client.get(reverse("documents:detail", args=[doc.pk]))
    assert denied_again.status_code == 403


@pytest.mark.django_db
def test_audit_hash_chain_verifies():
    User = get_user_model()
    owner = User.objects.create_user(email="owner3@example.com", password="StrongPassword!123")
    client = Client()
    client.force_login(owner)
    pdf = SimpleUploadedFile("chain.pdf", _make_pdf_bytes(), content_type="application/pdf")
    client.post(reverse("documents:vault"), {"title": "Chain", "classification": "confidential", "file": pdf})
    ok, errors = verify_audit_chain()
    assert ok is True
    assert errors == []
    assert AuditEvent.objects.count() >= 1
