"""Phase 4 security tests covering G1-G5, sharing, watermarked PDF/PNG/JPEG rendering, and revocation."""
import io
from datetime import timedelta

import pytest
from allauth.account.models import EmailAddress
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from PIL import Image

from apps.audit.models import AuditEvent
from apps.documents.forms import AccessGrantForm
from apps.documents.models import AccessGrant
from apps.documents.services import create_access_grant, create_document, revoke_access_grant


def _pdf_bytes() -> bytes:
    import pymupdf

    doc = pymupdf.open()
    doc.new_page().insert_text((72, 72), "Phase 4 Confidential")
    return doc.tobytes()


def _img_bytes(fmt: str) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (80, 80), color=(30, 64, 175)).save(buf, format=fmt)
    return buf.getvalue()


@pytest.mark.django_db
def test_sharing_rejects_self_unregistered_unverified_and_supports_presets(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="p4_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=owner, email=owner.email, verified=True, primary=True)
    verified_user = User.objects.create_user(email="p4_verified@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=verified_user, email=verified_user.email, verified=True, primary=True)
    unverified_user = User.objects.create_user(email="p4_unverified@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=unverified_user, email=unverified_user.email, verified=False, primary=True)

    doc = create_document(
        request=None,
        owner=owner,
        title="Board Pack",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("pack.pdf", _pdf_bytes(), content_type="application/pdf"),
    )

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    # Self-share blocked
    with pytest.raises(ValidationError):
        create_access_grant(request=Req(owner), document=doc, grantee_email=owner.email)

    # Unregistered and unverified recipients both produce the same generic message (anti-enumeration)
    with pytest.raises(ValidationError) as exc_unreg:
        create_access_grant(request=Req(owner), document=doc, grantee_email="nobody@trustvault.io")
    with pytest.raises(ValidationError) as exc_unver:
        create_access_grant(request=Req(owner), document=doc, grantee_email=unverified_user.email)
    assert str(exc_unreg.value) == str(exc_unver.value)

    # Preset expiration options resolve to future timezone-aware timestamps
    for preset in ("1h", "24h", "7d"):
        form = AccessGrantForm({"grantee_email": verified_user.email, "permission": "view_only", "expiry_preset": preset})
        assert form.is_valid(), form.errors
        assert form.cleaned_data["expires_at"] > timezone.now()


@pytest.mark.django_db
def test_watermarked_viewer_supports_pdf_png_jpeg_and_blocks_original_bytes(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="wm_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="wm_viewer@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=owner, email=owner.email, verified=True, primary=True)
    EmailAddress.objects.create(user=viewer, email=viewer.email, verified=True, primary=True)

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    png_raw = _img_bytes("PNG")
    jpg_raw = _img_bytes("JPEG")
    pdf_doc = create_document(request=None, owner=owner, title="PDF", classification="confidential", uploaded_file=SimpleUploadedFile("a.pdf", _pdf_bytes(), content_type="application/pdf"))
    png_doc = create_document(request=None, owner=owner, title="PNG", classification="confidential", uploaded_file=SimpleUploadedFile("b.png", png_raw, content_type="image/png"))
    jpg_doc = create_document(request=None, owner=owner, title="JPG", classification="confidential", uploaded_file=SimpleUploadedFile("c.jpg", jpg_raw, content_type="image/jpeg"))

    for d in (pdf_doc, png_doc, jpg_doc):
        create_access_grant(request=Req(owner), document=d, grantee_email=viewer.email, permission=AccessGrant.Permission.VIEW_ONLY)

    client = Client()
    client.force_login(viewer)

    for d, raw_bytes in ((pdf_doc, b""), (png_doc, png_raw), (jpg_doc, jpg_raw)):
        page_resp = client.get(reverse("documents:page", args=[d.pk, 1]))
        assert page_resp.status_code == 200
        assert page_resp["Content-Type"] == "image/png"
        assert page_resp["X-Content-Type-Options"] == "nosniff"
        assert "no-store" in page_resp["Cache-Control"]
        if raw_bytes:
            assert page_resp.content != raw_bytes  # Watermarked PNG, never raw uploaded bytes

        # View-only user blocked on GET, HEAD, and Range download requests
        assert client.get(reverse("documents:download", args=[d.pk])).status_code == 403
        assert client.head(reverse("documents:download", args=[d.pk])).status_code in (403, 405)
        assert client.get(reverse("documents:download", args=[d.pk]), HTTP_RANGE="bytes=0-10").status_code == 403


@pytest.mark.django_db
def test_immediate_and_idempotent_revocation_blocks_viewer_and_pages(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="rev_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="rev_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(request=None, owner=owner, title="Revoke Test", classification="confidential", uploaded_file=SimpleUploadedFile("r.pdf", _pdf_bytes(), content_type="application/pdf"))

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    grant = create_access_grant(request=Req(owner), document=doc, grantee_email=viewer.email, permission=AccessGrant.Permission.VIEW_ONLY)

    client = Client()
    client.force_login(viewer)
    assert client.get(reverse("documents:detail", args=[doc.pk])).status_code == 200
    assert client.get(reverse("documents:page", args=[doc.pk, 1])).status_code == 200

    # Owner revokes via POST; repeated revocation is idempotent (exactly 1 grant.revoked audit event)
    owner_client = Client()
    owner_client.force_login(owner)
    assert owner_client.post(reverse("documents:grant_revoke", args=[doc.pk, grant.pk])).status_code == 302
    assert owner_client.post(reverse("documents:grant_revoke", args=[doc.pk, grant.pk])).status_code == 302
    assert AuditEvent.objects.filter(action="grant.revoked", target_id=str(grant.id)).count() == 1

    # Previously working detail & page URLs are immediately blocked
    assert client.get(reverse("documents:detail", args=[doc.pk])).status_code == 403
    assert client.get(reverse("documents:page", args=[doc.pk, 1])).status_code == 403


@pytest.mark.django_db
def test_expired_grant_denied_and_excluded_from_shared_with_me(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="exp_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    recipient = User.objects.create_user(email="exp_rec@trustvault.io", password="ZeroTrust#Pass2026!")

    doc_exp = create_document(request=None, owner=owner, title="Expired Doc", classification="confidential", uploaded_file=SimpleUploadedFile("exp.pdf", _pdf_bytes(), content_type="application/pdf"))
    doc_rev = create_document(request=None, owner=owner, title="Revoked Doc", classification="confidential", uploaded_file=SimpleUploadedFile("rev.pdf", _pdf_bytes(), content_type="application/pdf"))

    AccessGrant.objects.create(
        document=doc_exp,
        granted_by=owner,
        grantee_email=recipient.email,
        grantee_user=recipient,
        permission=AccessGrant.Permission.DOWNLOAD,
        expires_at=timezone.now() - timedelta(minutes=5),
    )
    AccessGrant.objects.create(
        document=doc_rev,
        granted_by=owner,
        grantee_email=recipient.email,
        grantee_user=recipient,
        permission=AccessGrant.Permission.VIEW_ONLY,
        revoked_at=timezone.now() - timedelta(minutes=1),
        revoked_by=owner,
    )

    client = Client()
    client.force_login(recipient)
    assert client.get(reverse("documents:detail", args=[doc_exp.pk])).status_code == 403
    assert client.get(reverse("documents:page", args=[doc_exp.pk, 1])).status_code == 403
    assert client.get(reverse("documents:download", args=[doc_exp.pk])).status_code == 403

    vault_html = client.get(reverse("documents:vault")).content.decode("utf-8")
    assert "Expired Doc" not in vault_html
    assert "Revoked Doc" not in vault_html


@pytest.mark.django_db
def test_recipient_denied_management_posts_and_audit_rollback(tmp_path, settings, monkeypatch):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="mgmt_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    recipient = User.objects.create_user(email="mgmt_rec@trustvault.io", password="ZeroTrust#Pass2026!")
    third = User.objects.create_user(email="mgmt_third@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(request=None, owner=owner, title="Managed", classification="confidential", uploaded_file=SimpleUploadedFile("m.pdf", _pdf_bytes(), content_type="application/pdf"))

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    grant = create_access_grant(request=Req(owner), document=doc, grantee_email=recipient.email, permission=AccessGrant.Permission.DOWNLOAD)

    # Download recipient is still denied all management POST operations
    client = Client()
    client.force_login(recipient)
    assert client.post(reverse("documents:grant_create", args=[doc.pk]), {"grantee_email": third.email}).status_code == 403
    assert client.post(reverse("documents:grant_revoke", args=[doc.pk, grant.pk])).status_code == 403
    assert client.post(reverse("documents:delete", args=[doc.pk])).status_code == 403

    # Grant creation & revocation roll back atomically if audit insertion fails
    from apps.documents import services as doc_services

    def _fail_audit(*args, **kwargs):
        raise RuntimeError("Simulated audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _fail_audit)
    with pytest.raises(RuntimeError):
        create_access_grant(request=Req(owner), document=doc, grantee_email=third.email)
    assert not AccessGrant.objects.filter(document=doc, grantee_email=third.email).exists()

    with pytest.raises(RuntimeError):
        revoke_access_grant(request=Req(owner), grant=grant)
    grant.refresh_from_db()
    assert grant.revoked_at is None


@pytest.mark.django_db
def test_sidebar_active_navigation_single_active_item(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    owner = get_user_model().objects.create_user(email="nav@trustvault.io", password="ZeroTrust#Pass2026!")
    doc = create_document(request=None, owner=owner, title="Nav Doc", classification="confidential", uploaded_file=SimpleUploadedFile("n.pdf", _pdf_bytes(), content_type="application/pdf"))

    client = Client()
    client.force_login(owner)

    for url, expected_label in [
        (reverse("core:home"), "Dashboard"),
        (reverse("documents:vault"), "Confidential Vault"),
        (reverse("documents:detail", args=[doc.pk]), "Confidential Vault"),
        (reverse("core:threat_monitor"), "Threat Monitor"),
        (reverse("core:access_map"), "Live Access Map"),
    ]:
        html = client.get(url).content.decode("utf-8")
        assert html.count('aria-current="page"') == 1
        assert f'aria-current="page"' in html
        assert expected_label in html
