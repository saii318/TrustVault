"""Phase 3 security tests: private storage, upload validation, authorization, download, deletion, and dashboard."""
import io
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.exceptions import ValidationError
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone
from PIL import Image

from apps.audit.models import AuditEvent
from apps.documents.models import AccessGrant, Document
from apps.documents.services import create_access_grant, create_document, revoke_access_grant


def _valid_pdf_bytes() -> bytes:
    import pymupdf

    doc = pymupdf.open()
    page = doc.new_page()
    page.insert_text((72, 72), "TrustVault Confidential")
    return doc.tobytes()


def _valid_image_bytes(fmt: str) -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (64, 64), color=(16, 185, 129)).save(buf, format=fmt)
    return buf.getvalue()


@pytest.mark.django_db
def test_upload_supports_pdf_png_jpeg_and_assigns_randomized_storage_key(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    user = get_user_model().objects.create_user(email="uploader@trustvault.io", password="ZeroTrust#Pass2026!")

    for fname, data, expected_mime in [
        ("briefing.pdf", _valid_pdf_bytes(), "application/pdf"),
        ("diagram.png", _valid_image_bytes("PNG"), "image/png"),
        ("scan.jpg", _valid_image_bytes("JPEG"), "image/jpeg"),
    ]:
        uploaded = SimpleUploadedFile(fname, data, content_type="application/octet-stream")  # client MIME ignored
        doc = create_document(
            request=None,
            owner=user,
            title=fname,
            classification="confidential",
            uploaded_file=uploaded,
        )
        assert doc.mime_type == expected_mime
        assert doc.storage_key.startswith("documents/")
        assert fname not in doc.storage_key
        assert len(doc.sha256_hash) == 64
        assert doc.last_verified_at is None
        assert AuditEvent.objects.filter(action="document.uploaded", target_id=str(doc.id)).count() == 1


@pytest.mark.django_db
def test_upload_rejects_disguised_html_svg_exe_empty_and_traversal(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    user = get_user_model().objects.create_user(email="sec@trustvault.io", password="ZeroTrust#Pass2026!")

    from apps.documents.services import _sanitize_display_filename

    with pytest.raises(ValidationError):
        _sanitize_display_filename("../../etc/passwd.pdf")

    bad_inputs = [
        ("evil.pdf", b"<script>alert(1)</script>"),
        ("vector.svg", b"<svg xmlns='http://www.w3.org/2000/svg'></svg>"),
        ("payload.exe", b"MZ\x90\x00\x03\x00\x00\x00"),
        ("empty.pdf", b""),
    ]
    for fname, content in bad_inputs:
        with pytest.raises(ValidationError):
            create_document(
                request=None,
                owner=user,
                title="Rejected",
                classification="confidential",
                uploaded_file=SimpleUploadedFile(fname, content, content_type="application/pdf"),
            )

    assert Document.objects.count() == 0
    assert AuditEvent.objects.filter(action="document.upload_rejected", outcome="denied").count() == len(bad_inputs)


@pytest.mark.django_db
def test_download_authorization_view_only_blocked_and_download_grant_allowed(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="owner_dl@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="viewer_dl@trustvault.io", password="ZeroTrust#Pass2026!")
    downloader = User.objects.create_user(email="dl_grantee@trustvault.io", password="ZeroTrust#Pass2026!")
    outsider = User.objects.create_user(email="outsider_dl@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(
        request=None,
        owner=owner,
        title="Contract",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("contract.pdf", _valid_pdf_bytes(), content_type="application/pdf"),
    )

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    create_access_grant(request=Req(owner), document=doc, grantee_email=viewer.email, permission=AccessGrant.Permission.VIEW_ONLY)
    dl_grant = create_access_grant(request=Req(owner), document=doc, grantee_email=downloader.email, permission=AccessGrant.Permission.DOWNLOAD)

    client = Client()
    # View-only user can view detail/preview, but CANNOT download original
    client.force_login(viewer)
    assert client.get(reverse("documents:detail", args=[doc.pk])).status_code == 200
    assert client.get(reverse("documents:download", args=[doc.pk])).status_code == 403

    # Outsider gets 403 on detail and download
    client.force_login(outsider)
    assert client.get(reverse("documents:detail", args=[doc.pk])).status_code == 403
    assert client.get(reverse("documents:download", args=[doc.pk])).status_code == 403

    # Download grantee can download with safe headers
    client.force_login(downloader)
    dl_resp = client.get(reverse("documents:download", args=[doc.pk]))
    assert dl_resp.status_code == 200
    assert dl_resp["X-Content-Type-Options"] == "nosniff"
    assert "no-store" in dl_resp["Cache-Control"]
    assert "attachment;" in dl_resp["Content-Disposition"]
    assert AuditEvent.objects.filter(actor=downloader, action="document.download_initiated", target_id=str(doc.id)).count() == 1

    # Revoking download grant immediately blocks download
    revoke_access_grant(request=Req(owner), grant=dl_grant)
    assert client.get(reverse("documents:download", args=[doc.pk])).status_code == 403


@pytest.mark.django_db
def test_integrity_verification_and_tamper_blocks_download(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    owner = get_user_model().objects.create_user(email="int@trustvault.io", password="ZeroTrust#Pass2026!")
    doc = create_document(
        request=None,
        owner=owner,
        title="Audit Spec",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("spec.pdf", _valid_pdf_bytes(), content_type="application/pdf"),
    )
    client = Client()
    client.force_login(owner)

    # Verify integrity passes
    resp = client.post(reverse("documents:verify", args=[doc.pk]))
    assert resp.status_code == 302
    doc.refresh_from_db()
    assert doc.last_integrity_ok is True
    assert doc.last_verified_at is not None
    assert AuditEvent.objects.filter(action="document.integrity_verified", target_id=str(doc.id)).count() == 1

    # Simulate storage tampering
    with doc.file.open("wb") as fh:
        fh.write(b"TAMPERED")

    # Download is blocked and integrity_failed is logged
    dl_resp = client.get(reverse("documents:download", args=[doc.pk]))
    assert dl_resp.status_code == 302
    doc.refresh_from_db()
    assert doc.last_integrity_ok is False
    assert AuditEvent.objects.filter(action="document.integrity_failed", target_id=str(doc.id)).count() == 1


@pytest.mark.django_db
def test_document_deletion_revokes_grants_preserves_audit_and_blocks_urls(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="del_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    viewer = User.objects.create_user(email="del_viewer@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(
        request=None,
        owner=owner,
        title="Ephemeral",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("eph.pdf", _valid_pdf_bytes(), content_type="application/pdf"),
    )

    class Req:
        def __init__(self, u):
            self.user = u
            self.META = {"REMOTE_ADDR": "127.0.0.1"}

    grant = create_access_grant(request=Req(owner), document=doc, grantee_email=viewer.email)

    client = Client()
    # Non-owner cannot delete
    client.force_login(viewer)
    assert client.post(reverse("documents:delete", args=[doc.pk])).status_code == 403

    # Owner GET renders confirmation without deleting; POST deletes
    client.force_login(owner)
    assert client.get(reverse("documents:delete", args=[doc.pk])).status_code == 200
    doc.refresh_from_db()
    assert doc.is_deleted is False

    del_resp = client.post(reverse("documents:delete", args=[doc.pk]))
    assert del_resp.status_code == 302
    doc.refresh_from_db()
    grant.refresh_from_db()
    assert doc.is_deleted is True
    assert grant.revoked_at is not None
    assert AuditEvent.objects.filter(action="document.deleted", target_id=str(doc.id)).count() == 1
    assert AuditEvent.objects.filter(target_id=str(doc.id)).count() >= 2

    # Subsequent access to previously known URLs returns 404
    assert client.get(reverse("documents:detail", args=[doc.pk])).status_code == 404
    assert client.get(reverse("documents:download", args=[doc.pk])).status_code == 404


@pytest.mark.django_db
def test_vault_search_filter_and_dashboard_scoping(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    alice = User.objects.create_user(email="alice_dash@trustvault.io", password="ZeroTrust#Pass2026!")
    bob = User.objects.create_user(email="bob_dash@trustvault.io", password="ZeroTrust#Pass2026!")

    create_document(request=None, owner=alice, title="Alpha Report", classification="confidential", uploaded_file=SimpleUploadedFile("alpha.pdf", _valid_pdf_bytes(), content_type="application/pdf"))
    create_document(request=None, owner=bob, title="Bob Secret", classification="confidential", uploaded_file=SimpleUploadedFile("bob.png", _valid_image_bytes("PNG"), content_type="image/png"))

    client = Client()
    client.force_login(alice)
    vault_resp = client.get(reverse("documents:vault"), {"q": "Alpha", "type": "pdf", "sort": "title"})
    assert vault_resp.status_code == 200
    html = vault_resp.content.decode("utf-8")
    assert "Alpha Report" in html
    assert "Bob Secret" not in html

    dash_resp = client.get(reverse("core:home"))
    assert dash_resp.status_code == 200
    dash_html = dash_resp.content.decode("utf-8")
    assert "Alpha Report" in dash_html
    assert "Bob Secret" not in dash_html


@pytest.mark.django_db
def test_private_storage_blocks_url_and_cleans_orphan_on_db_failure(tmp_path, settings, monkeypatch):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    user = get_user_model().objects.create_user(email="orphan@trustvault.io", password="ZeroTrust#Pass2026!")
    doc = create_document(
        request=None,
        owner=user,
        title="Private Only",
        classification="confidential",
        uploaded_file=SimpleUploadedFile("priv.pdf", _valid_pdf_bytes(), content_type="application/pdf"),
    )
    with pytest.raises(PermissionError):
        _ = doc.file.url

    # Simulate failure after file save inside transaction; verify no orphaned file remains
    from apps.documents import services as doc_services

    def _boom(*args, **kwargs):
        raise RuntimeError("Simulated audit failure")

    monkeypatch.setattr(doc_services, "record_audit_event", _boom)
    before_files = list(tmp_path.rglob("*.pdf"))
    with pytest.raises(RuntimeError):
        create_document(
            request=None,
            owner=user,
            title="Rollback",
            classification="confidential",
            uploaded_file=SimpleUploadedFile("rollback.pdf", _valid_pdf_bytes(), content_type="application/pdf"),
        )
    after_files = list(tmp_path.rglob("*.pdf"))
    assert len(after_files) == len(before_files)
