"""Phase 5 security tests: Emergency Lockdown, Live Access Map, Threat Monitor, Trust Ledger, Passport, and Analytics."""
from datetime import timedelta

import pytest
from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import Client
from django.urls import reverse
from django.utils import timezone

from apps.audit.models import AuditEvent
from apps.audit.services import record_audit_event, verify_audit_chain_detailed
from apps.audit.threats import detect_threat_alerts
from apps.documents.models import AccessGrant
from apps.documents.services import create_access_grant, create_document, revoke_access_grant


def _pdf_bytes() -> bytes:
    import pymupdf

    doc = pymupdf.open()
    doc.new_page().insert_text((72, 72), "Phase 5 Confidential")
    return doc.tobytes()


class _Req:
    def __init__(self, user):
        self.user = user
        self.META = {"REMOTE_ADDR": "127.0.0.1"}


@pytest.mark.django_db
def test_emergency_lockdown_revokes_outgoing_only_is_idempotent_and_rolls_back(tmp_path, settings, monkeypatch):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    alice = User.objects.create_user(email="ld_alice@trustvault.io", password="ZeroTrust#Pass2026!")
    bob = User.objects.create_user(email="ld_bob@trustvault.io", password="ZeroTrust#Pass2026!")
    carol = User.objects.create_user(email="ld_carol@trustvault.io", password="ZeroTrust#Pass2026!")

    alice_doc = create_document(request=None, owner=alice, title="Alice Doc", classification="confidential", uploaded_file=SimpleUploadedFile("a.pdf", _pdf_bytes(), content_type="application/pdf"))
    bob_doc = create_document(request=None, owner=bob, title="Bob Doc", classification="confidential", uploaded_file=SimpleUploadedFile("b.pdf", _pdf_bytes(), content_type="application/pdf"))

    g_out = create_access_grant(request=_Req(alice), document=alice_doc, grantee_email=bob.email, permission=AccessGrant.Permission.DOWNLOAD)
    g_in = create_access_grant(request=_Req(bob), document=bob_doc, grantee_email=alice.email, permission=AccessGrant.Permission.VIEW_ONLY)
    g_other = create_access_grant(request=_Req(bob), document=bob_doc, grantee_email=carol.email, permission=AccessGrant.Permission.VIEW_ONLY)

    alice_client = Client()
    alice_client.force_login(alice)

    # Wrong confirmation does not trigger lockdown
    alice_client.post(reverse("core:emergency_lockdown"), {"confirmation": "WRONG"})
    g_out.refresh_from_db()
    assert g_out.revoked_at is None

    # Valid lockdown revokes Alice's outgoing grant only
    resp = alice_client.post(reverse("core:emergency_lockdown"), {"confirmation": "LOCKDOWN"})
    assert resp.status_code == 302
    g_out.refresh_from_db()
    g_in.refresh_from_db()
    g_other.refresh_from_db()
    assert g_out.revoked_at is not None
    assert g_in.revoked_at is None
    assert g_other.revoked_at is None
    assert AuditEvent.objects.filter(actor=alice, action="security.emergency_lockdown").count() == 1

    # Owner retains access
    assert alice_client.get(reverse("documents:detail", args=[alice_doc.pk])).status_code == 200

    # Bob is immediately denied detail, page, and download URLs
    bob_client = Client()
    bob_client.force_login(bob)
    assert bob_client.get(reverse("documents:detail", args=[alice_doc.pk])).status_code == 403
    assert bob_client.get(reverse("documents:page", args=[alice_doc.pk, 1])).status_code == 403
    assert bob_client.get(reverse("documents:download", args=[alice_doc.pk])).status_code == 403
    assert "Alice Doc" not in bob_client.get(reverse("documents:vault")).content.decode("utf-8")

    # Repeated lockdown is idempotent (no second summary audit event)
    alice_client.post(reverse("core:emergency_lockdown"), {"confirmation": "LOCKDOWN"})
    assert AuditEvent.objects.filter(actor=alice, action="security.emergency_lockdown").count() == 1

    # Rollback if audit insertion fails
    g_new = create_access_grant(request=_Req(alice), document=alice_doc, grantee_email=carol.email)
    from apps.documents import services as doc_services
    monkeypatch.setattr(doc_services, "record_audit_event", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("audit fail")))
    with pytest.raises(RuntimeError):
        doc_services.execute_emergency_lockdown(request=_Req(alice), owner=alice)
    g_new.refresh_from_db()
    assert g_new.revoked_at is None


@pytest.mark.django_db
def test_live_access_map_scoping_and_xss_escaping(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="map_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    rec = User.objects.create_user(email="map_rec@trustvault.io", password="ZeroTrust#Pass2026!")
    other = User.objects.create_user(email="map_other@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(request=None, owner=owner, title="<script>alert(1)</script>Map", classification="confidential", uploaded_file=SimpleUploadedFile("m.pdf", _pdf_bytes(), content_type="application/pdf"))
    create_access_grant(request=_Req(owner), document=doc, grantee_email=rec.email, permission=AccessGrant.Permission.VIEW_ONLY)

    owner_client = Client()
    owner_client.force_login(owner)
    data_resp = owner_client.get(reverse("core:access_map_data"))
    assert data_resp.status_code == 200
    assert "no-store" in data_resp["Cache-Control"]
    assert len(data_resp.json()["grants"]) == 1

    page_html = owner_client.get(reverse("core:access_map")).content.decode("utf-8")
    assert "<script>alert(1)</script>" not in page_html

    # Recipient cannot see owner's private graph data for docs they don't own
    rec_client = Client()
    rec_client.force_login(rec)
    assert rec_client.get(reverse("core:access_map_data")).json()["grants"] == []
    other_client = Client()
    other_client.force_login(other)
    assert other_client.get(reverse("core:access_map_data")).json()["grants"] == []


@pytest.mark.django_db
def test_threat_monitor_thresholds_scoping_and_admin_only_auth_alerts(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="tm_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    outsider = User.objects.create_user(email="tm_out@trustvault.io", password="ZeroTrust#Pass2026!")
    admin = User.objects.create_superuser(email="tm_admin@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(request=None, owner=owner, title="Threat Doc", classification="confidential", uploaded_file=SimpleUploadedFile("t.pdf", _pdf_bytes(), content_type="application/pdf"))

    for _ in range(3):
        record_audit_event(actor=outsider, action="document.download_denied", target_type="document", target_id=str(doc.id), outcome="denied")
    for _ in range(5):
        record_audit_event(actor=None, action="auth.login_failed", target_type="user", target_id="", outcome="denied", metadata={"email": "victim@trustvault.io"})

    owner_alerts = detect_threat_alerts(user=owner)
    assert any(a.category == "Repeated Denied Downloads" and a.severity == "High" for a in owner_alerts)
    assert not any(a.category == "Repeated Authentication Failures" for a in owner_alerts)

    outsider_alerts = detect_threat_alerts(user=outsider)
    assert outsider_alerts == []

    admin_alerts = detect_threat_alerts(user=admin)
    assert any(a.category == "Repeated Authentication Failures" and a.severity == "Medium" for a in admin_alerts)


@pytest.mark.django_db
def test_trust_ledger_verification_detects_tampering_and_gaps():
    ev1 = record_audit_event(action="test.ledger_1", target_type="system", target_id="1")
    ev2 = record_audit_event(action="test.ledger_2", target_type="system", target_id="2")
    res_ok = verify_audit_chain_detailed(limit=None)
    assert res_ok.status == "valid"
    assert res_ok.records_checked >= 2

    # Tamper in SQLite isolated test DB only (never production ledger)
    AuditEvent.objects.filter(id=ev2.id).update(chain_index=99)
    res_gap = verify_audit_chain_detailed(limit=None)
    assert res_gap.status == "invalid"
    assert res_gap.first_error is not None

    AuditEvent.objects.filter(id=ev2.id).update(chain_index=ev1.chain_index + 1, previous_hash="deadbeef")
    res_prev = verify_audit_chain_detailed(limit=None)
    assert res_prev.status == "invalid"


@pytest.mark.django_db
def test_passport_hides_owner_grants_from_recipient_and_download_replay_blocked(tmp_path, settings):
    settings.PRIVATE_STORAGE_ROOT = tmp_path
    User = get_user_model()
    owner = User.objects.create_user(email="pp_owner@trustvault.io", password="ZeroTrust#Pass2026!")
    rec = User.objects.create_user(email="pp_rec@trustvault.io", password="ZeroTrust#Pass2026!")

    doc = create_document(request=None, owner=owner, title="Passport Doc", classification="confidential", uploaded_file=SimpleUploadedFile("p.pdf", _pdf_bytes(), content_type="application/pdf"))
    grant = create_access_grant(request=_Req(owner), document=doc, grantee_email=rec.email, permission=AccessGrant.Permission.DOWNLOAD)

    rec_client = Client()
    rec_client.force_login(rec)
    detail_html = rec_client.get(reverse("documents:detail", args=[doc.pk])).content.decode("utf-8")
    assert "Share Access" not in detail_html
    assert "Recent Document Security Activity" not in detail_html

    dl_url = reverse("documents:download", args=[doc.pk])
    assert rec_client.get(dl_url).status_code == 200

    # Revoke grant and replay exact download URL in same recipient session
    revoke_access_grant(request=_Req(owner), grant=grant)
    assert rec_client.get(dl_url).status_code == 403


@pytest.mark.django_db
def test_public_vs_authenticated_layout_and_navigation():
    """Verify public landing & auth pages hide workspace sidebar and Secure Session badge."""
    client = Client()

    for url in (reverse("core:home"), reverse("account_login"), reverse("account_signup")):
        resp = client.get(url)
        assert resp.status_code == 200
        html = resp.content.decode("utf-8")
        assert 'aria-label="Primary Navigation"' not in html
        assert "Secure Session" not in html

    home_html = client.get(reverse("core:home")).content.decode("utf-8")
    assert "Your Documents. Your Control." in home_html
    assert "Privacy by Design" in home_html
    assert "Security by Architecture" in home_html
    for hidden_href in ("/vault/", "/security/threat-monitor/", "/security/access-map/", "/account/emergency-lockdown/", "/security/ledger/"):
        assert hidden_href not in home_html

    for protected_url in (
        reverse("documents:vault"),
        reverse("core:threat_monitor"),
        reverse("core:access_map"),
        reverse("core:emergency_lockdown"),
        reverse("audit:ledger"),
    ):
        assert client.get(protected_url).status_code == 302

    user = get_user_model().objects.create_user(email="layout@trustvault.io", password="ZeroTrust#Pass2026!")
    client.force_login(user)
    dash_html = client.get(reverse("core:home")).content.decode("utf-8")
    assert 'aria-label="Primary Navigation"' in dash_html
    assert "Secure Session" in dash_html

    logout_resp = client.post(reverse("account_logout"))
    assert logout_resp.status_code == 302
    assert client.get(reverse("core:home")).status_code == 200
    assert "Your Documents. Your Control." in client.get(reverse("core:home")).content.decode("utf-8")


@pytest.mark.django_db
def test_appearance_theme_switcher_and_csp_compliance():
    user = get_user_model().objects.create_user(
        email="theme-tester@example.com",
        password="ZeroTrust#Pass2026!",
    )
    client = Client()

    public_resp = client.get(reverse("core:home"))
    assert public_resp.status_code == 200
    public_html = public_resp.content.decode("utf-8")

    client.force_login(user)
    dash_resp = client.get(reverse("core:home"))
    assert dash_resp.status_code == 200
    dash_html = dash_resp.content.decode("utf-8")

    for html, csp in (
        (public_html, public_resp.headers.get("Content-Security-Policy", "")),
        (dash_html, dash_resp.headers.get("Content-Security-Policy", "")),
    ):
        assert "js/theme.js" in html
        assert 'role="group"' in html
        assert 'aria-label="Appearance mode"' in html
        assert 'aria-label="Light theme"' in html
        assert 'aria-label="Dark theme"' in html
        assert "System default theme" not in html
        assert "choose('system')" not in html
        assert "script-src 'self'" in csp
        assert "'unsafe-eval'" not in csp

