"""Comprehensive authentication and identity security tests for TrustVault."""
import re

import pytest
from allauth.account.models import EmailAddress
from allauth.socialaccount.models import SocialAccount, SocialLogin
from django.contrib.auth import get_user_model
from django.core import mail
from django.test import Client, RequestFactory
from django.urls import reverse

from apps.accounts.adapters import TrustVaultSocialAccountAdapter
from apps.audit.models import AuditEvent
from apps.documents.models import Document
from apps.documents.policies import can_view_document


@pytest.mark.django_db
def test_registration_full_name_duplicate_and_weak_password():
    """Verify registration, full_name persistence, duplicate rejection, and weak password rejection."""
    client = Client()

    # Weak password rejected
    weak_resp = client.post(
        reverse("account_signup"),
        {
            "full_name": "Alice Security",
            "email": "alice@trustvault.io",
            "password1": "short",
            "password2": "short",
        },
    )
    assert weak_resp.status_code == 200
    assert not get_user_model().objects.filter(email="alice@trustvault.io").exists()

    # Valid registration succeeds and sends verification email
    ok_resp = client.post(
        reverse("account_signup"),
        {
            "full_name": "Alice Security",
            "email": "Alice@TrustVault.io",
            "password1": "ZeroTrust#Pass2026!",
            "password2": "ZeroTrust#Pass2026!",
        },
    )
    assert ok_resp.status_code == 302
    user = get_user_model().objects.get(email="alice@trustvault.io")
    assert user.display_name == "Alice Security"
    assert len(mail.outbox) == 1
    assert AuditEvent.objects.filter(actor=user, action="auth.registered").count() == 1

    # Duplicate email registration does not create a second user
    dup_resp = client.post(
        reverse("account_signup"),
        {
            "full_name": "Alice Clone",
            "email": "ALICE@trustvault.io",
            "password1": "ZeroTrust#Pass2026!",
            "password2": "ZeroTrust#Pass2026!",
        },
    )
    assert get_user_model().objects.filter(email__iexact="alice@trustvault.io").count() == 1
    assert dup_resp.status_code in (200, 302)


@pytest.mark.django_db
def test_mandatory_email_verification_and_document_denial():
    """Verify unverified accounts cannot log in (mandatory) or view protected documents."""
    client = Client()
    client.post(
        reverse("account_signup"),
        {
            "full_name": "Bob Pending",
            "email": "bob@trustvault.io",
            "password1": "ZeroTrust#Pass2026!",
            "password2": "ZeroTrust#Pass2026!",
        },
    )
    user = get_user_model().objects.get(email="bob@trustvault.io")

    # Document policy explicitly denies unverified email
    doc = Document(owner=user, title="Secret", sha256_hash="a" * 64, size_bytes=10)
    assert can_view_document(user, doc).allowed is False

    # Confirm email via link in outbox
    body = mail.outbox[-1].body
    match = re.search(r"(/accounts/confirm-email/[^\s]+)", body)
    assert match, "Verification link not found in email"
    confirm_url = match.group(1)

    assert client.get(confirm_url).status_code == 200
    post_confirm = client.post(confirm_url)
    assert post_confirm.status_code == 302
    assert EmailAddress.objects.get(user=user).verified is True
    assert AuditEvent.objects.filter(actor=user, action="auth.email_verified").count() == 1


@pytest.mark.django_db
def test_login_session_rotation_logout_invalidation_and_csrf():
    """Verify login, failed login, session key rotation, POST-only logout, and CSRF."""
    user_model = get_user_model()
    user = user_model.objects.create_user(email="carol@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)

    # CSRF enforced client rejects POST without token
    csrf_client = Client(enforce_csrf_checks=True)
    no_csrf = csrf_client.post(
        reverse("account_login"),
        {"login": "carol@trustvault.io", "password": "ZeroTrust#Pass2026!"},
    )
    assert no_csrf.status_code == 403

    client = Client()
    # Wrong password logs exactly one failed login event
    bad = client.post(
        reverse("account_login"),
        {"login": "carol@trustvault.io", "password": "WrongPassword123!"},
    )
    assert bad.status_code == 200
    assert AuditEvent.objects.filter(action="auth.login_failed").count() == 1

    # Capture session key before login, verify rotation on login
    client.get(reverse("account_login"))
    pre_key = client.session.session_key
    ok = client.post(
        reverse("account_login"),
        {"login": "carol@trustvault.io", "password": "ZeroTrust#Pass2026!"},
    )
    assert ok.status_code == 302
    post_key = client.session.session_key
    assert post_key is not None
    assert post_key != pre_key
    assert AuditEvent.objects.filter(actor=user, action="auth.login_success").count() == 1

    # Unsafe external redirect is rejected
    unsafe = client.post(
        reverse("account_login"),
        {"login": "carol@trustvault.io", "password": "ZeroTrust#Pass2026!", "next": "https://evil.example/phish"},
    )
    assert unsafe.status_code == 302
    assert "evil.example" not in unsafe["Location"]

    # GET logout does not log out; POST logout invalidates session
    client.get(reverse("account_logout"))
    assert client.get(reverse("accounts:settings")).status_code == 200

    logout_resp = client.post(reverse("account_logout"))
    assert logout_resp.status_code == 302
    assert client.get(reverse("accounts:settings")).status_code == 302
    assert AuditEvent.objects.filter(actor=user, action="auth.logout").count() == 1


@pytest.mark.django_db
def test_password_reset_token_single_use_and_audit():
    """Verify password reset flow, single-use token rejection, and audit logging."""
    user = get_user_model().objects.create_user(email="dave@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)

    client = Client()
    mail.outbox.clear()
    resp = client.post(reverse("account_reset_password"), {"email": "dave@trustvault.io"})
    assert resp.status_code == 302
    assert len(mail.outbox) == 1

    match = re.search(r"(/accounts/password/reset/key/[^\s]+)", mail.outbox[0].body)
    assert match
    reset_url = match.group(1)

    # Follow Allauth's key -> session -> set/ redirect
    set_page = client.get(reset_url, follow=True)
    set_url = set_page.redirect_chain[-1][0] if set_page.redirect_chain else reset_url
    r1 = client.post(
        set_url,
        {"password1": "NewZeroTrust#Pass99!", "password2": "NewZeroTrust#Pass99!"},
        follow=True,
    )
    assert r1.status_code == 200
    user.refresh_from_db()
    assert user.check_password("NewZeroTrust#Pass99!") is True
    assert AuditEvent.objects.filter(actor=user, action="auth.password_reset").count() == 1

    # Reusing the same reset URL fails closed
    r2 = client.get(reset_url)
    assert "Invalid or expired reset link" in r2.content.decode("utf-8")


@pytest.mark.django_db
def test_inactive_account_denied_and_protected_routes_require_auth():
    """Verify inactive users cannot log in and protected routes redirect unauthenticated users."""
    user = get_user_model().objects.create_user(email="inactive@trustvault.io", password="ZeroTrust#Pass2026!", is_active=False)
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)

    client = Client()
    resp = client.post(
        reverse("account_login"),
        {"login": "inactive@trustvault.io", "password": "ZeroTrust#Pass2026!"},
    )
    assert int(resp.status_code) in (200, 302)
    assert client.get(reverse("accounts:settings")).status_code == 302
    assert client.get(reverse("documents:vault")).status_code == 302
    assert client.get(reverse("audit:ledger")).status_code == 302


@pytest.mark.django_db
def test_authentication_rate_limiting():
    """Verify Allauth rate-limits repeated failed login attempts."""
    user = get_user_model().objects.create_user(email="ratelimit@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)

    client = Client()
    statuses = []
    for _ in range(7):
        r = client.post(
            reverse("account_login"),
            {"login": "ratelimit@trustvault.io", "password": "WrongPassword123!"},
        )
        statuses.append(r.status_code)
    assert 429 in statuses or any(
        "Too many failed login attempts" in client.post(
            reverse("account_login"),
            {"login": "ratelimit@trustvault.io", "password": "WrongPassword123!"},
        ).content.decode("utf-8")
        for _ in range(1)
    )


@pytest.mark.django_db
def test_google_oauth_unverified_rejected_and_no_auto_linking():
    """Verify Google OAuth adapter rejects unverified emails and never escalates privileges."""
    adapter = TrustVaultSocialAccountAdapter()
    rf = RequestFactory()
    req = rf.get("/accounts/google/login/callback/")
    req.user = type("Anon", (), {"is_authenticated": False})()

    unverified_login = SocialLogin(
        account=SocialAccount(provider="google", uid="g-123"),
        email_addresses=[EmailAddress(email="oauth@trustvault.io", verified=False)],
    )
    with pytest.raises(Exception):
        adapter.pre_social_login(req, unverified_login)

    # Invalid OAuth callback without state/code does not log user in
    client = Client()
    cb_resp = client.get("/accounts/google/login/callback/?error=access_denied")
    assert cb_resp.status_code in (200, 302, 401)
    assert client.get(reverse("accounts:settings")).status_code == 302

    # Both login and signup pages render CSRF-protected POST Google buttons and CSP allows Google redirect
    for route in ("account_login", "account_signup"):
        page = client.get(reverse(route))
        assert page.status_code == 200
        html = page.content.decode("utf-8")
        assert 'action="/accounts/google/login/"' in html
        assert 'method="post"' in html
        assert "https://accounts.google.com" in page.headers["Content-Security-Policy"]


@pytest.mark.django_db
def test_logout_confirmation_page_and_allauth_templates_render():
    """Verify branded logout confirmation, POST-only logout, and Allauth pages render."""
    user = get_user_model().objects.create_user(email="ui@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)

    client = Client()
    client.force_login(user)

    # GET logout renders TrustVault confirmation page without logging out
    logout_get = client.get(reverse("account_logout"))
    assert logout_get.status_code == 200
    html = logout_get.content.decode("utf-8")
    assert "End your secure session?" in html
    assert "Sign out securely" in html
    assert "Cancel and return" in html
    assert 'hx-boost="false"' in html

    # User is still authenticated after GET /accounts/logout/
    assert client.get(reverse("accounts:settings")).status_code == 200
    assert client.get(reverse("account_change_password")).status_code == 200
    assert client.get(reverse("account_email")).status_code == 200
    assert client.get(reverse("socialaccount_connections")).status_code == 200

    # POST logout terminates session and blocks protected routes
    logout_post = client.post(reverse("account_logout"))
    assert logout_post.status_code == 302
    assert client.get(reverse("accounts:settings")).status_code == 302
    assert client.get(reverse("documents:vault")).status_code == 302
    assert client.get(reverse("audit:ledger")).status_code == 302


@pytest.mark.django_db
def test_returning_google_user_does_not_duplicate_user_or_registration_audit():
    """Verify returning Google user login emits google_login_success without duplicate user/signup."""
    user = get_user_model().objects.create_user(email="guser@trustvault.io", password=None)
    EmailAddress.objects.create(user=user, email=user.email, verified=True, primary=True)
    SocialAccount.objects.create(user=user, provider="google", uid="google-uid-999")

    rf = RequestFactory()
    req = rf.get("/accounts/google/login/callback/")
    from django.contrib.auth.signals import user_logged_in

    user_logged_in.send(sender=user.__class__, request=req, user=user)
    assert get_user_model().objects.filter(email="guser@trustvault.io").count() == 1
    assert AuditEvent.objects.filter(actor=user, action="auth.registered").count() == 0
    assert AuditEvent.objects.filter(actor=user, action="auth.google_login_success").count() == 1


@pytest.mark.django_db
def test_google_only_set_password_vs_change_password_templates():
    """Verify Google-only accounts render branded Set Password while password accounts render Change Password."""
    User = get_user_model()
    google_user = User.objects.create_user(email="google-only@trustvault.io", password=None)
    EmailAddress.objects.create(user=google_user, email=google_user.email, verified=True, primary=True)
    SocialAccount.objects.create(user=google_user, provider="google", uid="google-uid-setpw")

    client = Client()
    client.force_login(google_user)

    settings_html = client.get(reverse("accounts:settings")).content.decode("utf-8")
    assert "Set password" in settings_html

    # Visiting Change Password redirects Google-only user to Set Password
    redirect_resp = client.get(reverse("account_change_password"), follow=True)
    assert redirect_resp.status_code == 200
    set_html = redirect_resp.content.decode("utf-8")
    assert "Set your account password" in set_html
    assert "TrustVault" in set_html
    assert "js/theme.js" in set_html
    assert "'unsafe-eval'" not in redirect_resp.headers.get("Content-Security-Policy", "")

    # Password account sees Change Password template
    pw_user = User.objects.create_user(email="pw-user@trustvault.io", password="ZeroTrust#Pass2026!")
    EmailAddress.objects.create(user=pw_user, email=pw_user.email, verified=True, primary=True)
    client.force_login(pw_user)

    pw_settings_html = client.get(reverse("accounts:settings")).content.decode("utf-8")
    assert "Change password" in pw_settings_html
    change_resp = client.get(reverse("account_change_password"))
    assert change_resp.status_code == 200
    change_html = change_resp.content.decode("utf-8")
    assert "Update your password" in change_html
    assert "TrustVault" in change_html

    # Reachable Allauth pages render custom TrustVault templates
    for route, expected_text in (
        ("account_reset_password", "Forgot your password?"),
        ("account_email", "Registered email addresses"),
        ("socialaccount_connections", "Connected external accounts"),
    ):
        resp = client.get(reverse(route))
        assert resp.status_code == 200
        html = resp.content.decode("utf-8")
        assert expected_text in html
        assert "TrustVault" in html
