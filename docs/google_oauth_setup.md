# Google OAuth Setup for TrustVault

TrustVault uses `django-allauth` (`65.23.1`) with PKCE, OAuth `state` validation, `VERIFIED_EMAIL = True`, and `SOCIALACCOUNT_STORE_TOKENS = False`.

## 1. Google Cloud Console Configuration

1. Open [Google Cloud Console](https://console.cloud.google.com/) and select or create a project.
2. Navigate to **APIs & Services -> OAuth consent screen**:
   - Choose **External** (or Internal for Google Workspace).
   - Add scopes: `openid`, `email`, `profile`.
   - Add test users while in Testing mode.
3. Navigate to **APIs & Services -> Credentials -> Create Credentials -> OAuth client ID**:
   - Application type: **Web application**.
   - Authorized JavaScript origins: `http://127.0.0.1:8000` (and `https://your-domain` in production).
   - Authorized redirect URIs:
     - Local development: `http://127.0.0.1:8000/accounts/google/login/callback/`
     - Production: `https://your-domain/accounts/google/login/callback/`
4. Copy the **Client ID** and **Client Secret** into your local `.env` (never commit `.env`):
   ```env
   GOOGLE_CLIENT_ID=<your-client-id>
   GOOGLE_CLIENT_SECRET=<your-client-secret>
   ```

## 2. Security Behavior

- Social login is initiated via CSRF-protected `POST` (`SOCIALACCOUNT_LOGIN_ON_GET = False`).
- Unverified provider emails are rejected in `TrustVaultSocialAccountAdapter.pre_social_login`.
- Automatic email-based account linking is disabled (`SOCIALACCOUNT_EMAIL_AUTHENTICATION = False`, `SOCIALACCOUNT_EMAIL_AUTHENTICATION_AUTO_CONNECT = False`). Existing accounts must be linked explicitly while authenticated via `/accounts/3rdparty/`.
- OAuth logins never grant `is_staff` or `is_superuser`.
