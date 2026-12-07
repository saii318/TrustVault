# TrustVault Architecture

## Overview

TrustVault is a single-domain Django 5.2 LTS application designed around zero-trust confidential document sharing.

## Module Responsibilities

- `config/`: Split environment settings (`base.py`, `dev.py`, `prod.py`, `test.py`), root URL routing, WSGI/ASGI entrypoints.
- `apps/accounts/`: Custom `User` model (`UUIDField` PK, normalized unique `email`, Argon2 password hashing) and Django Allauth adapters (`TrustVaultAccountAdapter`, `TrustVaultSocialAccountAdapter`) preventing privilege escalation and unsafe email auto-linking.
- `apps/core/`: Baseline HTTP security headers middleware (`SecurityHeadersMiddleware`), fail-closed authorization policy contracts (`apps/core/policies.py`), and workspace shell views.
- `apps/documents/` *(Phase 2+)*: Private document storage outside public media/static roots (`PRIVATE_STORAGE_ROOT` / private S3), SHA-256 integrity hashing, server-rendered watermarked previews (PyMuPDF + Pillow), immediate revocation, and Document Security Passport.
- `apps/audit/` *(Phase 2+)*: Append-only, hash-chained Trust Ledger backed by PostgreSQL immutability triggers, restricted `trustvault_app` table permissions (no `UPDATE`/`DELETE`), and Security Threat Monitor.

## Security Guarantees Mapping (G1–G5)

- **G1 (Server-Side Authorization & Anti-IDOR):** All document/API views will evaluate `AuthorizationPolicy` on the server against authenticated `request.user` and resource UUIDs.
- **G2 (Immediate Revocation):** Access tokens/grants are validated server-side per request; revocation immediately invalidates all subsequent requests.
- **G3 (No Original Download for View-Only):** View-only recipients receive only server-rendered, dynamically watermarked page images; original files remain in private storage.
- **G4 (Owner/Admin-Only Sharing & Deletion):** Sharing, revoking, and deleting require explicit owner or authorized administrator policy pass.
- **G5 (Tamper-Evident Audit Ledger):** Security-relevant actions emit exactly one transactional audit event into a SHA-256 hash-chained, append-only PostgreSQL ledger.
