# Security Review - Hormoz SSL

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Reviewer:** Application Security Engineer / PKI Security Engineer  
**Scope:** Authentication, authorization, cryptography, PKI/CA, network security, secrets management, audit logging  
**Status:** Phase 2  -  Security Hardening (DOCUMENTATION COMPLETE)

> This document is the record of the review of 2026-12-02 and keeps its
> findings as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

Hormoz SSL implements a respectable baseline of security controls for a private CA platform: Argon2id password hashing, AES-256-GCM keyring encryption, JWT session management with server-side revocation, MFA (TOTP), rate limiting, and comprehensive security headers. However, several **Critical** gaps exist that would allow an attacker to compromise API keys, bypass authentication, or decrypt stored private keys if the database or keyring secret is exposed.

This review focuses on security-critical subsystems. Every finding includes severity, affected files, technical explanation, exploitation scenario, remediation, and verification method.

---

## 1. Authentication and Authorization

### 1.1 Critical: API Keys Hashed with Unsalted SHA-256

**File:** `backend/internal/auth/auth.go` (lines 166-180)  
**File:** `backend/internal/store/queries.go` (lines 192-220)

**Issue:** API keys are generated with 256 bits of entropy but stored as `hex(sha256(plaintext))`  -  a fast, unsalted, single-iteration hash with no key stretching.

**Exploitation:** Database compromise → offline brute-force of API key hashes at billions of guesses/second on GPU hardware. Even 256-bit keys are vulnerable if any key generation had lower entropy or if the attacker targets specific known prefixes (`hsk_`).

**Remediation:** Hash API keys with Argon2id using a per-key random salt. Store the salt and hash together (PHC format).

**Verification:** Unit test confirms `StoreAPIKey`/`LookupAPIKey` use Argon2id; no SHA-256 in auth-critical paths.

---

### 1.2 Critical: No Password Reset / Account Recovery Workflow

**File:** `backend/internal/api/handlers_auth.go`  
**File:** `backend/internal/store/queries.go`

**Issue:** No `forgot-password`, `reset-password`, or MFA-recovery endpoint exists. The only recovery path is direct database manipulation.

**Exploitation:** Sole administrator forgets password and loses MFA device → platform unusable until database-level intervention.

**Remediation:** Implement token-based password reset (request → email → confirm → revoke sessions). Add admin-assisted MFA recovery with audit logging.

**Verification:** Integration tests for request/confirm flow; tokens single-use and time-limited; password reset revokes all sessions.

---

### 1.3 High: No Session Regeneration on Login

**File:** `backend/internal/api/handlers_auth.go` (handleLogin, line 108)  
**File:** `backend/internal/store/queries.go` (CreateSession)

**Issue:** On login, a new session is created but pre-existing sessions are not systematically revoked (only when `MaxSessionsPerUser` triggers). No session rotation on privilege change.

**Exploitation:** Session fixation or token theft → attacker retains access even after legitimate user re-authenticates.

**Remediation:** Revoke all existing sessions for the user before creating a new session on login. Revoke sessions on role/permission changes.

**Verification:** Test that second login revokes the first session; test role change revokes sessions.

---

### 1.4 High: MFA Pending Challenges Are In-Memory Only

**File:** `backend/internal/api/mfa_verify.go` (s.mfaPending map, lines 18-21, 120-136)

**Issue:** MFA challenge tokens live in a Go map (`map[string]pendingMFAToken`). Lost on restart; not shared across instances.

**Exploitation:** Multi-instance deployment → challenge issued on instance A, verification routed to instance B → "challenge unknown" → user locked out. Single-instance restart during MFA flow → same failure.

**Remediation:** Move pending challenges to a database table (`mfa_challenges` with token, user_id, expires_at, used_at).

**Verification:** Integration test: initiate MFA on instance A, complete on instance B; verify restart persistence.

---

### 1.5 High: Argon2id Parameters at OWASP Minimum

**File:** `backend/internal/auth/auth.go` (lines 21-24)  
**File:** `backend/internal/crypto/backend.go` (line 150)

**Issue:** `m=64MB, t=3, p=2`  -  OWASP minimum, insufficient for a CA protecting private keys against GPU/ASIC cracking if hashes are exfiltrated.

**Remediation:** Increase to `m=256MB, t=4, p=1` minimum; make configurable via env vars.

**Verification:** Benchmark on target hardware (< 500ms); confirm configurability.

---

### 1.6 Medium: Session TTL Default 12 Hours

**File:** `backend/internal/config/config.go` (line 129)

**Issue:** Default `HORMOZ_SESSION_TTL` is 12 hours. Stolen JWT = up to 12 hours of CA access.

**Remediation:** Reduce default to 1 hour; implement refresh-token rotation for longer sessions.

**Verification:** Confirm default changed; verify token expiration behavior.

---

### 1.7 Medium: No Account Unlock Mechanism

**File:** `backend/internal/store/queries.go` (RecordLoginFailure, line 128)

**Issue:** `locked_until` is set on brute-force detection but no auto-unlock, admin unlock, or self-service unlock exists.

**Remediation:** Add admin unlock endpoint and email-based self-service unlock. Ensure successful login always clears `locked_until`.

**Verification:** Test lock → lock persists; admin unlock → login succeeds.

---

### 1.8 Medium: Role Changes Don't Invalidate Sessions

**File:** `backend/internal/api/handlers_misc.go` (handleUpdateUser)  
**File:** `backend/internal/api/server.go` (authenticate → RolePermissions)

**Issue:** Role/downgrade changes take effect on next request (RolePermissions is queried per-request) but sessions are not revoked, so the old JWT remains valid until expiry.

**Remediation:** Call `RevokeAllUserSessions` on any role or permission change.

**Verification:** Test that role change revokes active sessions.

---

## 2. Cryptography

### 2.1 Critical: Keyring Key Derivation Uses Fixed Static Salt

**File:** `backend/internal/crypto/keyring.go` (line 44)  
**File:** `backend/internal/crypto/backend.go` (line 149)

**Issue:** Argon2id key derivation uses fixed salt `"hormoz-ssl-keyring-salt-v1"` across all deployments. No per-deployment diversification.

**Exploitation:** Multi-deployment precomputation/rainbow-table attacks if keyring secret is weak or shared.

**Remediation:** Generate random per-deployment salt at install; store with sealed values.

**Verification:** Test that same secret + different salt = different key; confirm salt persisted and reused for decrypt.

---

### 2.2 High: No Key Rotation / Re-Encryption Mechanism

**File:** `backend/internal/crypto/backend.go` (MigratingSealer)  
**File:** `backend/internal/crypto/keyring.go`

**Issue:** `HORMOZ_JWT_SECRET` and `HORMOZ_KEYRING_SECRET` have no rotation path. If leaked, all encrypted values (private keys, TOTP secrets) are permanently compromised.

**Remediation:** Implement key versioning (kid in JWT; version in keyring envelope) and a `hz-admin rekey` command to re-encrypt all sealed values.

**Verification:** Test key rotation: old key decrypts old values, new key decrypts new values, old key cannot decrypt new values.

---

### 2.3 Medium: No Request Body Capture in Audit Log

**File:** `backend/internal/api/server.go` (auditEvent, line 521)  
**File:** `backend/internal/audit/audit.go`

**Issue:** Audit records action/resource/status but not request body parameters. Certificate issuance for unauthorized domain is not forensically traceable.

**Remediation:** Optionally capture sanitized request bodies in audit `details` (exclude passwords, keys, secrets).

**Verification:** Test that auditable action records relevant parameters in `details`.

---

## 3. PKI and Certificate Authority

### 3.1 High: ACME Proxy Does Not Validate Upstream Certificate

**File:** `backend/internal/api/acme_proxy.go` (newACMEProxy, lines 43-74)

**Issue:** The proxy trusts the upstream step-ca using provided trust files, but if no trust files load, it falls back to the system trust store without logging a warning. A man-in-the-middle could impersonate step-ca.

**Exploitation:** MITM on internal network → proxy forwards attacker-controlled ACME responses → certificate issuance compromised.

**Remediation:** Fail hard (error at startup) if no trust files are provided and system trust doesn't contain the CA. Log which trust files were loaded.

**Verification:** Test startup failure with missing/unreadable trust files; test successful load with valid files.

---

### 3.2 High: Private Keys Never Stored  -  Account Key Used for Revocation

**File:** `backend/internal/ca/client.go` (lines 269-289)  
**File:** `backend/internal/store/queries.go` (issued_keys table)

**Issue:** The `issued_keys` table exists to store encrypted leaf private keys for renewal/revocation, but the CA client revokes using the ACME account key (not the certificate key). RFC 8555 allows this only while the issuing authorization is valid. After authorization expiry, revocation with account key may fail.

**Exploitation:** Certificate needs revocation after authorization window → account-key revocation fails → certificate remains valid despite revocation request.

**Remediation:** Ensure `issued_keys` is populated at certificate issuance time. Implement `RevokeCertificateWithKey` path using the stored encrypted leaf key for post-authorization revocation.

**Verification:** Test revocation with certificate key after authorization expiry; confirm issued_keys populated on issuance.

---

### 3.3 Medium: No OCSP Responder Key Protection

**File:** `backend/internal/api/ocsp.go`  
**File:** `backend/internal/config/config.go` (OCSPIssuerKey, OCSPIssuerKeyPass)

**Issue:** OCSP issuer key and passphrase are configured via environment variables. If OCSP is enabled, the signing key is available in the process environment and memory.

**Exploitation:** Process memory dump → OCSP signing key theft → attacker can issue valid OCSP responses for revoked certificates.

**Remediation:** Support PKCS#11 / HSM for OCSP signing key (already partially supported for keyring; extend to OCSP). Restrict file permissions on key files.

**Verification:** Confirm OCSP key can be loaded from PKCS#11 token; verify env var not logged.

---

## 4. Network Security

### 4.1 Medium: CORS Origin Reflection

**File:** `backend/internal/api/server.go` (originAllowed, lines 431-445)

**Issue:** `AllowedOrigins` is reflected back as `Access-Control-Allow-Origin`. No scheme validation beyond `*` rejection with credentials.

**Exploitation:** Misconfigured origin list → cross-origin data exfiltration via authenticated browser requests (frontend stores JWT in localStorage, accessible to JS).

**Remediation:** Validate origins are valid HTTPS URLs at config load (localhost exempt for dev). Consider HttpOnly SameSite cookies for JWT storage.

**Verification:** Test originAllowed rejects non-HTTPS origins; confirm startup validation.

---

### 4.2 Medium: HSTS Preload Without Registration

**File:** `backend/internal/api/server.go` (line 360)

**Issue:** `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload` is set, but the domain is not in browser preload lists.

**Exploitation:** Operator needs to disable HTTPS later → browsers refuse HTTP connections due to cached preload directive.

**Remediation:** Remove `preload` from default; make HSTS directives configurable.

**Verification:** Confirm default HSTS header lacks `preload`.

---

### 4.3 Medium: Raw Error Details May Leak

**File:** Multiple handlers in `backend/internal/api/handlers_*.go`

**Issue:** `writeError(w, ..., err.Error())` returns raw error strings including potential database schema details.

**Exploitation:** Error-based reconnaissance for SQL injection or internal architecture mapping.

**Remediation:** Generic client messages; full errors logged server-side only.

**Verification:** Audit all `writeError` calls; test error paths for leakage.

---

## 5. Secrets Management

### 5.1 High: No Secrets Rotation Procedure

**File:** `install-universal.sh` (lines 140-145)  
**File:** `backend/internal/config/config.go` (lines 169-181)

**Issue:** Installer generates secrets once and writes them to `.env`. No rotation procedure exists for JWT secret, keyring secret, or bootstrap password.

**Exploitation:** Secret committed to logs/repo → permanent compromise of all sessions and encrypted values.

**Remediation:** Document rotation procedure; implement `hz-admin rotate-secrets` command; ensure `.env` is never logged.

**Verification:** Confirm `.env` is in `.gitignore`; verify rotation command re-encrypts keyring values.

---

### 5.2 Medium: Installer Prints Credentials to Stdout

**File:** `install-universal.sh` (lines 283-286)

**Issue:** `print_summary` outputs the admin password to terminal stdout. If the installer is run in a logged environment (CI, audit logs, terminal recording), the credential is exposed.

**Remediation:** Do not print passwords to stdout; direct the operator to `CREDENTIALS.txt` only.

**Verification:** Review installer output; confirm password only in `CREDENTIALS.txt` with mode 600.

---

## 6. Audit Logging

### 6.1 Medium: No Request Body in Audit Events

**File:** `backend/internal/api/server.go` (auditEvent)  
**File:** `backend/internal/audit/audit.go`

**Issue:** (See Cryptography 2.3) Audit records lack request body context.

**Remediation:** Capture sanitized request parameters in audit `details`.

**Verification:** Test that sensitive operations record relevant context.

---

## 7. Positive Security Controls

The following controls are correctly implemented and should be preserved:

| Control | File(s) | Assessment |
|---|---|---|
| Argon2id password hashing | `auth/auth.go` | Correct parameters, policy enforcement |
| AES-256-GCM keyring | `crypto/keyring.go`, `crypto/backend.go` | Proper AEAD with random nonce |
| JWT with session ID + revocation | `auth/auth.go`, `store/queries.go` | Per-request session validity check |
| Session revocation on password/MFA change | `handlers_auth.go`, `mfa.go` | Implemented |
| Max concurrent sessions | `handlers_auth.go`, `mfa_verify.go` | Oldest session revoked |
| Rate limiting (per-endpoint) | `server.go` rateLimiter | Effective single-instance |
| CSP with nonces | `server.go` buildCSP | Nonce-based, report-only mode |
| HSTS, X-Frame-Options, etc. | `server.go` securityHeaders | Complete header set |
| MFA (TOTP RFC 6238) | `mfa/totp.go`, `mfa.go`, `mfa_verify.go` | Standard implementation |
| Systemd security hardening | `deployment/hormoz-ssl.service` | NoNewPrivileges, ProtectSystem, etc. |
| Installer file permissions | `install-universal.sh` | chmod 600 on .env and credentials |

---

## Remediation Priorities

| Priority | Finding | Effort | Dependencies |
|----------|---------|--------|--------------|
| P0 | API key SHA-256 → Argon2id | 2 days | None |
| P0 | Keyring fixed salt → random per-deployment | 2 days | None |
| P0 | Password reset workflow | 5 days | SMTP config |
| P1 | MFA challenges in-memory → DB | 3 days | Store schema change |
| P1 | Session regeneration on login | 1 day | None |
| P1 | Argon2id parameters increase | 1 day | Config env vars |
| P1 | Role change → session revocation | 1 day | None |
| P2 | Key rotation / re-encryption | 5 days | Keyring envelope changes |
| P2 | SQLite migration compatibility | 3 days | Migration rewrite |
| P2 | Rate limiter distributed/Redis | 4 days | Infrastructure |
| P3 | All other Medium/Low findings | 2-3 days each |  -  |
