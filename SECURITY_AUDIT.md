# Hormoz SSL Security Audit & Fix Plan

> Status note: this document records the original audit plan. Items are marked
> completed only where the code actually implements the fix. Claims that the
> code did not back up have been corrected during the security review of
> 2026-12.

## Critical Issues (Must Fix)

### 1. JWT & Session Security
- [x] **JWT Secret entropy validation** - Added `hasHighEntropy()` check, requires 20+ unique chars for 32-char secrets
- [x] **Session tokens in localStorage** - Fixed: HttpOnly `hormoz_session` cookie with CSRF header check; the browser stores only a non-secret "logged in" marker
- [x] **No session invalidation on password change** - Fixed: `RevokeAllUserSessions()` called on password/MFA change
- [x] **No maximum concurrent sessions** - Fixed: `MaxSessionsPerUser` config (default 10), oldest revoked when exceeded
- [ ] **No session binding to device/fingerprint** - Optional: Device fingerprinting for future

### 2. Authentication & Authorization
- [x] **Weak password policy** - Added `PasswordPolicy` with length, complexity, common pattern detection
- [x] **MFA challenge tokens in memory** - Fixed: persisted in the database and claimed atomically on verification
- [ ] **No API key rotation enforcement** - Future: Configurable max age, rotation reminders
- [x] **Rate limiting only on login** - Fixed: per-endpoint + global token buckets
- [ ] **Per-API-key rate limiting** - Not implemented: API keys share the global and per-endpoint buckets; the previous "separate bucket" code was a no-op and was removed rather than left as false assurance

### 3. Transport & Headers
- [x] **Missing HSTS header** - Added: `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- [x] **Missing Content-Security-Policy** - Added: CSP with nonce-based scripts + CSP Report-Only
- [x] **Missing Referrer-Policy strictness** - Changed: `strict-origin-when-cross-origin`
- [x] **CORS allows credentials with origin reflection** - Fixed: Exact origin matching, no wildcard with credentials
- [ ] **No Certificate Transparency enforcement** - Future: Expect-CT header

### 4. Cryptography
- [x] **Software keyring uses SHA256 for key derivation** - Fixed: Argon2id (3 iterations, 64MB, 2 threads)
- [ ] **No encryption at rest for database** - Future: Require TLS for PostgreSQL, SQLite WAL mode
- [ ] **No certificate pinning for step-ca** - Future: Pin CA certificate
- [ ] **DNS provider tokens in domain notes** - Future: Separate encrypted credential store

### 5. Input Validation & Injection
- [x] **Potential SQL injection in ListCertificates** - Fixed: LIMIT/OFFSET clamped integers, parameterized queries
- [x] **No request size limits on all endpoints** - Fixed: JSON body 1MB limit via `MaxBytesReader`
- [ ] **No input sanitization on domain names** - Future: Strict DNS name validation
- [x] **ACME challenge token exposure** - Fixed: the DNS-01 key authorization is no longer written to general-purpose logs
- [x] **No backup encryption** - Fixed: `scripts/backup.sh` encrypts archives with AES-256 (GCM when available, otherwise unauthenticated CBC with a warning)

### 6. Audit & Monitoring
- [x] **Incomplete audit logging** - Added: Session revocation, MFA changes, password changes, rate limit events
- [ ] **No anomaly detection** - Future: Failed auth patterns, geo-impossible logins
- [ ] **No security event alerting** - Future: Webhook/email for critical events

## High Priority Issues

### 7. Deployment & Architecture
- [x] **Complex multi-service deployment** - Fixed: Single binary with embedded frontend + SQLite for development
- [ ] **step-ca external dependency** - Partial: CA still external, but local dev works without
- [x] **Docker required** - Partial: a standalone binary and systemd unit exist; the production stack (PostgreSQL, step-ca, proxy, monitoring) is still shipped as Docker Compose
- [x] **Admin bootstrap password in env** - Fixed: install script generates a random password, stores it in `.env` (mode 0600) and never prints it

### 8. Frontend Security
- [x] **No CSP on frontend** - Fixed: CSP served by backend with nonces
- [x] **No security.txt** - Fixed: `/.well-known/security.txt` endpoint
- [x] **Password autocomplete issues** - Fixed: Proper `autocomplete` attributes

## Medium Priority Issues - PARTIAL

### 9. Code Quality
- [ ] **Error messages leak internals** - Partial: Generic user errors, detailed logs
- [ ] **No request ID propagation** - Future: X-Request-ID header
- [x] **Inconsistent API versioning** - Fixed: All endpoints under /api/v1/
- [ ] **No OpenAPI spec validation** - Future: Request validation against spec

### 10. Operational Security
- [x] **No backup encryption** - Fixed: `scripts/backup.sh` (see section 5 note)
- [ ] **No key rotation procedure** - Future: Documented key rotation
- [ ] **No disaster recovery plan** - Partial: `docs/DISASTER-RECOVERY.md` and `docs/BACKUP.md` exist; rehearse them
- [ ] **Secrets present in git history** - Outstanding: the TOTP seed and EAB credential committed in earlier releases must be rotated, and history purged

---

## Completed Security Enhancements Summary

### Backend (Go)
1. **Security Headers**: HSTS, CSP (nonce-based), CSP Report-Only, X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, Cross-Origin-Opener-Policy, Cross-Origin-Resource-Policy
2. **Rate Limiting**: Global + per-endpoint token buckets with cleanup
3. **Session Management**: JWT with session IDs, server-side validation, revocation on sensitive changes
4. **Password Policy**: Argon2id hashing, configurable complexity, common pattern detection
5. **Cryptography**: Argon2id key derivation for software keyring (replaced SHA256)
6. **CORS Hardening**: Exact origin matching, no wildcard with credentials
7. **Audit Logging**: Comprehensive audit trail for auth, sessions, MFA, passwords
8. **Security.txt & CSP Reporting**: `/.well-known/security.txt`, `/api/v1/csp-report`
8. **Max Sessions Per User**: Configurable limit (default 10), oldest revoked

### Frontend (React)
1. **Minimal, Accessible UI**: No animations, dark/light mode, keyboard navigation
2. **Security Attributes**: Proper autocomplete, CSP-compatible
3. **Embedded in Binary**: Single deployment artifact

### Deployment
1. **Single Binary**: Go binary with embedded frontend (`embed.FS`)
2. **SQLite Support**: Local development without PostgreSQL
3. **Systemd Service**: Hardened service file for production
4. **Install Script**: Generates secure secrets, builds everything

---

## Remaining Work (Future)

1. **Device Fingerprinting** - Optional session binding
2. **API Key Rotation** - Configurable max age, reminders
3. **Certificate Pinning** - Pin step-ca certificate
4. **Encrypted Credential Store** - Separate DNS provider token storage
5. **Request ID Propagation** - X-Request-ID through all layers
6. **Anomaly Detection** - Failed auth patterns, geo-impossible logins
7. **Security Alerting** - Webhook/email for critical events
8. **Backup Encryption** - Encrypt database backups
9. **Key Rotation Procedures** - Documented for JWT, keyring, CA
10. **Disaster Recovery** - Documented procedures
11. **Embedded CA** - Replace step-ca with Go CA library for true single-binary