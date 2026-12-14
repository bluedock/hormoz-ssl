# Remediation Roadmap - Hormoz SSL

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Based on:** ENGINEERING_AUDIT.md, SECURITY_REVIEW.md, ARCHITECTURE_REVIEW.md  
**Status:** Phase 2  -  Security Hardening (PLANNING)

> This document is the record of the plan of 2026-12-02 and keeps its
> phases as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

This roadmap prioritizes remediation of findings from the engineering audit, security review, and architecture review. Findings are grouped into four phases:

| Phase | Focus | Timeline | Target Findings |
|-------|-------|----------|-----------------|
| **Phase 1** | Critical security fixes | Week 1 | API key hashing, keyring salt, password reset, session regeneration |
| **Phase 2** | High-priority hardening | Weeks 2-3 | MFA durability, Argon2id params, role-change revocation, SQLite migrations, rate limiter |
| **Phase 3** | Medium-priority improvements | Weeks 4-6 | Key rotation, audit body capture, CORS validation, cookie storage, account unlock |
| **Phase 4** | Architecture & scale | Weeks 7-12 | Multi-tenancy, HA deployment, key versioning, observability |

Total estimated effort: **~6-8 weeks** of focused engineering work.

---

## Phase 1  -  Critical Security Fixes (Week 1)

**Goal:** Eliminate Critical-severity vulnerabilities that could lead to complete compromise of API keys, keyring-encrypted values, or authentication bypass.

### P1.1  -  Replace API Key SHA-256 with Argon2id

**Finding:** SECURITY_REVIEW #1.1, ENGINEERING_AUDIT #1  
**Files:** `backend/internal/auth/auth.go`, `backend/internal/store/queries.go`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. Add `StoreAPIKeyWithArgon2id` that generates a random 16-byte salt, derives key with Argon2id (m=64MB, t=3, p=1), stores `$argon2id$v=19$m=65536,t=3,p=1$salt$hash`.
2. Add `LookupAPIKeyWithArgon2id` that verifies using constant-time comparison.
3. Deprecate `HashAPIKey` (SHA-256)  -  keep for backward compatibility during migration but mark deprecated.
4. Add migration to re-hash existing API keys on next startup (or lazy re-hash on first use).
5. Remove SHA-256 import from auth-critical paths.

**Verification:**
- Unit test: store a key, lookup with correct key succeeds, wrong key fails.
- Unit test: stored hash starts with `$argon2id$v=19$`.
- Confirm no `sha256.Sum256` in authentication-critical code paths.

---

### P1.2  -  Keyring: Replace Fixed Salt with Per-Deployment Random Salt

**Finding:** SECURITY_REVIEW #2.1, ENGINEERING_AUDIT #3  
**Files:** `backend/internal/crypto/keyring.go`, `backend/internal/crypto/backend.go`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. Generate a random 16-byte salt at keyring initialization (`NewKeyring`).
2. Store the salt with the sealed envelope (extend the envelope format to include `salt`).
3. `deriveKeyringKey(secret, salt)` uses the per-deployment salt instead of the fixed string.
4. `OpenAndUnwrap` reads the salt from the envelope and uses it for derivation.
5. Backward compatibility: if no salt in envelope, fall back to the fixed salt (migration path).
6. Installer (`install-universal.sh`) does not need changes (it generates the secret; salt is generated at runtime).

**Verification:**
- Unit test: same secret + different salt = different derived key.
- Unit test: encrypt with salt A, decrypt with salt A succeeds; decrypt with salt B fails.
- Confirm backward compatibility: old sealed values (no salt) still decrypt with fixed salt.

---

### P1.3  -  Password Reset Workflow

**Finding:** SECURITY_REVIEW #1.2, ENGINEERING_AUDIT #2  
**Files:** `backend/internal/api/handlers_auth.go` (new), `backend/internal/store/queries.go` (new), `database/migrations/` (new), `frontend/src/pages/` (new)  
**Effort:** 5 days  
**Dependencies:** SMTP configuration (already in config)

**Changes:**
1. Migration: Create `password_reset_tokens` table (`token_hash`, `user_id`, `expires_at`, `used_at`, `created_at`).
2. `POST /api/v1/auth/password/reset/request`  -  accepts username/email, generates random token, hashes it (SHA-256 is acceptable for reset tokens since they are high-entropy and single-use), stores with 1-hour expiry, sends via SMTP.
3. `POST /api/v1/auth/password/reset/confirm`  -  accepts token + new password, validates token (hashed, unexpired, unused), updates password hash with policy, revokes all sessions, marks token used.
4. Rate-limit reset requests (5 RPS, burst 10) to prevent enumeration and abuse.
5. Frontend: "Forgot password" page with email input and reset form.
6. MFA loss recovery: admin-assisted reset with audit logging.

**Verification:**
- Integration test: request reset → token emailed → confirm with token → login with new password works; old password fails; all sessions revoked.
- Test token expiry (wait > 1 hour → confirm fails).
- Test token single-use (use twice → second fails).
- Test rate limiting (6 requests in burst → 429).

---

### P1.4  -  Session Regeneration on Login

**Finding:** SECURITY_REVIEW #1.4, ENGINEERING_AUDIT #4  
**Files:** `backend/internal/api/handlers_auth.go` (handleLogin)  
**Effort:** 1 day  
**Dependencies:** None

**Changes:**
1. In `handleLogin`, before `CreateSession`, call `RevokeAllUserSessions(user.ID)` to invalidate all existing sessions.
2. Log session rotation for audit.
3. This ensures the JWT issued at login is the only valid session for that user.

**Verification:**
- Test: log in, record session ID, log in again, verify first session is revoked (IsSessionValid returns false).
- Test: login after role change revokes old session (see P1.5).

---

### P1.5  -  Role/Permission Change Invalidates Sessions

**Finding:** SECURITY_REVIEW #1.8, ENGINEERING_AUDIT #7  
**Files:** `backend/internal/api/handlers_misc.go` (handleUpdateUser)  
**Effort:** 1 day  
**Dependencies:** P1.4

**Changes:**
1. In `handleUpdateUser`, if the `role` field changed, call `RevokeAllUserSessions(user.ID)` after the update.
2. Audit log the role change with session revocation.

**Verification:**
- Test: change user role, verify existing session JWT is rejected on next request (IsSessionValid returns false).

---

## Phase 2  -  High-Priority Hardening (Weeks 2-3)

**Goal:** Address High-severity issues affecting production reliability, multi-instance operation, and cryptographic strength.

### P2.1  -  MFA Challenges: In-Memory → Database

**Finding:** SECURITY_REVIEW #1.4, ENGINEERING_AUDIT #5  
**Files:** `backend/internal/api/mfa_verify.go`, `backend/internal/api/server.go`, `database/migrations/` (new), `backend/internal/store/queries.go` (new)  
**Effort:** 3 days  
**Dependencies:** None

**Changes:**
1. Migration: Create `mfa_challenges` table (`token`, `user_id`, `expires_at`, `used_at`, `created_at`).
2. Replace `s.mfaPending` map with database-backed storage:
   - `issueMFAChallenge` → INSERT into `mfa_challenges`.
   - `handleMFAVerify` → SELECT, validate expiry, mark used, DELETE.
   - Add cleanup of expired challenges (on each insert or via renewal engine).
3. Remove `mfaMu` mutex and `mfaPending` map from `Server` struct.

**Verification:**
- Integration test: initiate MFA on "instance A", complete on "instance B" (simulated by separate DB connections).
- Test: restart server → pending challenge still valid (stored in DB).
- Test: challenge expires after 5 minutes.

---

### P2.2  -  Argon2id Parameters: Increase from OWASP Minimum

**Finding:** SECURITY_REVIEW #1.5, ENGINEERING_AUDIT #6  
**Files:** `backend/internal/auth/auth.go`, `backend/internal/crypto/backend.go`  
**Effort:** 1 day  
**Dependencies:** None

**Changes:**
1. Increase defaults to `m=256MB, t=4, p=1`.
2. Make configurable via env vars: `HORMOZ_ARGON2_MEMORY`, `HORMOZ_ARGON2_TIME`, `HORMOZ_ARGON2_THREADS`.
3. Update config validation to enforce minimum values (m ≥ 64MB, t ≥ 3).

**Verification:**
- Benchmark on target hardware: hash generation < 500ms.
- Test: environment variables override defaults.
- Confirm config rejects values below minimum.

---

### P2.3  -  SQLite Migration Compatibility

**Finding:** ENGINEERING_AUDIT #9  
**Files:** `database/migrations/0001_init.sql`, `backend/internal/store/store.go`  
**Effort:** 3 days  
**Dependencies:** None

**Changes:**
1. Option A (recommended): Create separate migration directories `migrations/sqlite/` and `migrations/postgres/`. `Migrate()` selects based on driver.
2. Option B: Rewrite `0001_init.sql` to ANSI SQL types (TEXT instead of JSONB/CITEXT/TIMESTAMPTZ, INTEGER instead of SERIAL/BIGSERIAL, BLOB instead of BYTEA).
3. For JSONB: use TEXT with application-level JSON validation.
4. For TIMESTAMPTZ: use TEXT storing ISO 8601 UTC.
5. For SERIAL: use INTEGER PRIMARY KEY AUTOINCREMENT.
6. Remove `pgcrypto`/`citext` extension requirements.

**Verification:**
- Run `Migrate()` against both SQLite and PostgreSQL test databases; confirm success on both.
- Add CI test that runs migrations against both drivers.

---

### P2.4  -  Rate Limiter: Distributed or Single-Instance Guard

**Finding:** SECURITY_REVIEW #1.8, ENGINEERING_AUDIT #8  
**Files:** `backend/internal/api/server.go` (rateLimiter)  
**Effort:** 4 days  
**Dependencies:** None (for documentation), Redis client (for distributed)

**Changes:**
1. Option A (documented): Add startup warning if multiple instances detected (no built-in detection; document that rate limiter is single-instance only).
2. Option B (recommended): Replace in-memory limiter with Redis-backed token bucket (`redis` client, Lua scripts for atomicity).
3. API key rate limiting: track per-key instead of reusing global bucket.

**Verification:**
- Test: rate limits enforced consistently (single instance).
- Test (if Redis): rate limits shared across two instances.

---

## Phase 3  -  Medium-Priority Improvements (Weeks 4-6)

**Goal:** Improve operational security, audit quality, and developer experience.

### P3.1  -  Key Rotation / Re-Encryption Mechanism

**Finding:** SECURITY_REVIEW #2.2, ENGINEERING_AUDIT #10  
**Files:** `backend/internal/crypto/backend.go`, `backend/internal/crypto/keyring.go`, `backend/cmd/hz-admin/` (new command)  
**Effort:** 5 days  
**Dependencies:** P1.2 (per-deployment salt)

**Changes:**
1. Extend keyring envelope format to include `key_version`.
2. `MigratingSealer` supports N previous keys (not just one fallback).
3. `hz-admin rekey` command:
   - Reads all sealed values (issued_keys.encrypted_key, users.totp_secret).
   - Decrypts with old key(s).
   - Re-encrypts with new key.
   - Requires operator confirmation (`--confirm` flag).
   - Logs the rekey event to audit log.
4. JWT key rotation: `kid` in JWT header; accept tokens signed by current and previous keys during grace period.

**Verification:**
- Test: rotate keyring key; confirm old values decryptable with new key, not with old key.
- Test: JWT signed with old key accepted during grace period, rejected after.

---

### P3.2  -  Audit Log: Capture Request Context

**Finding:** SECURITY_REVIEW #2.3, ENGINEERING_AUDIT #15  
**Files:** `backend/internal/api/server.go` (auditEvent), `backend/internal/audit/audit.go`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. Add optional `request_body` field to audit `details` (sanitized: exclude `password`, `current_password`, `new_password`, `private_key`, `secret`).
2. Config flag `HORMOZ_AUDIT_REQUEST_BODY` (default false for performance).
3. Audit sensitive operations (certificate issue, revoke, password change, key generation) always capture context regardless of flag.

**Verification:**
- Test: issue certificate → audit `details` contains domain name, not private key.
- Test: change password → audit `details` does not contain password.

---

### P3.3  -  JWT in HttpOnly Cookie

**Finding:** ENGINEERING_AUDIT #4.7  
**Files:** `frontend/src/lib/api.ts`, `frontend/src/pages/Login.tsx`, `backend/internal/api/handlers_auth.go`  
**Effort:** 3 days  
**Dependencies:** None

**Changes:**
1. Backend: `handleLogin` and `handleMFAVerify` set `Set-Cookie` header with `HttpOnly`, `SameSite=Strict`, `Secure`, `Path=/`, `Expires` matching JWT TTL.
2. Backend: `handleLogout` clears the cookie.
3. Frontend: `api.ts` reads token from cookie (via `document.cookie`) instead of `localStorage`; remove `setToken`/`getToken` localStorage functions.
4. Backend: `authenticate` checks `Authorization: Bearer` header first, falls back to cookie.

**Verification:**
- Test: login response includes `Set-Cookie` with HttpOnly, Secure, SameSite=Strict.
- Test: JavaScript cannot read the cookie (`document.cookie` does not contain token).
- Test: API requests work with cookie-based auth.

---

### P3.4  -  Account Unlock Mechanism

**Finding:** SECURITY_REVIEW #1.7, ENGINEERING_AUDIT #12  
**Files:** `backend/internal/api/handlers_misc.go` (new), `backend/internal/store/queries.go` (existing), `frontend/src/pages/Users.tsx`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. `POST /api/v1/users/{id}/unlock` (admin only: `users.write`): clears `locked_until` and `failed_logins`.
2. Frontend: unlock button in Users management page.
3. Audit log the unlock event.

**Verification:**
- Test: lock account → login fails → admin unlock → login succeeds.

---

### P3.5  -  CORS Origin Validation

**Finding:** SECURITY_REVIEW #1.3, ENGINEERING_AUDIT #13  
**Files:** `backend/internal/api/server.go` (originAllowed, config.Load)  
**Effort:** 1 day  
**Dependencies:** None

**Changes:**
1. At config load, validate each origin in `AllowedOrigins`: must be valid URL, HTTPS scheme (except `localhost` for development).
2. Reject invalid origins at startup with clear error.
3. Log the effective allowlist at startup (without secrets).

**Verification:**
- Test: startup with invalid origin (e.g., `http://evil.com`) fails.
- Test: `originAllowed` rejects non-HTTPS, non-localhost origins.

---

### P3.6  -  Raw Error Message Sanitization

**Finding:** SECURITY_REVIEW #4.3, ENGINEERING_AUDIT #18  
**Files:** `backend/internal/api/handlers_*.go`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. Replace all `writeError(w, ..., err.Error())` with generic messages (e.g., "internal error", "invalid credentials").
2. Log full error server-side via `slog.Error` with request ID for debugging.
3. Add request ID to all log entries for correlation.

**Verification:**
- Test: trigger database error → response contains no schema/table names.
- Test: server log contains full error with request ID.

---

## Phase 4  -  Architecture & Scale (Weeks 7-12)

**Goal:** Enable multi-tenancy, high availability, and enterprise-grade operations.

### P4.1  -  Multi-Tenancy (Organizations/Teams)

**Finding:** ENGINEERING_AUDIT #4.4  
**Files:** `database/migrations/` (new), `backend/internal/store/` (multiple), `backend/internal/api/` (multiple), `frontend/src/pages/` (multiple)  
**Effort:** 10 days  
**Dependencies:** None

**Changes:**
1. Migration: Create `organizations` table (`id`, `name`, `slug`, `created_at`).
2. Add `organization_id` to `users`, `domains`, `certificates`, `acme_accounts`, `api_keys`.
3. Scope all queries by organization (middleware extracts org from JWT or subdomain).
4. Add organization management endpoints (create, list, members).
5. Frontend: organization selector, multi-org dashboard.

**Verification:**
- Test: user in org A cannot see certs/domains of org B.
- Test: cross-org API calls return 403.

---

### P4.2  -  High Availability Deployment

**Finding:** ENGINEERING_AUDIT #4.6, ARCHITECTURE_REVIEW #4.5  
**Files:** `deployment/`, `install-universal.sh`, documentation  
**Effort:** 5 days  
**Dependencies:** P2.4 (distributed rate limiter), P2.1 (DB-backed MFA)

**Changes:**
1. Document HA deployment pattern (load balancer + multiple instances + PostgreSQL replication + Redis).
2. Update systemd unit template for multiple instances.
3. Add health check endpoint (`/api/health/ready`) that checks DB + CA connectivity.
4. Document backup and restore procedure (database + keyring secret).

**Verification:**
- Test: two instances behind load balancer; session created on one, valid on other.
- Test: database failover → platform recovers.

---

### P4.3  -  Key Versioning (JWT + Keyring)

**Finding:** SECURITY_REVIEW #2.2, ENGINEERING_AUDIT #10  
**Files:** `backend/internal/auth/auth.go` (TokenIssuer), `backend/internal/crypto/backend.go` (MigratingSealer)  
**Effort:** 4 days  
**Dependencies:** P3.1

**Changes:**
1. JWT: add `kid` (key ID) to header; maintain map of active signing keys; verify against appropriate key.
2. Keyring: envelope includes `key_version`; `MigratingSealer` tries primary then fallbacks in version order.
3. `hz-admin rotate-jwt-keys` command to add/remove signing keys.

**Verification:**
- Test: JWT signed with old kid verified with old key; new kid with new key.
- Test: key removal → old tokens rejected after grace period.

---

### P4.4  -  Observability & Tracing

**Finding:** ENGINEERING_AUDIT #4.10  
**Files:** `backend/internal/api/metrics.go`, `backend/internal/api/server.go`  
**Effort:** 4 days  
**Dependencies:** None

**Changes:**
1. Add request ID middleware (X-Request-ID header or auto-generated).
2. Correlate structured logs with request ID.
3. Prometheus metrics: issuance rate, renewal success/failure, auth failure rate, CA latency, active sessions.
4. Add OpenTelemetry tracing for cross-service requests (ACME proxy → step-ca).

**Verification:**
- Test: `/metrics` endpoint returns expected counters.
- Test: logs contain request ID; correlated across handler and middleware.

---

### P4.5  -  API Versioning Policy

**Finding:** ENGINEERING_AUDIT #4.8  
**Files:** Documentation, `backend/internal/api/`  
**Effort:** 2 days  
**Dependencies:** None

**Changes:**
1. Publish API versioning policy (URL prefix `/api/v1/`, deprecation notice period, changelog).
2. Add `API-Version` response header.
3. Document breaking change process.

**Verification:**
- Document published in `docs/API.md`.
- Test: response includes `API-Version: 1` header.

---

## Resource Estimates

| Role | Phase 1 | Phase 2 | Phase 3 | Phase 4 | Total |
|------|---------|---------|---------|---------|-------|
| Senior Go Engineer | 3 days | 6 days | 4 days | 12 days | 25 days |
| Security Engineer | 2 days | 2 days | 3 days | 4 days | 11 days |
| Frontend Engineer | 2 days | 1 day | 3 days | 4 days | 10 days |
| DevOps Engineer | 1 day | 2 days | 1 day | 3 days | 7 days |
| QA Engineer | 2 days | 3 days | 4 days | 5 days | 14 days |

**Total: ~67 person-days (~10 weeks at 50% allocation, or ~7 weeks full-time)**

---

## Definition of Done

Each finding is considered resolved when:

1. **Code change** is implemented and committed.
2. **Unit tests** cover the new/modified logic (minimum 80% coverage for changed files).
3. **Integration tests** cover end-to-end flows (login, MFA, certificate issue, revoke).
4. **Documentation** updated (README, API docs, deployment guide).
5. **Security review** sign-off by a second engineer.
6. **CI passes** (`go vet`, `go build`, `go test`, `govulncheck`, `npm audit`, `shellcheck`).

---

## Success Metrics

| Metric | Before | After Phase 4 |
|---|---|---|
| Critical findings | 3 | 0 |
| High findings | 6 | 0 |
| Medium findings | 9 | ≤2 |
| API key hashing | SHA-256 (unsalted) | Argon2id (per-key salt) |
| Keyring salt | Fixed/static | Per-deployment random |
| MFA challenge storage | In-memory | Database |
| Session lifetime | 12 hours | 1 hour (configurable) |
| Multi-tenancy | No | Yes |
| HA support | No | Yes (documented) |
| JWT storage | localStorage | HttpOnly cookie |

---

## Immediate Next Steps (This Week)

1. [ ] Create branch `security/hardening-phase-1`
2. [ ] Implement P1.1 (API key Argon2id)
3. [ ] Implement P1.2 (keyring random salt)
4. [ ] Implement P1.4 (session regeneration on login)
5. [ ] Implement P1.5 (role change revokes sessions)
6. [ ] Write unit + integration tests for all Phase 1 changes
7. [ ] Run `go vet`, `go build`, `go test`, `govulncheck`
8. [ ] Submit PR for review
