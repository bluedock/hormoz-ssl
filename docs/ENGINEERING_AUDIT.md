# Engineering Audit - Hormoz SSL

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Auditor:** Principal Software Architect / Senior Go Engineer  
**Scope:** Complete repository  -  Go backend, React/TypeScript frontend, database schema, deployment, CI/CD, installers  
**Status:** Phase 1  -  Understand Before Changing (COMPLETE)

> This document is the record of the review of 2026-12-02 and keeps its
> findings as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

Hormoz SSL is a self-hosted private Certificate Authority platform packaged as a single Go binary with an embedded React frontend. It issues TLS certificates via the ACME protocol (RFC 8555), manages them through a dashboard and REST API, and integrates with step-ca as the underlying CA engine.

The codebase demonstrates solid foundational security controls (Argon2id password hashing, AES-256-GCM keyring, JWT session management, rate limiting, CSP/HSTS headers), but contains several **Critical** and **High** severity issues that must be remediated before the platform can be considered production-grade for managing real TLS certificates and private keys.

---

## Methodology

The audit covered:

1. Complete Go backend (auth, crypto, store, API, CA client, ACME proxy, MFA, renewal, audit)
2. React/TypeScript frontend (auth, API client, pages, components)
3. Database schema and migrations (PostgreSQL/SQLite)
4. Systemd unit, universal installer, Docker files, CI/CD pipeline
5. Shell scripts and configuration templates
6. Security documentation (SECURITY_AUDIT.md, SECURITY.md)

Each finding includes: severity, affected component/file, technical explanation, exploitation/failure scenario, recommended remediation, and verification method.

---

## Findings Summary

| # | Severity | Category | Title |
|---|----------|----------|-------|
| 1 | Critical | Cryptography | API keys hashed with plain SHA-256 (no key stretching) |
| 2 | Critical | Authentication | No password reset / account recovery workflow |
| 3 | Critical | Cryptography | Keyring key derivation uses a fixed, static salt |
| 4 | High | Authentication | No session regeneration / fixation protection on login |
| 5 | High | Authentication | MFA pending challenges stored in-memory only (no cross-instance, no restart persistence) |
| 6 | High | Cryptography | Argon2id parameters at OWASP minimum (64MB / 3 iterations / 2 threads) |
| 7 | High | Authorization | Role permissions loaded from DB on every request but no permission caching invalidation on role change |
| 8 | High | Availability | Rate limiter is in-memory only; ineffective in multi-instance deployments |
| 9 | High | Data Integrity | Database migrations use PostgreSQL-specific types (JSONB, TIMESTAMPTZ, SERIAL, CITEXT) incompatible with SQLite |
| 10 | Medium | Cryptography | No key rotation mechanism for JWT secret or keyring secret |
| 11 | Medium | Authentication | Session TTL default of 12 hours is excessive for a CA platform |
| 12 | Medium | Authentication | No account unlock mechanism (locked_until is set but no automatic expiry enforcement on read) |
| 13 | Medium | Network Security | CORS reflects arbitrary origins from AllowedOrigins list without strict allowlist validation |
| 14 | Medium | Operations | No secrets rotation or re-encryption workflow for keyring-encrypted values |
| 15 | Medium | Observability | Audit log does not capture request/response bodies (potential sensitive data omission OR leakage) |
| 16 | Medium | Build/Supply Chain | go.mod declares go 1.18 but CI uses Go 1.24; go-sqlite3 is a CGO dependency introducing memory-safety risk |
| 17 | Low | Network Security | HSTS preload directive set but domain not in browser preload lists |
| 18 | Low | Error Handling | Some error paths return raw error strings that may leak internal details |

---

## Detailed Findings

### FINDING 1  -  Critical: API Keys Hashed with Plain SHA-256

**Component:** `backend/internal/auth/auth.go` (GenerateAPIKey, HashAPIKey)  
**Component:** `backend/internal/store/queries.go` (StoreAPIKey, LookupAPIKey)

**Technical Explanation:**  
API keys are generated with 32 random bytes (256 bits of entropy) but are stored hashed with a single round of SHA-256 (`hex.EncodeToString(sha256.Sum256([]byte(plain)))`). SHA-256 is a fast, unsalted hash with no key stretching. If the `api_keys` table is ever compromised (via SQL injection, backup theft, or database exposure), an attacker can brute-force or rainbow-table attack the key hashes at billions of guesses per second on commodity GPU hardware.

**Exploitation Scenario:**  
An attacker gains read access to the database (backup theft, SQL injection, or compromised database user). They extract `key_hash` values from `api_keys` and run an offline brute-force attack. Even though the keys are 256 bits, if any key was generated with a weak RNG or is shorter than full entropy, it becomes trivially crackable.

**Remediation:**  
Replace SHA-256 with Argon2id for API key hashing, using a per-key random salt stored alongside the hash. Minimum parameters: m=64MB, t=3, p=1. Store the salt and hash together in a single column (e.g., PHC-string format `$argon2id$v=19$m=65536,t=3,p=1$salt$hash`).

**Verification:**  
- Inspect `GenerateAPIKey` and `HashAPIKey` to confirm Argon2id usage with per-key salt.
- Write a unit test that verifies `LookupAPIKey` succeeds with a key hashed by `StoreAPIKey` and fails with a wrong key.
- Confirm no SHA-256 usage remains in authentication-critical paths.

---

### FINDING 2  -  Critical: No Password Reset / Account Recovery Workflow

**Component:** `backend/internal/api/handlers_auth.go`  
**Component:** `backend/internal/store/queries.go`

**Technical Explanation:**  
There is no password reset, forgot-password, or account recovery endpoint. If a user forgets their password or loses MFA access, the only recovery path is direct database manipulation by an administrator. For a CA platform managing real certificates, this creates a single point of failure and operational risk.

**Exploitation Scenario:**  
The sole administrator forgets their password and loses their MFA device. There is no self-service recovery, no admin-assisted reset flow, and no emergency access procedure. The platform becomes unusable until someone with direct database access manually resets the password hash.

**Remediation:**  
Implement a password reset flow:
1. `POST /api/v1/auth/password/reset/request`  -  accepts email/username, generates a time-limited, single-use reset token stored in the database (hashed), sends it via email (SMTP already configured).
2. `POST /api/v1/auth/password/reset/confirm`  -  accepts the token and new password, validates the token (hashed comparison, expiry, single-use), updates the password hash, and revokes all sessions.
3. Rate-limit reset requests to prevent enumeration and abuse.
4. For MFA loss recovery: admin-assisted reset with audit logging and a waiting period.

**Verification:**  
- Write integration tests for request/confirm flow.
- Verify tokens are single-use and expire.
- Verify password reset revokes all sessions (session fixation protection).
- Confirm no password reset token is ever returned in an API response.

---

### FINDING 3  -  Critical: Keyring Key Derivation Uses Fixed Static Salt

**Component:** `backend/internal/crypto/keyring.go` (deriveKeyringKey)  
**Component:** `backend/internal/crypto/backend.go` (deriveKey)

**Technical Explanation:**  
The keyring encryption key is derived from `HORMOZ_KEYRING_SECRET` using Argon2id with a **fixed, static salt**: `"hormoz-ssl-keyring-salt-v1"`. This salt is identical across all deployments. While Argon2id with a high-entropy secret still provides protection, the fixed salt means:
- Two deployments with the same keyring secret produce the same encryption key.
- Precomputation attacks (rainbow tables) become feasible if the secret has lower entropy than expected.
- No per-deployment key diversification.

**Exploitation Scenario:**  
An attacker obtains multiple databases from different Hormoz SSL deployments. Because the salt is fixed, they can attempt a single precomputation attack against all databases simultaneously if they can guess or brute-force the shared keyring secret.

**Remediation:**  
Generate a random 16-byte salt at installation time, store it alongside the encrypted data (or in a `keyring_salt` column/config), and use it for key derivation. The salt should be unique per deployment and stored with the sealed values (e.g., in the envelope format used by `SealAndWrap`).

**Verification:**  
- Inspect `deriveKeyringKey` to confirm a random, per-deployment salt is used.
- Write a test that verifies two deployments with the same secret produce different keys when different salts are used.
- Confirm the salt is persisted and used consistently for encryption and decryption.

---

### FINDING 4  -  High: No Session Regeneration / Fixation Protection on Login

**Component:** `backend/internal/api/handlers_auth.go` (handleLogin)  
**Component:** `backend/internal/store/queries.go` (CreateSession)

**Technical Explanation:**  
On successful login, a new session record is created via `CreateSession`, but no explicit invalidation of pre-existing sessions for that user occurs (unless `MaxSessionsPerUser` triggers revocation of the oldest). More importantly, there is no mechanism to bind the session to the login event in a way that invalidates any session identifier that may have been fixed before authentication. While session IDs are server-generated (not client-controlled), reducing fixation risk, there is no "session rotation on privilege change" pattern.

**Exploitation Scenario:**  
An attacker who can influence or predict session identifiers (e.g., through a side channel or temporary XSS before login) could fix a session ID, wait for a victim to authenticate with it, and then use the same session. Without session rotation on authentication, the fixed session remains valid.

**Remediation:**  
- On successful login, revoke all existing sessions for that user before creating the new one (session rotation).
- Alternatively, mark the new session as the "authenticated" session and invalidate any sessions created before the authentication timestamp.
- Log session rotation events for audit.

**Verification:**  
- Write a test that logs in, records the session ID, logs in again, and verifies the first session is revoked.
- Confirm `handleLogin` calls `RevokeAllUserSessions` before `CreateSession`.

---

### FINDING 5  -  High: MFA Pending Challenges Stored In-Memory Only

**Component:** `backend/internal/api/mfa_verify.go` (s.mfaPending map, issueMFAChallenge)  
**Component:** `backend/internal/api/server.go` (Server.mfaPending field)

**Technical Explanation:**  
MFA pending challenges are stored in an in-memory Go map (`s.mfaPending map[string]pendingMFAToken`). This map:
- Is lost on process restart (any pending MFA challenge becomes unusable).
- Is not shared across instances (in a multi-instance deployment behind a load balancer, the MFA verify request may hit a different instance than the one that issued the challenge).
- Has no persistent backup, making MFA login fragile in production.

**Exploitation Scenario:**  
A user initiates MFA login on instance A, receives a challenge token. The load balancer routes the verification request to instance B, which has no record of the challenge. The MFA flow fails with "challenge is unknown or expired," locking the user out until they restart the login flow. In a single-instance deployment, a server restart during MFA login has the same effect.

**Remediation:**  
Store pending MFA challenges in the database (a `mfa_challenges` table with token, user_id, expires_at, used_at) instead of an in-memory map. This makes the flow restart-safe and cross-instance safe. Add an index on expires_at for cleanup.

**Verification:**  
- Replace `s.mfaPending` map with database-backed challenge storage.
- Write integration tests that start MFA login on one "instance" and complete it on another.
- Verify challenges expire and are single-use.

---

### FINDING 6  -  High: Argon2id Parameters at OWASP Minimum

**Component:** `backend/internal/auth/auth.go` (argonTime, argonMemory, argonThreads, argonKeyLen)  
**Component:** `backend/internal/crypto/backend.go` (deriveKey)

**Technical Explanation:**  
Argon2id parameters are set to `m=64MB, t=3, p=2` (64 MiB memory, 3 iterations, 2 threads, 32-byte key). These are the OWASP *minimum* recommended values as of 2024. For a CA platform protecting private keys, these should be higher to resist GPU/ASIC cracking attempts if the password hashes are ever exposed.

**Exploitation Scenario:**  
An attacker exfiltrates the `users.password_hash` column. With 64MB memory and only 3 iterations, a well-funded attacker can test millions of candidate passwords per second using GPU clusters, making weak passwords crackable in days or weeks.

**Remediation:**  
Increase parameters to at least `m=256MB, t=4, p=1` or higher, balancing security against deployment hardware constraints. Make these configurable via environment variables (`HORMOZ_ARGON2_MEMORY`, `HORMOZ_ARGON2_TIME`, `HORMOZ_ARGON2_THREADS`) so operators can tune for their infrastructure.

**Verification:**  
- Confirm constants are configurable and set to production-appropriate values.
- Benchmark hash generation on target hardware to ensure acceptable latency (< 500ms).
- Write a test verifying that hash parameters match the configured values.

---

### FINDING 7  -  High: Role Permissions Not Invalidated on Role Change

**Component:** `backend/internal/api/server.go` (authenticate → RolePermissions)  
**Component:** `backend/internal/api/handlers_misc.go` (handleUpdateUser)

**Technical Explanation:**  
When an administrator changes a user's role via `handleUpdateUser`, the user's JWT still contains the old role and permissions. The `authenticate` middleware calls `RolePermissions` on every request, so the new role *will* be picked up on the next request. However, sessions are not invalidated on role change, meaning a user whose role was downgraded retains an active session with the old JWT until it expires (default 12 hours).

**Exploitation Scenario:**  
An administrator revokes a user's "certificates.issue" permission (downgrades from operator to viewer). The user's existing JWT remains valid for up to 12 hours, during which they can still issue certificates.

**Remediation:**  
On any role or permission change, revoke all active sessions for that user (`RevokeAllUserSessions`). This forces re-authentication with the new role.

**Verification:**  
- Confirm `handleUpdateUser` calls `RevokeAllUserSessions` when the role changes.
- Write a test that changes a user's role and verifies their existing session is revoked.

---

### FINDING 8  -  High: Rate Limiter Is In-Memory Only

**Component:** `backend/internal/api/server.go` (rateLimiter struct, Middleware)

**Technical Explanation:**  
The rate limiter uses an in-memory `sync.Map`-like structure (`visitors map[string]*visitor`) protected by a `sync.Mutex`. This:
- Does not scale across multiple instances (each instance has its own counter, allowing N× the intended rate).
- Is lost on restart.
- Can grow unbounded (though a 50,000-entry cleanup exists, it's not a hard limit).
- Does not distinguish between API keys reliably (the comment acknowledges "reuse global for now, but tracked separately in real impl").

**Exploitation Scenario:**  
In a multi-instance deployment behind a load balancer, an attacker can send 20 RPS × N instances = N× the intended rate, effectively bypassing rate limits on login and certificate endpoints. This enables brute-force attacks and denial of service.

**Remediation:**  
Replace the in-memory limiter with a distributed rate limiter backed by Redis or the database (PostgreSQL/SQLite with atomic increments). Alternatively, document that single-instance deployment is required and add a deployment guard.

**Verification:**  
- Confirm rate limiter uses a shared store (Redis/DB) or that deployment documentation enforces single-instance.
- Test that rate limits are enforced consistently across multiple instances.

---

### FINDING 9  -  High: Database Migrations Use PostgreSQL-Specific Types

**Component:** `database/migrations/0001_init.sql`  
**Component:** `backend/internal/store/store.go` (Migrate)

**Technical Explanation:**  
Migration `0001_init.sql` uses PostgreSQL-specific types and syntax: `SERIAL`, `CITEXT`, `TIMESTAMPTZ`, `JSONB`, `BYTEA`, `pgcrypto`, `citext` extensions, `BIGSERIAL`. The code claims SQLite support (`file:` DSN prefix, `go-sqlite3` driver), but these types are not valid in SQLite. The `Migrate()` function will fail on SQLite.

**Exploitation Scenario:**  
An operator attempting to deploy with SQLite (as advertised in the "No Docker Required" / "SQLite for local development" documentation) will encounter migration failures. This forces all production deployments to PostgreSQL, increasing operational complexity and contradicting the documented architecture.

**Remediation:**  
Either:
1. Provide separate migration files for SQLite and PostgreSQL, selected at runtime based on the driver; or
2. Rewrite migrations to use ANSI SQL types supported by both (TEXT instead of JSONB/CITEXT/TIMESTAMPTZ, INTEGER instead of SERIAL/BIGSERIAL, BLOB instead of BYTEA).

**Verification:**  
- Run `Migrate()` against both SQLite and PostgreSQL test databases and confirm success.
- Add CI test that runs migrations against both drivers.

---

### FINDING 10  -  Medium: No Key Rotation Mechanism

**Component:** `backend/internal/crypto/backend.go` (NewSealer, MigratingSealer)  
**Component:** `backend/internal/config/config.go` (JWTSecret, KeyringSecret)

**Technical Explanation:**  
The JWT signing secret (`HORMOZ_JWT_SECRET`) and keyring encryption secret (`HORMOZ_KEYRING_SECRET`) are loaded once at startup and never rotated. There is no mechanism to:
- Rotate the JWT signing key without invalidating all sessions.
- Re-encrypt keyring-encrypted values with a new key.
- Maintain multiple key versions for backward compatibility during rotation.

**Exploitation Scenario:**  
If `HORMOZ_JWT_SECRET` is leaked, the attacker can forge arbitrary admin sessions indefinitely. There is no way to invalidate the old key without changing the environment variable and restarting (which invalidates all sessions  -  potentially desirable but not graceful). If `HORMOZ_KEYRING_SECRET` is leaked, all encrypted private keys in `issued_keys` and TOTP secrets are permanently compromised with no re-encryption path.

**Remediation:**  
Implement key versioning:
- JWT: Accept tokens signed by current and previous keys; key identifier (kid) in JWT header.
- Keyring: Store key version in the envelope; maintain old keys for decryption while sealing with the new key; provide a re-encryption command to migrate all values.

**Verification:**  
- Write a test that verifies tokens signed with the old key are still accepted during a grace period.
- Write a test that re-encrypts all keyring values with a new key and confirms old keys can no longer decrypt but new key can.

---

### FINDING 11  -  Medium: Session TTL Default of 12 Hours

**Component:** `backend/internal/config/config.go` (SessionTTL default 12*time.Hour)

**Technical Explanation:**  
The default session TTL is 12 hours. For a private CA platform that issues and manages TLS certificates, a 12-hour session window is excessive. If a session token is stolen (via XSS, browser compromise, or log leakage), the attacker has up to 12 hours of authenticated access.

**Exploitation Scenario:**  
An attacker steals a user's JWT via XSS or browser extension compromise. They have 12 hours to issue certificates, revoke domains, or modify CA configuration before the token expires.

**Remediation:**  
Reduce default session TTL to 1 hour (or 30 minutes for high-security deployments). Implement refresh tokens with rotation for longer-lived sessions. Make `HORMOZ_SESSION_TTL` configurable.

**Verification:**  
- Confirm default `HORMOZ_SESSION_TTL` is reduced to 1 hour.
- Verify tokens expire and require re-authentication after the TTL.

---

### FINDING 12  -  Medium: No Account Unlock Mechanism

**Component:** `backend/internal/store/queries.go` (RecordLoginFailure, locked_until)  
**Component:** `backend/internal/api/handlers_auth.go` (handleLogin)

**Technical Explanation:**  
When `failed_logins >= maxTries`, `locked_until` is set to `now() + window`. However, there is no automatic unlock check on subsequent login attempts beyond the timestamp comparison in `handleLogin` (`if user.LockedUntil != nil && user.LockedUntil.After(time.Now())`). More importantly, there is no admin-driven unlock, no self-service unlock, and no guaranteed expiry enforcement if the clock is skewed.

**Exploitation Scenario:**  
An attacker performs a credential stuffing attack, locking accounts. Legitimate users are locked out with no self-service recovery and no administrator interface to unlock them.

**Remediation:**  
- Add an admin endpoint to unlock accounts (`POST /api/v1/users/{id}/unlock`).
- Add a "unlock via email" flow similar to password reset.
- Ensure `RecordLoginSuccess` always clears `locked_until`.

**Verification:**  
- Write a test that locks an account, verifies login fails, then unlocks via admin endpoint and verifies login succeeds.

---

### FINDING 13  -  Medium: CORS Origin Reflection

**Component:** `backend/internal/api/server.go` (originAllowed, cors)

**Technical Explanation:**  
The CORS middleware reflects the `Origin` header back as `Access-Control-Allow-Origin` if it appears in `AllowedOrigins`. While `*` is rejected when credentials are used, the list is loaded from `HORMOZ_ALLOWED_ORIGINS` at startup and never validated for correctness. If an operator adds a malicious or overly broad origin, the platform will trust it.

**Exploitation Scenario:**  
A misconfigured `AllowedOrigins` includes `https://attacker.com`. The attacker's site can make authenticated requests to the Hormoz SSL API using the victim's stored JWT (if the frontend stores it in a way accessible to cross-origin requests, e.g., not in HttpOnly cookies  -  and indeed the frontend stores it in localStorage, making it accessible to JavaScript on the attacker's site via XSS).

**Remediation:**  
- Require explicit allowlist with exact-match only (already implemented) but add startup validation that origins are valid URLs with https scheme (except localhost for development).
- Consider moving session tokens to HttpOnly, SameSite=Strict cookies to eliminate CORS-based token theft.

**Verification:**  
- Write a test that verifies `originAllowed` rejects non-HTTPS origins (except localhost).
- Confirm `AllowedOrigins` is validated at config load time.

---

### FINDING 14  -  Medium: No Secrets Rotation / Re-Encryption Workflow

**Component:** `backend/internal/crypto/keyring.go`  
**Component:** `backend/internal/api/seal.go`

**Technical Explanation:**  
The keyring encrypts private keys (`issued_keys.encrypted_key`) and TOTP secrets (`users.totp_secret`). There is no command or API to re-encrypt these values when `HORMOZ_KEYRING_SECRET` changes. The `MigratingSealer` supports a fallback backend, but there is no operational procedure or tool to rotate the primary key and re-encrypt all stored values.

**Exploitation Scenario:**  
`HORMOZ_KEYRING_SECRET` is accidentally committed to a repository or logs. Rotating the environment variable does not re-encrypt existing values; new values use the new key but old values remain encrypted with the compromised key.

**Remediation:**  
Implement a `hz-admin rekey` command (or API endpoint) that:
1. Reads all sealed values.
2. Decrypts with the old key (fallback).
3. Re-encrypts with the new key.
4. Requires operator confirmation and logs the event.

**Verification:**  
- Write a test that rotates the keyring key and confirms all previously sealed values are decryptable with the new key and not with the old.

---

### FINDING 15  -  Medium: Audit Log Does Not Capture Request Bodies

**Component:** `backend/internal/api/server.go` (auditEvent)  
**Component:** `backend/internal/audit/audit.go`

**Technical Explanation:**  
The `auditEvent` function records action, resource, resourceID, status, IP, user agent, and details map  -  but does not include the HTTP request body. For a CA platform, this means sensitive operations (certificate issuance with domain names, password changes, key generation) are not fully auditable at the request level.

**Exploitation Scenario:**  
An administrator issues a certificate for an unauthorized domain. The audit log records "certificates.issue" but not which domain was requested, making forensic investigation incomplete.

**Remediation:**  
- Optionally capture sanitized request bodies in the audit `details` map (excluding passwords, private keys, secrets).
- Add an audit configuration flag to enable/disable body capture for performance.

**Verification:**  
- Write a test that triggers an auditable action and verifies the `details` JSON contains relevant request parameters (not secrets).

---

### FINDING 16  -  Medium: Build / Supply Chain Concerns

**Component:** `backend/go.mod` (go 1.18, go-sqlite3, golang.org/x/crypto v0.31.0)  
**Component:** `.github/workflows/ci.yml` (go-version 1.24 mismatch)

**Technical Explanation:**  
- `go.mod` declares `go 1.18` but CI uses Go 1.24. The code uses `log/slog` (Go 1.21+) and `crypto/ecdh` (Go 1.22+), which are not available in Go 1.18. This is a latent build failure.
- `github.com/mattn/go-sqlite3` is a CGO dependency, requiring a C compiler and introducing memory-safety risks (CVE history in SQLite C code).
- `golang.org/x/crypto v0.31.0` is relatively old (current is newer).

**Exploitation Scenario:**  
A security vulnerability in `go-sqlite3` or `golang.org/x/crypto` is disclosed. The pinned versions may not receive patches, and the go.mod/go version mismatch makes it unclear which toolchain is authoritative.

**Remediation:**  
- Update `go.mod` to `go 1.24` to match CI and code usage.
- Consider replacing `go-sqlite3` with `modernc.org/sqlite` (pure Go, no CGO) to eliminate CGO risk.
- Pin `golang.org/x/crypto` to the latest version and run `govulncheck` in CI (already configured).

**Verification:**  
- Run `go vet ./...` and `go build ./...` with Go 1.24.
- Run `govulncheck ./...` and confirm no vulnerabilities.
- Test SQLite operations with `modernc.org/sqlite` if migrated.

---

### FINDING 17  -  Low: HSTS Preload Directive Without Preload Registration

**Component:** `backend/internal/api/server.go` (securityHeaders)

**Technical Explanation:**  
The `Strict-Transport-Security` header includes `preload`, but `ca.hormoz-ssl.local` (or any deployment domain) is not in the Chrome HSTS preload list. The `preload` directive without preload registration can cause issues if the operator later wants to remove it (browsers cache the preload directive for a long time).

**Exploitation Scenario:**  
An operator deploys with `preload` and later needs to disable HTTPS (e.g., for internal testing). Browsers that cached the HSTS preload will refuse to connect over HTTP, causing denial of service until the cache expires or users clear it.

**Remediation:**  
- Remove `preload` from the default HSTS header unless the domain is officially registered in the HSTS preload list.
- Make HSTS directives configurable via environment variable.

**Verification:**  
- Confirm HSTS header does not include `preload` by default.
- Verify HSTS directives are configurable.

---

### FINDING 18  -  Low: Raw Error Strings in Some Responses

**Component:** Multiple handlers (handleLogin, handleChangePassword, handleMFAConfirm, etc.)

**Technical Explanation:**  
Some error paths return `err.Error()` directly to the client (e.g., `writeError(w, http.StatusInternalServerError, "internal_error", err.Error())`). This can leak internal implementation details, database error messages, or stack traces.

**Exploitation Scenario:**  
An attacker triggers database errors and observes the raw error messages to learn about the database schema, table names, or column structure (information disclosure for SQL injection refinement).

**Remediation:**  
- Replace all `err.Error()` in client-facing responses with generic messages.
- Log the full error server-side via `slog.Error` for debugging.
- Return only safe, user-facing messages to clients.

**Verification:**  
- Audit all `writeError` calls for raw `err.Error()` usage.
- Write a test that triggers error paths and confirms no internal details leak.

---

## Architectural Inconsistencies

| Document Claim | Actual Implementation | Risk |
|---|---|---|
| "SQLite support  -  Local development without PostgreSQL" | Migrations use PostgreSQL-only types; will fail on SQLite | Deployment failure |
| "No Docker Required  -  Standalone binary" | True, but requires PostgreSQL in production (SQLite migrations broken) | Operational complexity |
| "PKCS#11 support (YubiHSM, SoftHSM)" | Implemented in `crypto/backend.go` and `keyring_pkcs11.go` | Partially implemented, not tested |
| "Rate limiting per IP, per-endpoint, per-API-key" | In-memory only; API key limiting not fully implemented | Ineffective in production |
| "Session revocation on password change" | Implemented and functional | OK |

---

## Positive Findings

The following security controls are correctly implemented:

- **Argon2id password hashing** with policy enforcement (OWASP-aligned).
- **AES-256-GCM keyring** for encrypting private keys and TOTP secrets at rest.
- **JWT with session ID** and server-side session revocation checking on every request.
- **Session revocation** on password change and MFA disable.
- **Max concurrent sessions** with oldest-session revocation.
- **Rate limiting** with per-endpoint limits (single-instance effective).
- **CSP with nonces**, HSTS, security headers, CORS with credential awareness.
- **Audit logging** for sensitive operations.
- **MFA (TOTP)** with enrollment, confirmation, and disable flows.
- **ACME proxy** with external account binding verification.
- **Systemd service** with security hardening (NoNewPrivileges, ProtectSystem, etc.).
- **Installer** generates secure secrets and sets restrictive file permissions (600).

---

## Next Steps

The four audit documents (`ENGINEERING_AUDIT.md`, `SECURITY_REVIEW.md`, `ARCHITECTURE_REVIEW.md`, `REMEDIATION_ROADMAP.md`) will be created in `docs/`. Implementation of remediation will follow in Phase 2, starting with Critical and High severity findings.
