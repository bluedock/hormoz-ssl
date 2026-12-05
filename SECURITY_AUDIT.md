# Hormoz SSL Security Audit & Fix Plan

> Status note: this document records the audit and the state of every item.
> An item is marked done only where the code implements the fix and a test
> or a check covers it. The state was reviewed against the source on
> 2026-12-05.

## Critical Issues (Must Fix)

### 1. JWT & Session Security
- [x] **JWT secret entropy validation** - `config.hasHighEntropy()` requires a
  secret of at least 32 characters with enough variety
- [x] **Session tokens in localStorage** - the dashboard uses the HttpOnly
  `hormoz_session` cookie (`SameSite=Strict`, `Secure`), and the answer of
  the sign-in carries no token for the browser (`sessionResponse` in
  `handlers_auth.go`); command line clients still receive the token in the
  body
- [x] **No session invalidation on password change** - every session of the
  user is revoked on a password or MFA change; failures to revoke now cause
  the operation to fail with an error response (`handlers_auth.go:228-238`,
  `handlers_auth.go:356-366`, `mfa.go:152-158`)
- [x] **No maximum concurrent sessions** - `HORMOZ_MAX_SESSIONS_PER_USER`,
  default 10, the oldest session is revoked; DB errors during session count
  or revocation now fail the login instead of silently bypassing the limit
  (`handlers_auth.go:90-106`, `mfa_verify.go:90-108`)
- [x] **No key rotation** - `HORMOZ_JWT_SECRET_PREVIOUS` verifies the tokens
  of the previous key during one session lifetime (`auth.TokenIssuer`,
  test `TestJWTRotationAcceptsOldTokensOnlyDuringTheWindow`)
- [ ] **No session binding to device/fingerprint** - not implemented; the
  session is bound to the server-side session record and the cookie flags

### 2. Authentication & Authorization
- [x] **Weak password policy** - `auth.PasswordPolicy` with length,
  complexity and common pattern detection
- [x] **MFA challenge tokens in memory** - stored in the database and claimed
  atomically
- [x] **Rate limiting only on login** - a global bucket, per-endpoint
  buckets and a separate bucket per API key
- [x] **Per-API-key rate limiting** - the bucket is keyed by the hash of the
  key, so rotating the address does not reset it (test
  `TestRateLimiterUsesAPerAPIKeyBucket`)
- [x] **API key lifecycle** - keys carry `created_at`, `last_used_at`,
  `expires_at` and `revoked_at`; the use of a key is now recorded
  (`TouchAPIKey`), and the rotation procedure is documented in
  `docs/SECURITY.md`
- [ ] **Automatic expiry of old API keys** - expiry is set when the key is
  created, but no policy forces the operator to rotate
- [x] **MFA enforcement** - `HORMOZ_MFA_REQUIRED` enforces MFA enrollment
  for all accounts; login returns `mfa_enrollment_required` when MFA is
  required but not enrolled; MFA disable is blocked when policy requires it
  (`handlers_auth.go:82-92`, `mfa.go:127-133`, tests `TestMFAEnforcementLogin`,
  `TestMFADisableBlockedWhenRequired`)
- [x] **Password reset email delivery** - reset tokens are sent via SMTP when
  configured; tokens never returned in production responses; email errors
  logged but don't expose tokens (`handlers_auth.go:287-312`,
  `notify/password_reset.go`, test `TestPasswordResetEmail`)

### 3. Transport & Headers
- [x] **Missing HSTS header** - set by the API and by the proxy
- [x] **Missing Content-Security-Policy** - the API and the dashboard
  container set a CSP; the proxy sets one for the whole site
- [x] **Missing Referrer-Policy strictness** - `no-referrer`
- [x] **CORS allows credentials with origin reflection** - exact origin
  matching, no wildcard with credentials
- [x] **Session cookie without CSRF defence** - every state-changing request
  must carry `X-Requested-With: XMLHttpRequest`
- [ ] **No Certificate Transparency enforcement** - the platform runs its own
  transparency log; the public `Expect-CT` header does not apply to a
  private authority

### 4. Cryptography
- [x] **Software keyring derives the key weakly** - Argon2id with a
  per-deployment salt
- [x] **DNS provider tokens in the notes of a domain** - the token is sealed
  with the keyring before it is written, and a legacy plaintext token is
  resealed when it is read (`sealDNSNotes`, test
  `TestSealDNSNotesEncryptsTheCredential`)
- [x] **No verification of the authority** - the trust files of the platform
  verify the certificate of the authority, a broken trust file stops the
  service instead of falling back to the public trust store, and
  `HORMOZ_STEP_CA_CA_FINGERPRINT` pins the certificate of the authority
  (`ca.TLSConfig`, tests `TestTLSConfigRefusesUnusableTrustFiles` and
  `TestTLSConfigPinsTheCertificateOfTheAuthority`)
- [ ] **No encryption at rest for the database** - PostgreSQL runs inside the
  stack without encryption of the volume; a deployment that stores the data
  outside the host must enable the encryption of the disk
- [x] **Backups without authentication** - the archives use `age`
  (ChaCha20-Poly1305); there is no unauthenticated fallback; passphrase is
  now required from external source (`BACKUP_PASSPHRASE` or
  `BACKUP_PASSPHRASE_FILE`); no default fallback to file in backup directory

### 5. Input Validation & Injection
- [x] **Potential SQL injection in ListCertificates** - the limit and the
  offset are clamped integers, the queries are parameterised
- [x] **No request size limits** - the body of a request is bounded to 1 MiB
- [x] **No input sanitisation on domain names** - `ca.ValidateDomainName`
  rejects illegal labels, underscores, empty labels, numeric top level
  domains and misplaced wildcards; the domain endpoints use the same
  policy as the issuance (`ca/util_test.go`)
- [x] **ACME challenge token exposure** - the DNS-01 key authorisation is not
  written to the general log

### 6. Audit & Monitoring
- [x] **Incomplete audit logging** - sessions, MFA, passwords, keys and
  domains are audited
- [x] **No request ID propagation** - every response carries `X-Request-ID`,
  and the same identifier goes to the HTTP log and to the audit row
- [x] **No security event alerting** - lockouts and denied requests go to
  the notification address, throttled per event kind
- [ ] **No anomaly detection** - failed logins are counted and alerted, but
  there is no model that finds the unusual pattern

## High Priority Issues

### 7. Deployment & Architecture
- [x] **Complex multi-service deployment** - one Go binary with the
  dashboard embedded; SQLite serves the local development without any
  service
- [ ] **step-ca is an external dependency** - the CA is external by design;
  the platform is the management layer around it
- [x] **Docker required** - a standalone binary and a systemd unit exist; the
  production stack is Docker Compose
- [x] **Admin bootstrap password in the environment** - the installer
  generates it, stores it in `.env` with mode `0600` and never prints it

### 8. Frontend Security
- [x] **No CSP on the dashboard** - the API, the proxy and the dashboard
  container set one
- [x] **No security.txt** - `/.well-known/security.txt`
- [x] **Password autocomplete issues** - the attributes are set
- [x] **Third-party fonts** - removed; the dashboard uses the fonts of the
  system, so an authenticated session makes no request to a third party
- [x] **Destructive actions without a confirmation** - the revocation and the
  deletion ask first and disable the button while they run

### 9. Code Quality
- [x] **Error messages leak internals** - the answers carry generic
  messages, the details go to the log
- [x] **Inconsistent API versioning** - every endpoint lives under
  `/api/v1/`
- [ ] **No validation of the OpenAPI description** - the description is
  served from `/openapi.yaml`; no linter runs against it in the pipeline

### 10. Operational Security
- [x] **No backup encryption** - `age` archives, verified by checksum
- [x] **No key rotation procedure** - documented in `docs/SECURITY.md`
- [x] **No disaster recovery plan** - `docs/DISASTER-RECOVERY.md` and
  `scripts/verify-backup.sh` rehearse a restore
- [x] **Secrets present in Git history** - the TOTP seed, the EAB credential
  and the challenge state of the first release were removed from the history
  with `git filter-repo`. The credentials themselves must be rotated by the
  operator; removing them from the history does not revoke them.

## Remaining Work

1. Automatic expiry and rotation reminders for API keys
2. A linter for the OpenAPI description in the pipeline
3. Anomaly detection on the audit log
4. Encryption of the database volume for deployments that store the data
   outside the host
5. Session binding to the device
