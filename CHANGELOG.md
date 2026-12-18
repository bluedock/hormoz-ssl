## [1.2.2] - 2026-12-18

### Security hardening and deployment fixes (Phase A)

- Removed the hardcoded deployment address (109.70.74.40) from the compose
  file, the Caddyfile, the onboarding script and the docs. The public
  address and the ACME URL are now required settings; `install.sh` takes
  the address of the authority with `--ca-url` or `HORMOZ_CA_URL`.
- `bootstrap.sh` requires `HORMOZ_PUBLIC_IP` and generates a stable
  `HORMOZ_KEYRING_SALT` and the public ACME URL. New `scripts/check-env.sh`
  checks `.env` for completeness and leftover template placeholders.
- The API rejects any secret that still carries the `CHANGE_ME` placeholder.
- The software keyring refuses to start without `HORMOZ_KEYRING_SALT`,
  accepts standard and raw base64, and requires at least 16 bytes. A
  runtime-generated salt is no longer used, so values sealed by an earlier
  boot stay openable.
- Removed the committed CA material (`ca/trust`, `provisioner_jwk.json`);
  the ssh-agent now trusts the root at run time, so images build from a
  fresh clone.
- Carries the debugged fixes for EAB release on failed account binding,
  OCSP body reading, DNS credential sealing, the rate-limit bucket,
  MFA enrollment hardening, API-key and lockout checks, the transparency
  log, Argon2 bounds, PKCS#11 padding and timeout guards.

## [1.2.1] - 2026-12-14

### Fixes and cleanup

- Cleaned garbled characters and control characters from scripts, docs, and UI text.
- Fixed installer/build script output to use plain ASCII markers.
- build.sh now uses the git tag as the default version when VERSION is not set.
- Bumped reported product version to 1.2.1.
- Updated README install example to the current release tag.

## [1.2.0] - 2026-12-09

### Security Hardening & Bug Fixes

- **MFA (V1-V4, S1) Hardening:**
  - V1: MFA challenge claimed atomically with session write; audit trail preserved
  - V2: MFA columns moved to new migration (0009); applied migrations guarded
  - V3: Code step stored on user; replay prevented even with new challenge
  - V4: Wrong MFA code counts as failed login; locked account refused
  - S1: Recovery codes replace authenticator when phone lost; enrolment requires password; admin reset of second factor

- **Rate Limiting (G2):**
  - Hardened client IP extraction, session tracking, and enumeration resistance
  - Per-API-key bucket (default 100 rps, burst 200) with scopes intersected at creation

- **Security Fixes:**
  - Password reset: atomic single-use claim, inactive users rejected, tokens not returned in API responses
  - EAB: Single-use bindings claimed atomically (no TOCTOU)
  - Keyring: Argon2id derivation with stable salt; PKCS#11 uses encrypt-then-MAC (padding oracle closed)
  - CRL: Monotonically increasing numbers; missing CA token is error; negative max-age clamped
  - JWT rotation: HORMOZ_JWT_SECRET_PREVIOUS for one session lifetime
  - Metrics endpoint gated to private networks or HORMOZ_METRICS_TOKEN
  - Request IDs on every response (X-Request-ID) with structured logs and audit rows
  - Security notifications for lockouts and auth/permission denials (throttled)
  - DNS credentials sealed with keyring before domain notes written
  - Domain validation: illegal label characters rejected; wildcard/IP literals follow cert policy

- **Database Portability (B1):**
  - Embedded migrations read from correct directory
  - SQLite: pure now() function, TIMESTAMP columns, ascending  placeholders
  - PostgreSQL-only syntax replaced with portable forms
  - Migration hash manifest + CI guard against changes

- **Bug Fixes:**
  - Reset token claim rolled back when no row affected
  - Authentication, MFA, reset, and SMTP bugs repaired
  - Dead code, unused config, and filler comments removed (C1-C2 cleanup)
  - Login session persistence, exact route matching, backup passphrase handling

- **Build & CI:**
  - CGO_ENABLED=0 builds work (build tags + PKCS#11 stub)
  - build.sh copies frontend/dist into backend/cmd/hormoz-api/dist
  - Product version wired to 1.2.0 (reported by /metrics and startup log)
  - Pipeline runs tests on SQLite and PostgreSQL

- **Documentation:**
  - CHANGELOG.md, README.md, docs/CHANGES.md updated
  - API.md documents new endpoints (/auth/mfa/recovery, /users/{id}/mfa/reset, recovery codes)
  - Security audit and architecture reviews documented

### Migration Notes

#### Breaking Changes

1. **Keyring derivation** - Changed from SHA256 to Argon2id (INCOMPATIBLE)
   - Existing sealed values cannot be decrypted with new derivation
   - Options: Re-seal all secrets, use MigratingSealer fallback, or use PKCS#11

2. **JWT token format** - Now includes \sid\ (session ID) claim

3. **Password hashing** - Updated Argon2id parameters

4. **Session management** - Requires database migration for \sessions\ table (auto-applied)

5. **Database migrations** - New tables: \sessions\, \mfa_challenges\, \mfa_enrollment_tokens\, \mfa_recovery_codes\

#### Keyring Migration

The keyring key derivation changed from SHA256 to Argon2id. This is a **breaking change** for existing deployments:

```bash
# Option 1: Re-seal all secrets (recommended for new deployments)
# Option 2: Use fallback in MigratingSealer (add software backend as fallback)
# Option 3: Set HORMOZ_KEYRING_BACKEND=pkcs11 with hardware token
\\\

For existing deployments, the \MigratingSealer\ can be configured with both backends to decrypt old values while sealing new ones with Argon2id.

#### Database

- SQLite: Auto-migrates on first run
- PostgreSQL: Auto-migrates on first run
- New migrations: 0008-0011 for MFA hardening and recovery codes

# Changelog

All notable changes to Hormoz SSL will be documented in this file.

## [1.0.0] - 2026-12-06

### Security Fixes (from the audit remediation)

- **Session cookies:** the dashboard now uses an HttpOnly `hormoz_session`
  cookie instead of `localStorage`; cookie-authenticated state-changing requests
  require `X-Requested-With: XMLHttpRequest` (CSRF defence).
- **Session revocation:** logout now revokes the server-side session and clears
  the cookie; revocation checks the JWT `sid` claim (the previous check was
  dead code).
- **Login flow:** session creation failure or existing-session revocation
  failure now aborts the login; a token is never issued when the session
  cannot be persisted.
- **Password reset:** confirm flow uses an atomic single-use claim and rejects
  inactive users; reset tokens are no longer returned by the API unless
  email when SMTP is configured; tokens never returned in production responses;
  email errors logged but do not expose tokens.
- **MFA (V1 - V4, S1):**
  - V1: the challenge of the second factor is claimed and the session is
    written in one transaction; the failure counter of the challenge is raised
    in the same statement that kills it; a wrong code cannot be replayed.
  - V2: the columns of the brute-force and replay protection moved into a new
    migration (0009), the applied migrations are restored, and the pipeline
    fails when a migration that ran before changes.
  - V3: `mfa.VerifyStep` returns the time step of the code; the step is stored
    on the user and a step that is not newer is refused, so a code cannot be
    replayed even with a new challenge.
  - V4: a wrong code of the second factor is also a failed attempt of the
    login, so the account is locked when the limit is reached; a locked or
    disabled account cannot finish the login.
  - S1: recovery codes replace the code of the authenticator app when the
    phone is gone; enrolment requires the password so a stolen session alone
    cannot change the second factor; an administrator resets the second factor
    of a user when no recovery code is left (revokes sessions, deletes codes).
- **EAB:** single-use bindings are claimed atomically (no TOCTOU); the proxy
  only checks `new-account`.
- **API keys:** scopes are intersected at creation and re-checked against the
  owner's current role at authentication; per-API-key rate limiting is
  implemented (default 100 rps, burst 200).
- **Authorization:** fixed the ACME account IDOR check and bound SSH
  principals to the calling user (admin `*` only for other users).
- **Certificate profiles:** removed a shared mutable profile field that caused a
  race; the profile is now passed explicitly.
- **Keyring:** the software backend uses the derived secret, persists a stable
  Argon2id salt, and the PKCS#11 backend uses encrypt-then-MAC with a
  token-derived HMAC key (padding oracle closed).
- **CRL:** numbers are monotonically increasing (were constant `1`); a missing
  CA token is an error instead of an empty signed CRL; negative `max-age` is
  clamped.
- **Panics:** guarded short response bodies in the SSH agent, DNS provider and
  `hz-ssh-agent`.
- **Logging:** DNS-01 key authorizations are no longer logged at Info.
- **Rate limiting:** fixed the first-request bypass; reset endpoints are
  limited; per-API-key bucket is a real, separate token bucket keyed by the
  hash of the key.
- **JWT rotation:** `HORMOZ_JWT_SECRET_PREVIOUS` verifies tokens from before a
  rotation for one session lifetime; new tokens use only the current secret.
- **Metrics:** `/metrics` is gated: it answers only private-network peers,
  optionally gated by `HORMOZ_METRICS_TOKEN`.
- **Request IDs:** every response carries `X-Request-ID`; the same ID is in
  the structured HTTP log and the audit row.
- **Security notifications:** lockouts and authentication/permission denials
  go to the configured notification address, throttled per event kind.
- **DNS credentials:** provider tokens are sealed with the keyring before the
  domain notes are written; legacy plaintext tokens are resealed on use.
- **Domain validation:** underscores and other illegal label characters are
  rejected; wildcard and IP literals follow the certificate policy.
- **Backups:** archives use `age` AEAD encryption with no unauthenticated
  fallback; passphrase source is configurable via `BACKUP_PASSPHRASE_FILE`
  for secure external storage; `scripts/verify-backup.sh` rehearses a restore
  and parses a restored certificate. Legacy `.enc` restores need an explicit
  opt-in.
- **Route matching:** exact matching for `/metrics` and `/openapi.yaml` to
  prevent prefix-based exposure of internal endpoints.
- **CA connection:** the trust files of the authority are mandatory when they
  are configured: a missing or broken file stops the service instead of
  falling back to the public trust store. `HORMOZ_STEP_CA_CA_FINGERPRINT`
  pins the serving certificate of the authority.
- **Session token:** the answer of the sign-in carries no token to the
  dashboard any more; the session lives in the HttpOnly cookie alone. The
  command line clients keep receiving the token in the body.
- **API key lifecycle:** the use of a key is recorded, so an operator can
  see which credentials are still in use and rotate the old ones.
- **Dashboard:** a request that comes back with 401 sends the operator back
  to the sign-in page, a failed request is shown as an error instead of an
  empty list, the destructive actions ask before they run, the language
  switch works, and the fonts of the system replace the fonts of a third
  party.

### Build and packaging

- `CGO_ENABLED=0` builds work (build tags + PKCS#11 stub).
- `build.sh` copies `frontend/dist` into `backend/cmd/hormoz-api/dist`
  before building, so the embedded dashboard is never stale.
- The product version is 1.0.0 and is reported by `/metrics` and the log line
  at start-up.
- Removed leaked files from the working tree and added `.gitignore` entries:
  `.admin-totp-*`, `.state/`, `deployment/caddy/certs/*.crt`.

### Database portability (B1)

- The embedded migrations are read from the correct directory (they were read
  from `.` before, so no migration ever ran).
- SQLite registers a pure `now()` function returning the standard timestamp
  format; the columns that hold a point in time are declared as `TIMESTAMP`
  so `go-sqlite3` parses them into `time.Time`.
- PostgreSQL-only syntax (`::cast`, `ILIKE`, `interval`, `FOR UPDATE`,
  `DISTINCT ON`, `jsonb`, `array_agg`, `string_agg`, `LATERAL`) is replaced
  with portable forms; intervals are computed in Go.
- The SQLite driver binds numbered parameters in the order of their first
  appearance; every statement now uses strictly ascending `$N` placeholders.
- A test guards the statements of the backend against PostgreSQL-only
  constructs and non-ascending placeholders.
- The pipeline runs the test suite on SQLite and PostgreSQL.
- A manifest of the hashes of the migrations and a CI step that fails when an
  applied migration changes.

### Documentation

- Rewrote `README.md` to match the implementation and added an honest
  feature-status and known-limitations section.
- Corrected false claims in `SECURITY_AUDIT.md`.
- `docs/API.md` documents the new endpoints (`/auth/mfa/recovery`,
  `/users/{id}/mfa/reset`, recovery codes on enrolment).

### Migration Notes

#### Breaking Changes

1. **JWT token format**  -  Now includes `sid` (session ID) claim
2. **Password hashing**  -  Existing Argon2id hashes compatible, new hashes use
   updated parameters
3. **Session management**  -  Requires database migration for `sessions` table
   (auto-applied)
4. **Keyring derivation**  -  **INCOMPATIBLE**  -  Existing sealed values cannot be
   decrypted with new Argon2id derivation
   - Action required: Re-seal all secrets or migrate with fallback

#### Keyring Migration

The keyring key derivation changed from SHA256 to Argon2id. This is a
**breaking change** for existing deployments:

```bash
# Option 1: Re-seal all secrets (recommended for new deployments)
# Option 2: Use fallback in MigratingSealer (add software backend as fallback)
# Option 3: Set HORMOZ_KEYRING_BACKEND=pkcs11 with hardware token
```

For existing deployments, the `MigratingSealer` can be configured with both
backends to decrypt old values while sealing new ones with Argon2id.

#### Database

- SQLite: Auto-migrates on first run
- PostgreSQL: Auto-migrates on first run
- New tables: `sessions` (for session tracking), `mfa_challenges`,
  `mfa_enrollment_tokens`, `mfa_recovery_codes`

---

## Security Checklist for Deployment

- [ ] Generate all secrets with `openssl rand -base64 48`
- [ ] Set `HORMOZ_ALLOWED_ORIGINS` to exact dashboard URL
- [ ] Use PostgreSQL with `sslmode=require` for production
- [ ] Configure reverse proxy with valid TLS certificates
- [ ] Set up log aggregation and monitoring
- [ ] Configure backup encryption for database
- [ ] Review and adjust rate limits for your traffic
- [ ] Set up CSP violation monitoring
- [ ] Configure security.txt contact information
- [ ] Test session revocation on password/MFA change
- [ ] Verify audit log completeness

