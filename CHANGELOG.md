# Changelog

All notable changes to Hormoz SSL will be documented in this file.

## [Unreleased] - Security Audit Remediation

### History
- **Secrets in the history of Git:** the seed of the second factor, the
  credential of the external account binding, the state of the challenges and
  the certificates and the backup file of the proxy that were committed in the
  first release were removed from every commit with `git filter-repo`. The
  public certificates and the public key of the provisioner of the ssh stay.
  The credentials themselves must be rotated by the operator: removing them
  from the history does not revoke them.

### Build
- **Images:** the image of the API builds the dashboard and embeds it in the
  binary, so the build of the image no longer depends on a directory that is
  not part of the repository. The image of the agent of the ssh copies the
  certificate of the root from the directory where it really is. The pipeline
  builds every image of the stack.
- **Embedded dashboard:** the directory `backend/cmd/hormoz-api/dist` now holds
  a tracked placeholder (`.gitkeep`), so a fresh clone compiles and tests
  without the dashboard. The build (via `build.sh`, CI, or Dockerfile) replaces
  it with the real dashboard. If the binary is built without the dashboard, it
  still serves the API and answers dashboard routes with a clear 503 instead of
  a silent 404.

### Security fixes
- **Session cookies:** the dashboard now uses an HttpOnly `hormoz_session`
  cookie instead of `localStorage`; cookie-authenticated state-changing requests
  require `X-Requested-With: XMLHttpRequest` (CSRF defence).
- **Session revocation:** logout now revokes the server-side session and clears
  the cookie; revocation checks the JWT `sid` claim (the previous check was
  dead code).
- **Login flow:** session creation failure or existing-session revocation
  failure now aborts the login; a token is never issued when the session
  cannot be persisted (`handlers_auth.go`).
- **Password reset:** confirm flow uses an atomic single-use claim and rejects
  inactive users; reset tokens are no longer returned by the API unless
  `HORMOZ_DEV_RESET_TOKEN=true` (development only); reset tokens are sent via
  email when SMTP is configured; tokens never returned in production responses;
  email errors logged but do not expose tokens (`handlers_auth.go`,
  `notify/password_reset.go`).
- **MFA:** challenges are claimed atomically and released on a wrong code;
  enrolment requires re-authentication when MFA is already enabled; status and
  MFA state are re-checked on verification; all sessions are revoked after a
  change; **MFA enforcement**: `HORMOZ_MFA_REQUIRED` enforces MFA enrollment
  for all accounts; login returns `mfa_enrollment_required` when MFA is
  required but not enrolled; MFA disable is blocked when policy requires it
  (`handlers_auth.go`, `mfa.go`).
- **TOTP:** fixed the verification window (`-Skew..+Skew`) and added tests.
- **EAB:** single-use bindings are claimed atomically (no TOCTOU); the proxy
  only checks `new-account`.
- **API keys:** scopes are intersected at creation and re-checked against the
  owner's current role at authentication.
- **Authorization:** fixed the ACME account IDOR check and bound SSH
  principals to the calling user (admin `*` only for other users).
- **Certificate profiles:** removed a shared mutable profile field that caused a
  race; the profile is now passed explicitly.
- **Keyring:** the software backend now uses the derived secret (not an empty
  string), persists a stable Argon2id salt, and the PKCS#11 backend uses
  encrypt-then-MAC with a token-derived HMAC key (padding oracle closed).
- **CRL:** numbers are monotonically increasing (were constant `1`); a missing
  CA token is an error instead of an empty signed CRL; negative `max-age` is
  clamped.
- **Panics:** guarded short response bodies in the SSH agent, DNS provider and
  `hz-ssh-agent`.
- **Logging:** DNS-01 key authorizations are no longer logged at Info.
- **Rate limiting:** fixed the first-request bypass; reset endpoints are
  limited. The per-API-key bucket is now a real, separate token bucket keyed
  by the hash of the key (100 rps, burst 200), independent of the client IP.
- **JWT rotation:** `HORMOZ_JWT_SECRET_PREVIOUS` verifies tokens from before a
  rotation for one session lifetime; new tokens use only the current secret.
- **Metrics:** `/metrics` is no longer public: the proxy answers 404 and the
  API accepts only private-network peers, optionally gated by
  `HORMOZ_METRICS_TOKEN`.
- **Request IDs:** every response carries `X-Request-ID`; the same ID is in
  the structured HTTP log and the audit row.
- **Security notifications:** lockouts and authentication/permission denials
  go to the configured notification address, throttled per event kind.
- **DNS credentials:** provider tokens are sealed with the keyring before the
  domain notes are written; legacy plaintext tokens are resealed on use.
- **Domain validation:** underscores and other illegal label characters are
  rejected; wildcard and IP literals follow the certificate policy.
- **Backups:** archives use `age` AEAD encryption with no unauthenticated
  fallback; passphrase source is now configurable via `BACKUP_PASSPHRASE_FILE`
  for secure external storage; `scripts/verify-backup.sh` rehearses a restore
  and parses a restored certificate. Legacy `.enc` restores need an explicit
  opt-in.
- **Route matching:** exact matching for `/metrics` and `/openapi.yaml` to
  prevent prefix-based exposure of internal endpoints.

- **CA connection:** the trust files of the authority are mandatory when
  they are configured: a missing or broken file stops the service instead of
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

### Installer and scripts
- `frontend/public/install.sh`: mandatory `HORMOZ_CA_FINGERPRINT` pin; input
  allowlisting; quoted heredoc for the generated renewal script (removed a root
  RCE); safe file removal instead of `rm -rf`.
- `install-universal.sh`: mandatory checksum verification; logs go to stderr;
  the admin password is no longer printed.
- `install.sh`: `.env` created with `umask 077` and `chmod 600`; bootstrap
  password not printed.
- `ca/init-root.sh`: the intermediate key has its own passphrase (no shared
  root passphrase). `ca/init-intermediate.sh`: `0700` work dirs, `0600`
  password files, validated `HORMOZ_CA_DNS`.
- `scripts/restore.sh`: validates the scratch DB name and uses
  `tar --no-absolute-names`. `scripts/backup.sh`: honest CBC warning.
  `scripts/security-scan.sh`: fixed the broken secret check and now exits
  non-zero on failures.
- `scripts/*.sh`: use `--cacert` instead of `-k`, send bodies on stdin, and
  `hz-unseal -` reads from stdin so secrets never appear in argv.
- CI: OpenAPI spec validation added to pipeline; validates YAML syntax,
  required sections (info, paths, components, securitySchemes), and path count
  (`.github/workflows/ci.yml`).

### Build and packaging
- `CGO_ENABLED=0` builds work (build tags + PKCS#11 stub).
- `build.sh` now copies `frontend/dist` into `backend/cmd/hormoz-api/dist`
  before building, so the embedded dashboard is never stale.
- Removed leaked files from the working tree and added `.gitignore` entries:
  `.admin-totp-*`, `.state/`, `deployment/caddy/certs/*.crt`.

### Documentation
- Rewrote `README.md` to match the implementation and added an honest
  feature-status and known-limitations section.
- Corrected false claims in `SECURITY_AUDIT.md`.

## [1.0.0] - 2026-12-02 - Security Hardening & Local-First Architecture

### Security Enhancements

#### Authentication & Session Management
- **Argon2id password hashing** - Replaced basic length check with memory-hard Argon2id (3 iterations, 64MB, 2 threads)
- **Configurable password policy** - Minimum length, uppercase, lowercase, numbers, symbols, common pattern detection
- **JWT with session tracking** - Embedded session IDs, server-side validation via database
- **Session revocation** - Automatic revocation on password change, MFA disable, admin action
- **Max concurrent sessions** - Configurable limit (default 10), oldest session revoked when exceeded
- **HttpOnly cookie ready** - Superseded in the unreleased security audit: the dashboard now uses an HttpOnly cookie (no localStorage)

#### Rate Limiting
- **Global rate limiting** - Token bucket per IP (configurable RPS/burst)
- **Per-endpoint limits** - Stricter limits for auth endpoints (/login, /mfa/verify, /password)
- **Per-API-key limits** - Not implemented: removed in the unreleased audit (keys share global/per-endpoint buckets)
- **Automatic cleanup** - Expired entries removed periodically

#### Transport Security
- **HSTS** - `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- **Content Security Policy** - Nonce-based script execution, CSP Report-Only mode
- **Security Headers** - X-Frame-Options, X-Content-Type-Options, Referrer-Policy, Permissions-Policy, COOP, CORP
- **CORS Hardening** - Exact origin matching, no wildcard with credentials

#### Cryptography
- **Argon2id key derivation** - Replaced SHA256 for software keyring encryption keys
- **AES-256-GCM keyring** - Authenticated encryption for all stored secrets
- **PKCS#11 support** - Hardware token integration (SoftHSM, YubiHSM, etc.)

#### Audit & Monitoring
- **Comprehensive audit logging** - All sensitive operations (auth, sessions, MFA, passwords, rate limits)
- **Security.txt** - `/.well-known/security.txt` for vulnerability disclosure
- **CSP Violation Reporting** - `/api/v1/csp-report` endpoint for monitoring

### Architecture Changes

#### Local-First Design
- **Single binary** - Go binary with embedded React frontend (`embed.FS`)
- **SQLite support** - Local development without PostgreSQL (`file:hormoz.db`)
- **PostgreSQL ready** - Production deployments with full PostgreSQL support
- **No Docker required** - Standalone binary, systemd service file provided

#### Deployment
- **Install script** - Generates secure secrets, builds everything, outputs credentials once
- **Systemd service** - Hardened service with security sandboxing
- **Build script** - Automated build with embedded assets

### Frontend Improvements
- **Minimal, accessible UI** - No animations, dark/light mode, keyboard navigation
- **Security attributes** - Proper autocomplete, CSP-compatible
- **Removed i18n complexity** - English only (Persian can be added via config)
- **Embedded in binary** - Single deployment artifact

### Configuration
- **Secure defaults** - All secrets generated with `openssl rand -base64 48`
- **Environment-based** - All settings via `.env` file
- **Password policy config** - `HORMOZ_MIN_PASSWORD_LENGTH`, `HORMOZ_REQUIRE_*` variables
- **Rate limit config** - `HORMOZ_RATE_LIMIT_RPS`, `HORMOZ_RATE_LIMIT_BURST`, `HORMOZ_MAX_SESSIONS_PER_USER`

### Code Quality
- **Parameterized queries** - All SQL uses placeholders, LIMIT/OFFSET clamped
- **Request size limits** - JSON body limited to 1MB via `MaxBytesReader`
- **Error handling** - Generic user-facing errors, detailed internal logs
- **Structured logging** - JSON format with consistent fields

---

## Migration Notes

### Breaking Changes
1. **JWT token format** - Now includes `sid` (session ID) claim
2. **Password hashing** - Existing Argon2id hashes compatible, new hashes use updated parameters
3. **Session management** - Requires database migration for `sessions` table (auto-applied)
4. **Keyring derivation** - **INCOMPATIBLE** - Existing sealed values cannot be decrypted with new Argon2id derivation
   - Action required: Re-seal all secrets or migrate with fallback

### Keyring Migration
The keyring key derivation changed from SHA256 to Argon2id. This is a **breaking change** for existing deployments:

```bash
# Option 1: Re-seal all secrets (recommended for new deployments)
# Option 2: Use fallback in MigratingSealer (add software backend as fallback)
# Option 3: Set HORMOZ_KEYRING_BACKEND=pkcs11 with hardware token
```

For existing deployments, the `MigratingSealer` can be configured with both backends to decrypt old values while sealing new ones with Argon2id.

### Database
- SQLite: Auto-migrates on first run
- PostgreSQL: Auto-migrates on first run
- New tables: `sessions` (for session tracking)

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