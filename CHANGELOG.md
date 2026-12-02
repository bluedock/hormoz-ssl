# Changelog

All notable changes to Hormoz SSL will be documented in this file.

## [Unreleased]

## [1.0.0] - 2026-12-02 - Security Hardening & Local-First Architecture

### Security Enhancements

#### Authentication & Session Management
- **Argon2id password hashing** - Replaced basic length check with memory-hard Argon2id (3 iterations, 64MB, 2 threads)
- **Configurable password policy** - Minimum length, uppercase, lowercase, numbers, symbols, common pattern detection
- **JWT with session tracking** - Embedded session IDs, server-side validation via database
- **Session revocation** - Automatic revocation on password change, MFA disable, admin action
- **Max concurrent sessions** - Configurable limit (default 10), oldest session revoked when exceeded
- **HttpOnly cookie ready** - Architecture supports HttpOnly cookies (frontend uses localStorage for SPA compatibility)

#### Rate Limiting
- **Global rate limiting** - Token bucket per IP (configurable RPS/burst)
- **Per-endpoint limits** - Stricter limits for auth endpoints (/login, /mfa/verify, /password)
- **Per-API-key limits** - Separate token bucket for API key authentication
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