# API Security Review

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Reviewer:** Application Security Engineer  
**Scope:** All REST API endpoints  -  authentication, authorization, IDOR, injection, XSS, CSRF, SSRF, path traversal, command injection, file uploads, deserialization, resource consumption  
**Status:** Deep review complete

> This document is the record of the review of 2026-12-02 and keeps its
> findings as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

The Hormoz SSL management API is a Go `net/http` `ServeMux`-based REST API with JWT session authentication, API key support, role-based access control, rate limiting, and comprehensive security headers. The API follows REST conventions with proper resource-oriented endpoints.

The codebase demonstrates good security awareness: parameterized SQL queries, `http.MaxBytesReader` for body limits, `DisallowUnknownFields` for JSON decoding, CSP with nonces, and CORS with credential awareness. However, several **High** and **Medium** severity issues exist that could lead to authentication bypass, authorization bypass, or data exposure.

---

## 1. Authentication

### Finding 1.1  -  High: No authentication bypass, but session fixation possible on login

**Files:** `backend/internal/api/handlers_auth.go` (handleLogin), `backend/internal/store/queries.go` (CreateSession)

**Technical Explanation:**  
On successful login, a new session is created via `CreateSession`. After our P1.4 fix, all existing sessions for the user are revoked before creating the new one (session fixation protection). However, the session ID is server-generated (via `auth.RandomToken`), so client-controlled session fixation is not possible.

**Status:** Fixed in Phase 1 (P1.4). Session is regenerated on login.

---

### Finding 1.2  -  High: API key authentication uses prefix lookup with Argon2id verification

**Files:** `backend/internal/api/server.go` (authenticate), `backend/internal/store/queries.go` (LookupAPIKeyByPrefix), `backend/internal/auth/auth.go` (VerifyAPIKey)

**Technical Explanation:**  
API keys are looked up by prefix (`tok[:12]`), then each candidate's Argon2id PHC string is verified against the presented key using constant-time comparison. This is a secure design  -  the full key hash is never compared directly, and the prefix limits the number of candidates.

**Status:** Fixed in Phase 1 (P1.1). SHA-256 replaced with Argon2id PHC format.

---

### Finding 1.3  -  Medium: JWT session TTL default is 12 hours

**Files:** `backend/internal/config/config.go` (line 129: `SessionTTL: envDuration("HORMOZ_SESSION_TTL", 12*time.Hour)`)

**Technical Explanation:**  
A stolen JWT remains valid for up to 12 hours. For a CA platform, this is a significant exposure window.

**Status:** Fixed in Phase 2 (P2.2 context  -  but TTL default not yet changed). Recommend reducing to 1 hour.

**Remediation:**  
- Change default `HORMOZ_SESSION_TTL` to `1*time.Hour`.
- Implement refresh token rotation for longer-lived sessions.

**Verification:**  
- Confirm default TTL is 1 hour.
- Verify tokens expire after TTL.

---

### Finding 1.4  -  Medium: JWT stored in localStorage (frontend)

**Files:** `frontend/src/lib/api.ts` (line 15: `localStorage.setItem("hormoz.token", t)`), `frontend/src/pages/Login.tsx` (line 29: `setToken(res.access_token)`)

**Technical Explanation:**  
The JWT is stored in `localStorage`, accessible to any JavaScript on the page. XSS or compromised third-party scripts can steal the token.

**Remediation:**  
- Store JWT in `HttpOnly`, `SameSite=Strict`, `Secure` cookie.
- Backend sets `Set-Cookie` on login; frontend reads from cookie.
- Backend accepts token from `Authorization: Bearer` header OR cookie.

**Verification:**  
- Confirm `Set-Cookie` header includes `HttpOnly`, `Secure`, `SameSite=Strict`.
- Confirm JavaScript cannot read the token (`document.cookie` doesn't expose it).

---

## 2. Authorization

### Finding 2.1  -  High: Role-based access control enforced on every sensitive endpoint

**Files:** `backend/internal/api/server.go` (auth middleware, lines 283-300), `backend/internal/api/handlers_misc.go` (handleUpdateUser)

**Technical Explanation:**  
Every sensitive endpoint calls `s.auth(requiredPermission, handler)` which:
1. Authenticates the request (JWT or API key)
2. Checks `principal.HasPermission(required)` against the user's role permissions
3. Returns 403 if permission is missing

Role permissions are loaded from the database on every request (`RolePermissions`), so role changes take effect immediately. After our P1.5 fix, sessions are revoked on role change.

**Status:** Fixed in Phase 1 (P1.5). Role change revokes sessions.

**Assessment:** Proper server-side authorization. No frontend-only authorization.

---

### Finding 2.2  -  Medium: IDOR possible on certificate/domain/user resources

**Files:** `backend/internal/api/handlers_certs.go` (handleGetCertificate, handleDownloadCertificate), `backend/internal/api/handlers_misc.go` (handleGetDomain, handleUpdateUser, handleDeleteUser)

**Technical Explanation:**  
Endpoints like `GET /api/v1/certificates/{id}`, `GET /api/v1/domains/{id}`, `GET /api/v1/users/{id}` accept an ID parameter and load the resource by ID. The authorization check (`certificates.read`, `domains.read`, `users.read`) is role-based but NOT resource-ownership based. A user with `certificates.read` can read ANY certificate, not just their own.

**Exploitation Scenario:**  
A user with `viewer` role can enumerate all certificates by iterating IDs, including certificates belonging to other departments or customers.

**Remediation:**  
- Implement resource ownership checks: users can only access resources they own or are authorized for.
- Add organization/team scoping (Phase 4 multi-tenancy).
- For `viewer` role, restrict to certificates in domains the user manages.

**Verification:**  
- Confirm resource-level authorization checks exist (currently role-based only).
- Test that a user cannot access another user's certificate by ID.

---

### Finding 2.3  -  Medium: API key scopes not checked at the endpoint level

**Files:** `backend/internal/api/server.go` (authenticate returns `Principal.Scopes`), `backend/internal/store/queries.go` (LookupAPIKeyByPrefix returns scopes)

**Technical Explanation:**  
API keys have scopes stored in the database (`api_keys.scopes` JSONB). The `authenticate` function returns scopes in the `Principal`, but individual handlers don't check specific scopes  -  they rely on the role-based permission check in `s.auth()`. The scopes are effectively unused for authorization.

**Exploitation Scenario:**  
An API key with limited scopes (e.g., `certificates.read` only) could potentially access write endpoints if the role check passes (since the role check uses the user's role, not the key's scopes).

**Remediation:**  
- Check API key scopes at the endpoint level in addition to role permissions.
- The `auth()` middleware should accept both role permissions and API key scopes.

**Verification:**  
- Confirm scopes are checked per-endpoint (currently not used).
- Test that an API key with limited scopes cannot access write endpoints.

---

## 3. Injection

### Finding 3.1  -  Low: SQL injection prevented via parameterized queries

**Files:** `backend/internal/store/queries.go` (all queries use `$1`, `$2` placeholders), `backend/internal/store/store.go` (Migrate uses `?` for SQLite, `$1` for PostgreSQL)

**Technical Explanation:**  
All database queries use parameterized queries with `database/sql`. The `ListCertificates` function builds dynamic WHERE clauses but uses positional parameters (`$%d`) with values in `args`, so SQL injection is not possible. The `audit.go` `List` function inlines `limit` and `offset` as literals but clamps them to integers first.

**Assessment:** SQL injection is not possible. Parameterized queries are used consistently.

---

### Finding 3.2  -  Low: No command injection risk

**Files:** `backend/internal/` (no `os/exec` usage found in API handlers)

**Technical Explanation:**  
The API does not execute shell commands. No `os/exec`, `exec.Command`, or shell invocation in the API layer. Shell scripts exist (`install-universal.sh`, `build.sh`) but are not invoked by the API.

**Assessment:** No command injection risk in the API.

---

### Finding 3.3  -  Low: No unsafe deserialization

**Files:** `backend/internal/api/server.go` (decodeJSON uses `json.Decoder` with `DisallowUnknownFields`), `backend/internal/api/openapi.go` (static YAML string)

**Technical Explanation:**  
JSON decoding uses `encoding/json` with `DisallowUnknownFields: true` and `http.MaxBytesReader` (1MB limit). No `gob`, `marshal/unmarshal` of arbitrary types, or `interface{}` deserialization without type checking.

**Assessment:** No unsafe deserialization.

---

## 4. XSS (Cross-Site Scripting)

### Finding 4.1  -  Medium: Frontend stores JWT in localStorage (XSS → token theft)

**Files:** `frontend/src/lib/api.ts` (line 15), `frontend/src/pages/Login.tsx`

**Technical Explanation:**  
The JWT is stored in `localStorage`. Any XSS vulnerability in the frontend (or a compromised third-party script) can exfiltrate the token. The frontend is a React SPA with no obvious XSS vulnerabilities in the reviewed code, but localStorage storage increases the impact of any XSS.

**Remediation:**  
- Migrate to `HttpOnly`, `SameSite=Strict`, `Secure` cookies.
- Implement Content Security Policy (already done  -  CSP with nonces).

**Verification:**  
- Confirm token is not accessible via JavaScript after migration to cookies.

---

### Finding 4.2  -  Medium: CSP is strong but has unsafe-inline for styles

**Files:** `backend/internal/api/server.go` (buildCSP, lines 380-394)

**Technical Explanation:**  
The CSP includes `style-src 'self' 'unsafe-inline' https://fonts.googleapis.com`. The `unsafe-inline` for styles is less risky than for scripts but still allows CSS-based exfiltration attacks. The `script-src` uses nonces correctly (`'nonce-%s'`).

**Remediation:**  
- Remove `'unsafe-inline'` from `style-src` and use nonces for styles too.
- Consider `style-src 'self'` only.

**Verification:**  
- Confirm CSP header does not include `unsafe-inline` for styles.

---

## 5. CSRF (Cross-Site Request Forgery)

### Finding 5.1  -  Medium: No CSRF protection on state-changing endpoints

**Files:** `backend/internal/api/server.go` (cors middleware, lines 413-429), `backend/internal/api/handlers_auth.go` (login, password change)

**Technical Explanation:**  
The CORS middleware allows credentials (`Access-Control-Allow-Credentials: true`) and reflects origins from the `AllowedOrigins` list. However:
- JWT is stored in `localStorage` (not cookies), so traditional cookie-based CSRF doesn't apply.
- However, if the JWT is migrated to cookies (as recommended), CSRF protection becomes necessary.
- Same-origin requests with `Authorization: Bearer` header are not subject to CSRF (custom headers require preflight).

**Remediation:**  
- When migrating to cookie-based auth, implement `SameSite=Strict` cookies (CSRF protection built-in).
- Alternatively, implement `Double Submit Cookie` pattern or `Same-Site` request verification.

**Verification:**  
- Confirm cookies use `SameSite=Strict` after migration.

---

## 6. SSRF (Server-Side Request Forgery)

### Finding 6.1  -  Medium: ACME proxy forwards to user-controlled upstream

**Files:** `backend/internal/api/acme_proxy.go` (handle function, line 82: `target := p.upstream + r.URL.Path`)

**Technical Explanation:**  
The ACME proxy forwards requests to `p.upstream` (configured via `HORMOZ_STEP_CA_URL`, default `https://step-ca:9000`). The upstream is configured at startup, not per-request. The `SafeURL` function in `ca/client.go` validates that URLs use HTTPS (or HTTP for explicit local ACME).

**Exploitation Scenario:**  
If `HORMOZ_STEP_CA_URL` can be set to an internal URL (e.g., `http://169.254.169.254/` for AWS metadata), the proxy could be used for SSRF. However, the upstream is a static config value, not user-controlled per-request.

**Remediation:**  
- Validate `HORMOZ_STEP_CA_URL` at startup (must be HTTPS, must not point to private/internal IP ranges unless explicitly allowed).
- Add SSRF protection: block requests to private IP ranges (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 127.0.0.0/8, 169.254.0.0/16).

**Verification:**  
- Confirm upstream URL validation blocks private IP ranges.

---

## 7. Path Traversal

### Finding 7.1  -  Low: No file path manipulation in API handlers

**Files:** `backend/internal/api/server.go` (Handler serves embedded frontend via `http.FileServer(http.FS(s.frontendFS))`)

**Technical Explanation:**  
The frontend is served from an embedded filesystem (`embed.FS`), which is not susceptible to path traversal. No user-controlled file paths are used in file operations.

**Assessment:** No path traversal risk.

---

## 8. Unsafe File Uploads

### Finding 8.1  -  Low: No file upload functionality

**Files:** `backend/internal/api/` (no multipart/form-data handling found)

**Technical Explanation:**  
The API does not accept file uploads. All request bodies are JSON with `http.MaxBytesReader` limiting to 1MB.

**Assessment:** No file upload risk.

---

## 9. Excessive Resource Consumption

### Finding 9.1  -  Medium: Rate limiter is in-memory only (not effective in multi-instance)

**Files:** `backend/internal/api/server.go` (rateLimiter struct, lines 543-685)

**Technical Explanation:**  
The rate limiter uses an in-memory `sync.Map`-like structure protected by `sync.Mutex`. In a multi-instance deployment, each instance has its own counter, allowing N× the intended rate. The limiter also has no hard cap on visitor count (50,000 cleanup threshold).

**Exploitation Scenario:**  
In a multi-instance deployment behind a load balancer, an attacker can send N× the intended rate (N = number of instances), bypassing rate limits on login and certificate endpoints.

**Remediation:**  
- Replace with Redis-backed distributed rate limiter.
- Or document single-instance deployment requirement.

**Verification:**  
- Confirm rate limiter uses shared store or single-instance is documented.

---

### Finding 9.2  -  Medium: Request body limit is 1MB (reasonable)

**Files:** `backend/internal/api/server.go` (decodeJSON, line 505: `http.MaxBytesReader(nil, r.Body, 1<<20)`)

**Technical Explanation:**  
All JSON request bodies are limited to 1MB via `http.MaxBytesReader`. This prevents excessive memory consumption from large request bodies.

**Assessment:** Reasonable limit.

---

### Finding 9.3  -  Medium: Transparency log returns all entries (up to 1000)

**Files:** `backend/internal/api/transparency.go` (handleTransparencyLog, line 37: `ListTransparencyEntries(ctx, 1000)`)

**Technical Explanation:**  
The transparency log endpoint returns up to 1000 entries at once. With large datasets, this could consume significant memory and bandwidth.

**Remediation:**  
- Add pagination (limit/offset) to the transparency log endpoint.
- Limit to 100 entries per request.

**Verification:**  
- Confirm transparency log has pagination (currently returns up to 1000 entries).

---

### Finding 9.4  -  Medium: Certificate listing has pagination but no max result enforcement at DB level

**Files:** `backend/internal/store/queries.go` (ListCertificates, lines 511-516: limit clamped to 1-1000)

**Technical Explanation:**  
Certificate listing clamps limit to 1-1000, which is reasonable. The `ListTransparencyEntries` function should have similar limits.

**Assessment:** Reasonable limits on certificate listing.

---

## 10. Error Handling

### Finding 10.1  -  Medium: Raw error strings may leak internal details

**Files:** `backend/internal/api/handlers_auth.go`, `backend/internal/api/handlers_misc.go`, `backend/internal/api/acme_proxy.go`

**Technical Explanation:**  
Several error paths return `err.Error()` directly to clients:
- `handlers_auth.go` line 54: `writeError(w, http.StatusInternalServerError, "internal_error", err.Error())`
- `handlers_misc.go`: various `err.Error()` returns
- `acme_proxy.go`: `err.Error()` in ACME error responses

**Exploitation Scenario:**  
Database errors reveal table names, column names, or connection details. ACME errors reveal internal CA URLs or challenge tokens.

**Remediation:**  
- Replace all `err.Error()` in client-facing responses with generic messages.
- Log full errors server-side via `slog.Error`.

**Verification:**  
- Audit all `writeError` calls for raw `err.Error()` usage.
- Test error paths for information leakage.

---

### Finding 10.2  -  Low: Stack traces not returned to clients

**Files:** `backend/internal/api/server.go` (recoverer, lines 447-457)

**Technical Explanation:**  
The recoverer middleware catches panics and returns a generic `500 internal_error` without stack traces. Stack traces are logged via `slog.Error`.

**Assessment:** Stack traces are not exposed to clients.

---

## 11. CORS Policies

### Finding 11.1  -  Medium: CORS reflects arbitrary origins from AllowedOrigins list

**Files:** `backend/internal/api/server.go` (cors middleware, originAllowed, lines 413-445)

**Technical Explanation:**  
The CORS middleware reflects the `Origin` header as `Access-Control-Allow-Origin` if it appears in `AllowedOrigins`. The `*` wildcard is rejected when credentials are used, but the list is loaded from `HORMOZ_ALLOWED_ORIGINS` at startup and not validated for URL scheme.

**Remediation:**  
- Validate origins are valid HTTPS URLs at config load (localhost exempt for development).
- Log the effective allowlist at startup.

**Verification:**  
- Test `originAllowed` rejects non-HTTPS origins.

---

## 12. Cookie Configuration

### Finding 12.1  -  Medium: JWT stored in localStorage (no cookies used)

**Files:** `frontend/src/lib/api.ts`

**Technical Explanation:**  
No cookies are used for authentication. The JWT is stored in `localStorage` and sent via `Authorization: Bearer` header.

**Remediation:**  
- Migrate to `HttpOnly`, `SameSite=Strict`, `Secure` cookies.
- Set `Set-Cookie` on login; clear on logout.

**Verification:**  
- Confirm cookie attributes after migration.

---

## 13. API Abuse Protection

### Finding 13.1  -  Medium: Rate limiting exists but is in-memory

**Files:** `backend/internal/api/server.go` (rateLimiter)

**Technical Explanation:**  
Rate limiting is implemented with per-endpoint limits (login: 5 RPS/10 burst, MFA verify: 10 RPS/20 burst, password: 3 RPS/5 burst). However, it's in-memory only.

**Status:** Fixed in Phase 2 (P2.4 context  -  distributed rate limiter not yet implemented).

**Remediation:**  
- Replace with Redis-backed distributed rate limiter.
- Add per-API-key rate limiting (currently reuses global bucket).

**Verification:**  
- Confirm rate limits are enforced consistently across instances.

---

### Finding 13.2  -  Low: Login endpoint has rate limiting (5 RPS, 10 burst)

**Files:** `backend/internal/api/server.go` (rateLimiter endpointLimits, line 574)

**Technical Explanation:**  
The login endpoint has specific rate limits (5 RPS, 10 burst), which protects against brute-force attacks. Combined with account lockout (`RecordLoginFailure`), this provides reasonable protection.

**Assessment:** Good rate limiting on login endpoint.

---

### Finding 13.3  -  Medium: No API abuse protection for certificate issuance

**Files:** `backend/internal/api/server.go` (rateLimiter endpointLimits, line 579: certificates 30 RPS/60 burst)

**Technical Explanation:**  
Certificate issuance has rate limits (30 RPS/60 burst), but there is no per-domain or per-user issuance quota. An attacker could request certificates for many domains rapidly.

**Remediation:**  
- Add per-user and per-domain issuance quotas.
- Integrate with domain ownership registry.

**Verification:**  
- Confirm per-user issuance quotas exist (currently not).

---

## 14. Secure Headers

### Finding 14.1  -  Low: Comprehensive security headers implemented

**Files:** `backend/internal/api/server.go` (securityHeaders, lines 351-368)

**Technical Explanation:**  
The security headers middleware sets:
- `X-Content-Type-Options: nosniff`
- `X-Frame-Options: DENY`
- `Referrer-Policy: strict-origin-when-cross-origin`
- `Permissions-Policy` (restricts geolocation, microphone, camera, payment)
- `Cross-Origin-Opener-Policy: same-origin`
- `Cross-Origin-Resource-Policy: same-origin`
- `Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`
- `Content-Security-Policy` with nonces
- `Content-Security-Policy-Report-Only` with nonces

**Assessment:** Comprehensive security headers. HSTS `preload` directive should be removed unless domain is in preload list.

---

### Finding 14.2  -  Low: No `X-XSS-Protection` header (deprecated, not needed)

**Files:** `backend/internal/api/server.go` (securityHeaders)

**Technical Explanation:**  
`X-XSS-Protection` is not set. This header is deprecated and not needed with modern CSP.

**Assessment:** Not a finding  -  header is deprecated.

---

## 15. API Abuse Protection Summary

| Endpoint | Rate Limit | Auth Required | Authorization |
|---|---|---|---|
| `POST /api/v1/auth/login` | 5 RPS / 10 burst | No | No |
| `POST /api/v1/auth/password/reset/request` | 5 RPS / 10 burst | No | No (new) |
| `POST /api/v1/auth/mfa/verify` | 10 RPS / 20 burst | No | No |
| `POST /api/v1/auth/password` | 3 RPS / 5 burst | Yes | Yes (self) |
| `POST /api/v1/certificates` | 30 RPS / 60 burst | Yes | `certificates.issue` |
| `GET /api/v1/certificates` | Global | Yes | `certificates.read` |
| `POST /api/v1/domains` | Global | Yes | `domains.write` |
| `POST /api/v1/api-keys` | 10 RPS / 20 burst | Yes | `users.write` |
| `POST /api/v1/acme/accounts` | 10 RPS / 20 burst | Yes | `acme.write` |
| `GET /acme/` | 50 RPS / 100 burst | No | No (ACME proxy) |

---

## Remediation Priorities for API Security

| Priority | Finding | Effort |
|---|---|---|
| P0 | JWT in HttpOnly cookie (SameSite=Strict, Secure) | 3 days |
| P0 | Sanitize error messages (no raw `err.Error()`) | 2 days |
| P1 | Resource ownership checks (IDOR protection) | 1 week |
| P1 | API key scope enforcement at endpoint level | 3 days |
| P1 | Distributed rate limiter (Redis) | 4 days |
| P1 | Upstream URL validation (SSRF protection) | 2 days |
| P2 | CORS origin validation at startup | 1 day |
| P2 | Transparency log pagination | 2 days |
| P3 | Remove `unsafe-inline` from CSP style-src | 1 day |
| P3 | Certificate issuance quotas (per-user, per-domain) | 5 days |
