# Architecture Review - Hormoz SSL

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Reviewer:** Principal Software Architect / Senior Go Backend Engineer  
**Scope:** Overall system design, component interactions, data flow, deployment architecture, scalability, single points of failure  
**Status:** Phase 1  -  Documentation Complete

> This document is the record of the review of 2026-12-02 and keeps its
> findings as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

Hormoz SSL is architected as a **single Go binary** that embeds a React frontend, runs an embedded CA (step-ca), serves ACME (RFC 8555), provides a REST API and dashboard, and persists to SQLite or PostgreSQL. The single-binary approach is operationally simple and reduces deployment surface area, but it creates architectural tensions: the CA, API, web server, renewal engine, and ACME proxy all share one process, one database connection pool, and one memory space.

The architecture is sound for single-tenant, small-to-medium deployments (homelab, small org, internal PKI), but has limitations for multi-tenant, high-availability, or high-throughput certificate issuance.

---

## 1. High-Level Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                      hormoz-ssl (single binary)                     │
├──────────────────┬──────────────────┬───────────────────────────────┤
│   HTTP API       │   ACME Server    │   Embedded Frontend           │
│   (REST/JSON)    │   (RFC 8555)     │   (React + TypeScript)        │
├──────────────┬───┴────────────┬─────┴───────────────────────────────┤
│   Auth/JWT   │   Rate Limit   │   SPA fallback / static assets      │
│   Session    │   Middleware   │                                     │
├──────────────┴─────────────────┴────────────────────────────────────┤
│                        Core Services                                │
│  ┌─────────────┐  ┌─────────────┐  ┌─────────────────────────────┐ │
│  │   CA Client │  │ Keyring     │  │   Renewal Engine            │ │
│  │ (step-ca)   │  │ (AES-256)   │  │   (15 min interval)         │ │
│  └──────┬──────┘  └──────┬──────┘  └───────────┬─────────────────┘ │
│         │                │                     │                     │
│         └────────────────┴─────────────────────┘                     │
│                         │                                           │
│              ┌──────────▼───────────┐                               │
│              │  SQLite / PostgreSQL │                               │
│              │ (certs, users, audit)│                               │
│              └──────────────────────┘                               │
└─────────────────────────────────────────────────────────────────────┘
```

### Components

| Component | Responsibility | Technology |
|---|---|---|
| HTTP API Server | REST endpoints for certs, domains, users, ACME, audit | Go `net/http` + `ServeMux` |
| ACME Server | RFC 8555 directory, orders, challenges | x/crypto/acme via step-ca client |
| Private CA | Certificate signing via step-ca intermediate | step-ca (embedded or external) |
| Keyring | AES-256-GCM encryption of private keys/TOTP | Argon2id-derived key |
| Renewal Engine | Auto-renew certificates nearing expiry | Go goroutine + ticker |
| Frontend | React SPA dashboard | React + TypeScript + Vite |
| Database | Certificates, users, sessions, audit, keys | SQLite or PostgreSQL |

---

## 2. Component Interaction Analysis

### 2.1 Request Flow  -  Certificate Issuance (ACME)

```
Client (certbot/acme.sh/Caddy)
        │ 1. ACME directory request
        ▼
ACME Proxy (rewrites directory URLs)
        │ 2. Forwarded to internal step-ca
        ▼
step-ca ACME Server
        │ 3. Challenges, validation
        ◀───────────────────────┘
        │ 4. Finalize order, download cert
        ▼
Client installs certificate; trusts Hormoz Root CA
```

**Architectural note:** The ACME proxy rewrites directory responses to point clients back to the public URL. This is a clever design but adds complexity and a single point of failure for all ACME traffic.

### 2.2 Request Flow  -  Dashboard Login

```
Browser
        │ 1. POST /api/v1/auth/login
        ▼
Go HTTP Server → authenticate() → VerifyPassword (Argon2id)
        │ 2. If MFA: issue challenge → client submits code
        │ 3. Issue JWT (HS256, 12h TTL) + CreateSession
        ▼
Browser stores JWT in localStorage
        │ 4. Subsequent requests: Bearer JWT + session validity check
        ▼
API handler → RolePermissions → authorize → execute
```

**Architectural note:** JWT stored in `localStorage` (frontend `api.ts` line 15) is accessible to any JavaScript on the page, including XSS payloads. Consider HttpOnly SameSite cookies.

### 2.3 Data Flow  -  Certificate Storage

```
CA signs certificate
        │
        ▼
SaveCertificate (store/queries.go line 407)
        │  - serial_number, common_name, SANs, PEM, chain
        │  - fingerprint_sha256, source, domain_id
        ▼
SQLite/PostgreSQL `certificates` table
        │  - issued_keys table: encrypted private key + nonce
        ▼
Keyring encrypts `encrypted_key` with AES-256-GCM
        │  - key derived from HORMOZ_KEYRING_SECRET + fixed salt
        ▼
Stored in database
```

---

## 3. Architectural Strengths

| Strength | Detail |
|---|---|
| **Single binary deployment** | No Docker, no external service dependencies beyond the database. Simplifies ops and reduces attack surface. |
| **Embedded frontend** | Frontend assets compiled into the Go binary via `//go:embed`, eliminating separate frontend hosting. |
| **Embedded CA (step-ca)** | No external CA dependency; the platform is self-contained. |
| **SQLite option** | Zero-config local development (file: DSN). |
| **Systemd hardening** | NoNewPrivileges, ProtectSystem, MemoryDenyWriteExecute, etc. |
| **Keyring abstraction** | Software backend with PKCS#11 fallback via MigratingSealer. |
| **Audit logging** | All sensitive operations recorded with actor, IP, user-agent, timestamp. |
| **Rate limiting** | Token bucket with per-endpoint limits. |
| **Session management** | Server-side session table with revocation, max concurrent sessions. |

---

## 4. Architectural Weaknesses

### 4.1 Monolithic Process / No Process Isolation

**Issue:** The CA, API, web server, renewal engine, and ACME proxy all run in one Go process. A crash or memory corruption in any component brings down the entire platform. There is no privilege separation between the public-facing API and the CA signing key.

**Risk:** A vulnerability in the HTTP handler (e.g., path traversal, deserialization) could expose the CA private key or keyring secret held in the same process memory.

**Remediation:** For high-security deployments, separate the CA signing service from the API via Unix socket or mTLS. Run the CA process with reduced privileges and no direct network exposure.

---

### 4.2 Single Database Connection Pool

**Issue:** The `store.Open()` function creates one `*sql.DB` connection pool shared by all components (API, renewal, ACME, admin CLI). SQLite is further limited to `SetMaxOpenConns(1)`.

**Risk:** Under concurrent load (multiple certificate issuances + renewal + dashboard), connections serialize. SQLite's single writer becomes a bottleneck.

**Remediation:** For production, mandate PostgreSQL. Document SQLite as development-only. Consider connection pool tuning based on expected concurrency.

---

### 4.3 In-Memory State That Should Be Durable

**Components:**
- `s.mfaPending` map (`server.go` line 52)  -  MFA challenges
- `rateLimiter.visitors` map (`server.go` line 548)  -  rate limit state

**Issue:** Both are in-memory, lost on restart, and not shared across instances.

**Risk:** MFA login breaks on restart or multi-instance. Rate limits are bypassable in multi-instance.

**Remediation:** Migrate both to database-backed storage.

---

### 4.4 No Multi-Tenancy

**Issue:** The platform has users and roles but no concept of organizations, projects, or isolated certificate namespaces. All users see all certificates and domains (depending on role permissions).

**Risk:** In a shared deployment, one team can see or revoke another team's certificates.

**Remediation:** Add organization/team scoping to domains, certificates, and ACME accounts. Add organization ID to relevant tables and enforce in queries.

---

### 4.5 No High Availability

**Issue:** Single binary, single database, no leader election, no read replicas, no failover.

**Risk:** Single point of failure. Platform downtime = no certificate issuance, renewal, or revocation.

**Remediation:** Document HA deployment pattern (PostgreSQL primary-replica + multiple API instances behind a load balancer + shared rate limiter in Redis).

---

### 4.6 Database Type Incompatibility

**Issue:** Migrations use PostgreSQL-specific types (`JSONB`, `TIMESTAMPTZ`, `SERIAL`, `CITEXT`, `BYTEA`, `pgcrypto`/`citext` extensions). The code claims SQLite support but migrations will fail on SQLite.

**Risk:** Operators cannot use SQLite as advertised. Forced to PostgreSQL for all deployments.

**Remediation:** Provide dual migration paths or rewrite to ANSI SQL.

---

### 4.7 Frontend Authentication Token Storage

**File:** `frontend/src/lib/api.ts` (line 15)  
**File:** `frontend/src/pages/Login.tsx` (line 29)

**Issue:** JWT is stored in `localStorage` (`setToken` → `localStorage.setItem("hormoz.token", t)`). This is accessible to any JavaScript on the page, including XSS payloads or compromised third-party scripts.

**Risk:** XSS → complete account compromise (JWT theft).

**Remediation:** Store JWT in an `HttpOnly`, `SameSite=Strict` cookie. The frontend should not have JavaScript access to the token.

---

### 4.8 No API Versioning

**Issue:** All API paths are under `/api/v1/` but there is no versioning strategy, deprecation policy, or backward-compatibility guarantee.

**Risk:** Breaking changes to the API break all ACME clients and dashboard consumers simultaneously.

**Remediation:** Document API versioning policy. Add version negotiation via `Accept` header or URL prefix.

---

### 4.9 No Graceful Degradation for CA Unavailability

**File:** `backend/cmd/hormoz-api/main.go` (line 69)  
**File:** `backend/internal/api/server.go` (handleOverview calls ca.Health)

**Issue:** If step-ca is unreachable, the platform starts but `ca.Health` returns "degraded". Certificate issuance fails entirely. There is no cached certificate issuance or queue for later retry.

**Risk:** CA outage = complete inability to issue new certificates, even for previously validated domains.

**Remediation:** Implement a pending-order queue that retries issuance when the CA returns. Cache recently issued certificates for re-download.

---

### 4.10 No Metrics/Observability Beyond Basic Logging

**File:** `backend/internal/api/metrics.go`  
**File:** `monitoring/prometheus/prometheus.yml`

**Issue:** There is a `/metrics` endpoint and Prometheus config, but no distributed tracing, no request ID propagation, and no SLO/SLI definitions.

**Risk:** Difficult to debug production issues or measure CA availability/latency.

**Remediation:** Add request IDs, structured logging correlation, and Prometheus metrics for issuance latency, renewal success/failure, and auth failure rates.

---

## 5. Data Model Review

### 5.1 Schema Strengths

- `schema_migrations` table for version tracking
- `audit_events` with actor, IP, user-agent, details JSONB
- `sessions` table with revocation and expiry
- `api_keys` with scopes, expiration, revocation
- `revocations` with reason and source
- `certificates` with fingerprint, status, auto-renew

### 5.2 Schema Weaknesses

| Table | Issue | Impact |
|---|---|---|
| `users` | `totp_secret` stored encrypted but no recovery codes | MFA lockout = permanent lockout |
| `issued_keys` | Private keys encrypted with keyring; no key rotation path | Key compromise = all keys compromised |
| `domains` | `dns_credentials` stored as BYTEA (encrypted?) | DNS provider credentials at risk if DB leaked |
| `acme_accounts` | JWK stored as JSONB (private key material) | Account key compromise = unauthorized orders |
| `sessions` | No device fingerprint or geolocation | Session hijacking harder to detect |
| `audit_events` | No request body capture | Incomplete forensics |

### 5.3 Missing Tables

- `password_reset_tokens`  -  needed for password reset flow (Finding 1.2)
- `mfa_challenges`  -  needed for durable MFA (Finding 1.4)
- `organization` / `team`  -  needed for multi-tenancy (Finding 4.4)
- `key_versions`  -  needed for key rotation (Finding 2.2)

---

## 6. Deployment Architecture

### 6.1 Single-Server (Documented)

```
┌─────────────────────────────────────┐
│         External Clients            │
│  (certbot, browsers, ACME clients)  │
└────────────────┬────────────────────┘
                 │ HTTPS (443) / HTTP (80)
┌────────────────▼────────────────────┐
│     Reverse Proxy (Caddy/Nginx)     │
│  - TLS termination                  │
│  - Rate limiting (optional)         │
│  - Forward to :9080                 │
└────────────────┬────────────────────┘
                 │ HTTP :9080
┌────────────────▼────────────────────┐
│     hormoz-ssl (single binary)      │
│  - API + ACME + Frontend + CA       │
│  - SQLite (dev) / PostgreSQL (prod) │
└─────────────────────────────────────┘
```

### 6.2 Production-Recommended (HA)

```
┌─────────────────────────────────────┐
│         External Clients            │
└────────────────┬────────────────────┘
                 │
┌────────────────▼────────────────────┐
│     Load Balancer (HAProxy/Nginx)   │
│  - TLS termination                  │
│  - Health checks                    │
└────────────────┬────────────────────┘
                 │
        ┌────────┴────────┐
        │                 │
┌───────▼───────┐ ┌───────▼───────┐
│ hormoz-ssl #1 │ │ hormoz-ssl #2 │
│   :9080       │ │   :9080       │
└───────┬───────┘ └───────┬───────┘
        │                 │
        └────────┬────────┘
                 │
    ┌────────────▼────────────┐
    │   PostgreSQL Primary    │◀──── Writes
    │   (certs, users, audit) │
    │   + Read Replicas       │◀──── Reads
    └─────────────────────────┘
    │
    Redis (rate limiter, MFA challenges)
```

**Note:** The current code does not support this HA architecture without significant changes (distributed rate limiter, durable MFA challenges, shared sessions).

---

## 7. Technology Stack Assessment

| Layer | Technology | Assessment |
|---|---|---|
| Language | Go 1.24 (CI) / go.mod says 1.18 | ✅ Modern, but go.mod mismatch |
| Web Framework | net/http + ServeMux | ✅ Minimal, adequate |
| Frontend | React + TypeScript + Vite | ✅ Modern |
| Database | SQLite / PostgreSQL | ⚠️ SQLite migrations broken |
| CA Engine | step-ca | ✅ Mature, well-maintained |
| Crypto | golang.org/x/crypto (argon2, aes-gcm) | ✅ Standard library + x/crypto |
| JWT | golang-jwt/jwt/v5 | ✅ Actively maintained |
| MFA | TOTP (SHA-1, RFC 6238) | ✅ Standard |
| ACME | golang.org/x/crypto/acme | ✅ Standard |
| Migration | Embedded SQL files | ⚠️ PostgreSQL-only types |
| Installer | Bash script | ✅ Functional, generates secrets |
| Systemd | Hardened unit file | ✅ Good security defaults |

---

## 8. Single Points of Failure

| SPOF | Impact | Mitigation |
|---|---|---|
| hormoz-ssl binary (single process) | Complete platform outage | Multi-instance + load balancer |
| PostgreSQL database | All data unavailable | Primary-replica + backups |
| step-ca intermediate CA key | Cannot issue/revoke certificates | HSM-backed CA key, offline root |
| HORMOZ_KEYRING_SECRET (env var) | All encrypted keys compromised | Key rotation, HSM, env var protection |
| HORMOZ_JWT_SECRET (env var) | All sessions forgeable | Key rotation, shorter TTL |
| Load balancer (if added) | All traffic blocked | Active-passive pair |

---

## 9. Scalability Limitations

| Dimension | Limitation | Bottleneck |
|---|---|---|
| Certificate issuance | Single CA signing key | step-ca performance |
| API throughput | Single process, in-memory rate limiter | CPU, rate limiter contention |
| Database writes | SQLite single writer (if used) | SQLite lock contention |
| Concurrent sessions | In-memory session table | Database connections |
| Multi-tenancy | None | Application logic |

**Recommended scale target:** Single instance ~100-500 certificates/day, ~50 concurrent users. Beyond that, multi-instance PostgreSQL deployment required.

---

## 10. Recommendations Summary

### Immediate (Architecture)
1. Fix SQLite migration compatibility or document PostgreSQL-only production.
2. Move MFA challenges and rate limiter state to the database.
3. Store JWT in HttpOnly cookies instead of localStorage.
4. Add organization/team multi-tenancy model.

### Near-Term (Architecture)
1. Implement key rotation for JWT and keyring secrets.
2. Add HA deployment pattern (multiple instances, PostgreSQL replication, Redis for shared state).
3. Implement pending-order queue for CA outage resilience.
4. Add request IDs and distributed tracing.

### Long-Term (Architecture)
1. Consider separating CA signing from API (privilege separation).
2. Add HSM/PKCS#11 support for OCSP signing and CA keys.
3. Implement API versioning and deprecation policy.
4. Add SCIM/SAML/OIDC integration for enterprise SSO.

---

## Verification Checklist

- [ ] SQLite migration test passes
- [ ] MFA challenge survives restart
- [ ] Rate limiter works across instances (or single-instance documented)
- [ ] JWT stored in HttpOnly cookie
- [ ] Role change revokes sessions
- [ ] Key rotation command works
- [ ] HA deployment documented and tested
- [ ] API versioning policy published
