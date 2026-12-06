# Hormoz SSL

Hormoz SSL is a self-hosted **private Certificate Authority (PKI)** platform. It
issues X.509 TLS certificates through an **ACME (RFC 8555)** endpoint, exposes a
**REST API** and a **React dashboard** for lifecycle management, and signs with
the battle-tested [smallstep step-ca](https://smallstep.com/docs/step-ca/)
engine. Certificates are trusted only by systems that install your Root CA — it
is not a public CA.

- **API + dashboard:** one Go binary with the dashboard embedded (SQLite or
  PostgreSQL).
- **CA engine:** step-ca, run either as a container (default in
  `docker-compose.yml`) or as your own instance. This dependency is explicit —
  the binary does not contain a CA signer.
- **Production stack:** Docker Compose with PostgreSQL, step-ca, the API, an
  ACME challenge responder, Caddy as the TLS edge, and Prometheus + Grafana.

> **Status:** this is a working private PKI for internal networks, homelabs,
> staging and private clouds. Read [Known limitations](#known-limitations)
> before relying on it for a regulated or internet-facing CA.

---

## Table of contents

1. [What it does](#what-it-does)
2. [Feature status](#feature-status)
3. [Architecture](#architecture)
4. [Requirements](#requirements)
5. [Installation](#installation)
6. [First login and bootstrap](#first-login-and-bootstrap)
7. [Configuration reference](#configuration-reference)
8. [Dashboard](#dashboard)
9. [REST API](#rest-api)
10. [ACME clients](#acme-clients)
11. [CA lifecycle](#ca-lifecycle)
12. [Certificate profiles](#certificate-profiles)
13. [Revocation: CRL and OCSP](#revocation-crl-and-ocsp)
14. [MFA](#mfa)
15. [SSH certificates](#ssh-certificates)
16. [Keyring and HSM](#keyring-and-hsm)
17. [Backup and restore](#backup-and-restore)
18. [Upgrade, rollback, uninstall](#upgrade-rollback-uninstall)
19. [Security model](#security-model)
20. [Monitoring](#monitoring)
21. [Testing](#testing)
22. [Development](#development)
23. [Project layout](#project-layout)
24. [Known limitations](#known-limitations)
25. [Troubleshooting](#troubleshooting)
26. [License and acknowledgments](#license-and-acknowledgments)

---

## What it does

| Capability | Description |
|---|---|
| Private CA | Issues X.509 leaf and intermediate certificates from your Root CA. |
| ACME server | RFC 8555 directory, accounts, orders, authorizations, HTTP-01 / DNS-01 / TLS-ALPN-01 challenges, EAB. |
| Certificate lifecycle | Issue, list, download, renew, revoke; automatic renewal loop. |
| Revocation | CRL (DER/PEM) and OCSP responder, backed by the revocation database. |
| Transparency log | Append-only log with inclusion proofs (`/api/v1/transparency/*`). |
| Dashboard | React + TypeScript SPA: certificates, domains, ACME accounts, EAB keys, users, API keys, audit, settings. |
| AuthN/AuthZ | Argon2id passwords, JWT sessions with server-side revocation, TOTP MFA, API keys with scopes, RBAC permissions. |
| Secrets | AES-256-GCM keyring with Argon2id KDF; optional PKCS#11 hardware token. |
| SSH certificates | Issues OpenSSH user/host certificates; optional SSH agent. |
| Audit | Immutable audit log for authentication and sensitive operations. |
| Ops | Backup/restore scripts, systemd unit, Docker Compose, Prometheus metrics, Grafana dashboards. |

## Feature status

Honest status, because the UI and docs must match the code:

**Implemented**
- ACME issuance through step-ca, HTTP-01/DNS-01 challenges, EAB bindings.
- Certificate issue/list/download/renew/revoke; CRL and OCSP.
- JWT sessions in an HttpOnly cookie for the browser, bearer tokens for API
  clients; session revocation on password/MFA change.
- TOTP MFA enrolment and verification.
- Argon2id password hashing and password policy.
- AES-256-GCM keyring with Argon2id KDF; PKCS#11 backend (build with
  `CGO_ENABLED=1`).
- Audit log, per-IP and per-endpoint rate limiting, security headers, CORS
  allowlist, request body limits.
- SQLite (development) and PostgreSQL (production) with embedded migrations.
- Prometheus metrics endpoint and Grafana dashboards.
- Backup/restore, systemd hardening, Docker Compose stack.

**Partial / environment-dependent**
- Automatic renewal runs in-process and calls the CA; it requires a reachable
  step-ca and valid CA credentials.
- OCSP requires the issuer certificate and key (`HORMOZ_OCSP_ISSUER_*`).
- PKCS#11 requires a C toolchain and a configured token.
- DNS-01 automation depends on a configured DNS provider; without one the
  challenge is created and left for manual TXT record entry.

**Not implemented (do not assume otherwise)**
- Session binding to a device fingerprint.
- Database encryption at rest (use disk encryption and TLS to PostgreSQL).
- Certificate Transparency *submission* to public logs (the transparency log
  here is internal).

## Architecture

```
                 ┌──────────────────────────────────────────────┐
   Browser ──────▶│ Caddy (TLS edge, :443 / :8080→:80)           │
   ACME client ──▶│   ├─ /            → embedded React dashboard  │
   API client ───▶│   ├─ /api/v1/*    → hormoz-api                │
                 │   └─ /acme/*      → hormoz-api → step-ca      │
                 └───────────────┬──────────────────────────────┘
                                 │
                    ┌────────────▼─────────────┐
                    │ hormoz-api (Go)          │
                    │  • REST + dashboard      │
                    │  • ACME proxy + EAB      │
                    │  • sessions, RBAC, audit │
                    │  • CRL / OCSP            │
                    │  • renewal loop          │
                    └───┬───────────┬──────────┘
                        │           │
             ┌──────────▼──┐   ┌────▼─────────┐
             │ PostgreSQL  │   │ step-ca      │
             │ (or SQLite) │   │ (signer)     │
             └─────────────┘   └────┬─────────┘
                                    │
                            ┌───────▼────────┐
                            │ Root / Inter.  │
                            │ CA keys        │
                            └────────────────┘
```

The API never stores leaf private keys in plaintext: keys returned by the CA are
sealed with the keyring before they reach the database.

## Requirements

- **Go** 1.27.4 (build only; CI builds and scans with 1.27.4)
- **Node.js** 22.12+ and npm (build only)
- **Database**: SQLite (file, default for development) or PostgreSQL 16+
- **step-ca** 0.30+ reachable over HTTPS (default `https://step-ca:9000`)
- **TLS termination**: Caddy (provided) or any reverse proxy
- Optional: Docker 24+ / Docker Compose v2 for the full stack
- Optional: a PKCS#11 token and a C toolchain for the HSM backend

## Installation

### Option A — universal installer (binary, Linux/macOS)

```bash
# Latest release
curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash

# Pin a version (only v1.1.0 exists as a GitHub release)
VERSION=v1.1.0 curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash

# Custom install directory
INSTALL_DIR="$HOME/.local/bin" curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash
```

The installer:
1. Detects OS/architecture.
2. Downloads the release binary **and** `checksums.txt`.
3. Verifies the SHA-256 checksum; it aborts on a missing or mismatched checksum.
4. Installs the binary to `${INSTALL_DIR:-/usr/local/bin}`.
5. Writes configuration to `~/.config/hormoz-ssl/.env` (mode `0600`).
6. Writes one-time credentials to `~/.config/hormoz-ssl/CREDENTIALS.txt`
   (mode `0600`); the password is never printed to the terminal.
7. On Linux as root, installs and enables `hormoz-ssl.service`.

Start it:

```bash
hormoz-ssl                        # foreground
sudo systemctl enable --now hormoz-ssl   # systemd (if installed as root)
```

Default listener: `http://localhost:8080`. Put it behind TLS before exposing it.

### Option B — build from source

```bash
git clone https://github.com/bluedock/hormoz-ssl
cd hormoz-ssl

# Full build: frontend + backend, single binary with embedded dashboard
./build.sh
```

`build.sh` builds the frontend, copies it into `backend/cmd/hormoz-api/dist`,
then builds:

- `./hormoz-ssl` — API + dashboard
- `./hz-admin` — admin CLI (hash, seal)
- `./hz-unseal` — keyring recovery tool

By default the build is `CGO_ENABLED=0` (portable, PKCS#11 stubbed). For a
hardware-token build use `CGO_ENABLED=1 ./build.sh`.

Manual build:

```bash
cd frontend && npm ci && npm run build && cd ..
mkdir -p backend/cmd/hormoz-api/dist
find backend/cmd/hormoz-api/dist -mindepth 1 -not -name '.gitkeep' -delete
cp -R frontend/dist/. backend/cmd/hormoz-api/dist/
cd backend
CGO_ENABLED=0 go build -o ../hormoz-ssl ./cmd/hormoz-api
```

The directory `backend/cmd/hormoz-api/dist` holds a placeholder in the
repository, so a fresh clone compiles and tests without the dashboard. The
build replaces the placeholder with the real dashboard, which the binary
embeds.

### Option C — Docker Compose (full stack)

```bash
cp .env.example .env
# Edit .env: set every CHANGE_ME secret. Generate with: openssl rand -base64 48
docker compose up -d --build
```

Services in `docker-compose.yml`:

| Service | Role | Default host port |
|---|---|---|
| `caddy` | TLS edge, serves dashboard + proxies API/ACME | `8080` (HTTP), `9443` (HTTPS) |
| `api` | Hormoz API + embedded dashboard | internal `:8080` |
| `step-ca` | CA signer (ACME) | internal `:9000` |
| `postgres` | Database | internal `:5432` |
| `challenge-responder` | HTTP-01 webroot responder | internal |
| `ssh-agent` | SSH certificate signing agent | internal `:9100` |
| `prometheus` | Metrics scraper | internal `:9090` |
| `grafana` | Dashboards | `3001` |

Health checks:

```bash
docker compose ps
curl -fsS http://localhost:8080/api/health
curl -fsS https://localhost:9443/api/health/ready -k
```

> Grafana is exposed on `3001` for convenience. In production, bind it to
> `127.0.0.1`, put it behind the edge, and change the default admin password.

### Option D — systemd

A hardened unit is provided at `deployment/hormoz-ssl.service`. It expects:

- binary at `/opt/hormoz-ssl/hormoz-ssl`
- environment at `/opt/hormoz-ssl/.env`
- a `hormoz` system user

```bash
sudo useradd --system --home /opt/hormoz-ssl --shell /usr/sbin/nologin hormoz
sudo install -d -o hormoz -g hormoz -m 750 /opt/hormoz-ssl
sudo install -o hormoz -g hormoz -m 755 hormoz-ssl /opt/hormoz-ssl/
sudo install -o hormoz -g hormoz -m 600 .env /opt/hormoz-ssl/.env
sudo install -m 644 deployment/hormoz-ssl.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now hormoz-ssl
journalctl -u hormoz-ssl -f
```

## First login and bootstrap

On first start the API creates the bootstrap administrator from:

- `HORMOZ_BOOTSTRAP_ADMIN_USER` (default `admin`)
- `HORMOZ_BOOTSTRAP_ADMIN_EMAIL`
- `HORMOZ_BOOTSTRAP_ADMIN_PASSWORD`

The password must satisfy the policy (length ≥ 14 by default). **Change it
immediately after first login** via the dashboard or `PUT /api/v1/auth/password`.
The bootstrap password stays in `.env`; remove it after the first login if you
do not want it retained.

The browser dashboard authenticates with an **HttpOnly cookie**
(`hormoz_session`); JavaScript never sees the token. API clients log in and use
the returned bearer token.

## Configuration reference

All settings are environment variables, optionally loaded from `.env`.

### Core

| Variable | Default | Notes |
|---|---|---|
| `HORMOZ_HTTP_ADDR` | `:8080` | Listener address. |
| `HORMOZ_PUBLIC_URL` | `https://ca.hormoz-ssl.local` | Public base URL. |
| `HORMOZ_DATABASE_URL` | *(required)* | `file:...` for SQLite, `postgres://...` for PostgreSQL. |
| `HORMOZ_ALLOWED_ORIGINS` | *(empty)* | Comma-separated CORS allowlist. Required for browser use across origins. |
| `HORMOZ_TRUSTED_PROXIES` | *(empty)* | Comma-separated proxy CIDRs trusted for client IP. |
| `HORMOZ_COOKIE_SECURE` | `true` | Set `false` only for plain-HTTP local development. |
| `HORMOZ_DEV_RESET_TOKEN` | `false` | Exposes password-reset tokens in API responses. **Never enable in production.** |

### Secrets and sessions

| Variable | Default | Notes |
|---|---|---|
| `HORMOZ_JWT_SECRET` | *(required)* | ≥32 chars, high entropy (`openssl rand -base64 48`). |
| `HORMOZ_KEYRING_SECRET` | *(required)* | ≥32 chars; seals stored secrets. Must remain stable. |
| `HORMOZ_KEYRING_SALT` | auto | Base64 salt for Argon2id; persisted to `keyring.salt` if unset. |
| `HORMOZ_SESSION_TTL` | `12h` | Session lifetime. |
| `HORMOZ_MAX_SESSIONS_PER_USER` | `10` | Oldest session revoked beyond this. |
| `HORMOZ_MAX_LOGIN_TRIES` | `5` | Failed logins before lockout. |
| `HORMOZ_LOCKOUT_WINDOW` | `15m` | Lockout duration. |
| `HORMOZ_RATE_LIMIT_RPS` | `20` | Global requests/second per client. |
| `HORMOZ_RATE_LIMIT_BURST` | `60` | Global burst. |
| `HORMOZ_BOOTSTRAP_ADMIN_USER` | `admin` | Bootstrap username. |
| `HORMOZ_BOOTSTRAP_ADMIN_EMAIL` | `admin@hormoz-ssl.local` | Bootstrap email. |
| `HORMOZ_BOOTSTRAP_ADMIN_PASSWORD` | *(empty)* | Bootstrap password; set on first run. |
| `HORMOZ_MFA_REQUIRED` | `false` | Require MFA for all users. |
| `HORMOZ_MFA_ISSUER` | `Hormoz SSL` | Label shown in authenticator apps. |

### Password policy

| Variable | Default |
|---|---|
| `HORMOZ_MIN_PASSWORD_LENGTH` | `14` (min 12, max 128) |
| `HORMOZ_REQUIRE_UPPERCASE` | `true` |
| `HORMOZ_REQUIRE_LOWERCASE` | `true` |
| `HORMOZ_REQUIRE_NUMBERS` | `true` |
| `HORMOZ_REQUIRE_SYMBOLS` | `true` |
| `HORMOZ_CHECK_PWNED_PASSWORDS` | `false` |

### Certificates and renewal

| Variable | Default | Notes |
|---|---|---|
| `HORMOZ_DEFAULT_CERTIFICATE_PROFILE` | `tlsserver` | Profile used when none is specified. |
| `HORMOZ_CERT_DURATION` | `2160h` (90d) | Default leaf lifetime. |
| `HORMOZ_RENEW_BEFORE` | `720h` (30d) | Renewal window. |
| `HORMOZ_RENEWAL_INTERVAL` | `15m` | How often the renewal loop runs. |
| `HORMOZ_RENEWAL_ENABLED` | `true` | Enable automatic renewal. |
| `HORMOZ_ALLOW_WILDCARDS` | `true` | Allow `*.example.com`. |
| `HORMOZ_ALLOW_IP_ADDRESSES` | `true` | Allow IP SANs. |

### CA integration

| Variable | Default | Notes |
|---|---|---|
| `HORMOZ_STEP_CA_URL` | `https://step-ca:9000` | step-ca ACME base URL. |
| `HORMOZ_STEP_CA_NAME` | `acme` | ACME provisioner name. |
| `HORMOZ_STEP_CA_ROOT_CA` | *(empty)* | Root CA file used to verify step-ca. |
| `HORMOZ_STEP_CA_TRUST_FILES` | *(empty)* | Comma-separated extra trust files. |
| `HORMOZ_PUBLIC_CA_PATH` | `/etc/hormoz/ca/root_ca.crt` | Root CA served to clients. |
| `HORMOZ_PUBLIC_CA_BUNDLE_PATH` | `/etc/hormoz/ca/bundle.pem` | Bundle served to clients. |
| `HORMOZ_PUBLIC_ACME_URL` | `https://ca.hormoz-ssl.local:9443` | Public ACME base. |
| `HORMOZ_ADMIN_PASSWORD` | *(empty)* | step-ca admin provisioner password. |
| `HORMOZ_SSH_AGENT_URL` | `http://ssh-agent:9100` | SSH signing agent. |

### Revocation

| Variable | Default |
|---|---|
| `HORMOZ_CRL_ENABLED` | `true` |
| `HORMOZ_CRL_REFRESH` | `5m` |
| `HORMOZ_OCSP_ENABLED` | `true` |
| `HORMOZ_OCSP_ISSUER_CERT` | *(empty)* |
| `HORMOZ_OCSP_ISSUER_KEY` | *(empty)* |
| `HORMOZ_OCSP_ISSUER_KEY_PASS` | *(empty)* |
| `HORMOZ_OCSP_NONCE_EXPIRY` | `4h` |

### Notifications (SMTP)

| Variable | Default |
|---|---|
| `HORMOZ_SMTP_HOST` | *(empty)* |
| `HORMOZ_SMTP_PORT` | `587` |
| `HORMOZ_SMTP_USERNAME` / `HORMOZ_SMTP_PASSWORD` | *(empty)* |
| `HORMOZ_SMTP_FROM` | *(empty)* |
| `HORMOZ_SMTP_STARTTLS` | `true` |
| `HORMOZ_NOTIFY_TO` | *(empty)* |

See `.env.example` for a complete, commented template.

## Dashboard

The React dashboard is embedded in the binary and served at `/`. It is gated on
`/api/v1/auth/me`; navigation items are filtered by the user's permissions.

Pages:

- **Overview** — certificate counts, expiring/revoked status, CA health.
- **Certificates** — list, filter, download, renew, revoke.
- **Domains** — managed domains and their DNS challenge settings.
- **ACME accounts** — accounts and EAB keys.
- **Users** — create/edit users, roles, MFA status.
- **API keys** — issue and revoke scoped keys.
- **Audit log** — immutable record of sensitive actions.
- **Settings** — runtime settings and renewal controls.

All data comes from the REST API; there is no simulated/demo data.

## REST API

Base path `/api/v1`. Authentication:

- **Browser:** `hormoz_session` HttpOnly cookie; state-changing cookie requests
  must send `X-Requested-With: XMLHttpRequest` (CSRF defence).
- **API clients:** `Authorization: Bearer <jwt-or-api-key>`.

```bash
# Log in (returns access_token; also sets the cookie in a browser)
curl -sS http://localhost:8080/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"..."}'

# Call an endpoint
curl -sS http://localhost:8080/api/v1/certificates \
  -H "Authorization: Bearer $TOKEN"
```

Endpoint groups (see `/openapi.yaml` and `/docs`):

| Group | Paths |
|---|---|
| Health | `/api/health`, `/api/health/live`, `/api/health/ready` |
| Auth | `/api/v1/auth/login`, `/logout`, `/me`, `/password`, `/password/reset/*`, `/mfa`, `/mfa/enroll`, `/mfa/confirm`, `/mfa/disable`, `/mfa/verify` |
| CA | `/api/v1/ca/root.pem`, `/root.der`, `/bundle.pem`, `/root.fingerprint` |
| Certificates | `/api/v1/certificates`, `/{id}`, `/{id}/chain`, `/{id}/download`, `/{id}/revoke`, `/{id}/renew` |
| Domains | `/api/v1/domains`, `/{id}` |
| ACME | `/api/v1/acme/accounts`, `/directory`, `/orders`; `/api/v1/eab/keys` |
| Challenges | `/api/v1/challenges/dns`, `/api/v1/challenges/dns/retry` |
| Revocation | `/api/v1/crl`, `/api/v1/crl.pem`, `/api/v1/ocsp` |
| Transparency | `/api/v1/transparency/log`, `/proof`, `/verify` |
| SSH | `/api/v1/ssh/certificates`, `/api/v1/ssh/ca-key` |
| Users | `/api/v1/users`, `/api/v1/users/{id}` |
| API keys | `/api/v1/api-keys`, `/api/v1/api-keys/{id}` |
| Audit | `/api/v1/audit` |
| Settings | `/api/v1/settings`, `/api/v1/settings/{key}` |
| Renewal | `/api/v1/renewal/run`, `/api/v1/renewal/due` |
| Misc | `/api/v1/overview`, `/api/v1/profiles`, `/metrics`, `/openapi.yaml`, `/.well-known/security.txt` |

Rate limits: global per client plus per-endpoint buckets (login, MFA verify,
password reset, users, API keys, certificates, domains, ACME). Exceeding a
bucket returns `429`.

## ACME clients

The ACME directory is reachable through the API/edge. With the Docker stack the
directory is:

```
https://ca.hormoz-ssl.local:9443/acme/acme/directory
```

**certbot**

```bash
certbot certonly --standalone \
  --server https://ca.hormoz-ssl.local:9443/acme/acme/directory \
  -d app.internal.example
```

**acme.sh**

```bash
export CA="https://ca.hormoz-ssl.local:9443/acme/acme/directory"
acme.sh --issue --standalone -d app.internal.example --server "$CA"
```

**Caddy**

```
app.internal.example {
    tls {
        ca https://ca.hormoz-ssl.local:9443/acme/acme/directory
    }
    reverse_proxy 127.0.0.1:8080
}
```

Clients must trust the Root CA. Fetch it from `/api/v1/ca/root.pem`, verify its
SHA-256 fingerprint **out of band** (`/api/v1/ca/root.fingerprint`), then install
it in the system trust store. The onboarding script `frontend/public/install.sh`
requires `HORMOZ_CA_FINGERPRINT` and fails closed if it is missing.

EAB (External Account Binding): create a binding in the dashboard or
`POST /api/v1/eab/keys`, then pass the KID/HMAC to the client. Bindings are
single-use and claimed atomically.

## CA lifecycle

CA key material is created **offline** with the scripts under `ca/`:

```bash
# 1) On an offline host: root CA + intermediate CSR
ca/init-root.sh

# 2) Bring the signed intermediate back to the online host
ca/init-intermediate.sh
```

The root key and intermediate key use **different passphrases**
(`root.pass` stays offline; `intermediate.pass` goes online). The online
intermediate key is the only CA key the running service needs.

Root CA:
- RSA 4096, SHA-256, `CA:TRUE, pathlen:1`, key usage `keyCertSign,cRLSign`.
- 20-year lifetime; keep the key offline and backed up.

Intermediate:
- EC P-384, signed by the root, `pathlen:0`.

## Certificate profiles

Profiles control key usage and extensions:

| Profile | Use |
|---|---|
| `tlsserver` | TLS server auth (default). |
| `tlsclient` | Mutual TLS client auth. |
| `codesigning` | Code signing. |
| `ssh` | SSH user/host certificates. |

List profiles at `GET /api/v1/profiles`. The default comes from
`HORMOZ_DEFAULT_CERTIFICATE_PROFILE`.

## Revocation: CRL and OCSP

- **CRL:** `GET /api/v1/crl` (DER) and `/api/v1/crl.pem`. Regenerated on
  `HORMOZ_CRL_REFRESH`; each CRL carries a monotonically increasing number.
- **OCSP:** `POST /api/v1/ocsp` (RFC 6960). Requires
  `HORMOZ_OCSP_ISSUER_CERT` and `HORMOZ_OCSP_ISSUER_KEY`.

Revoking a certificate through the API records it in the revocation store and
the next CRL/OCSP response reflects it. Verify:

```bash
curl -sS http://localhost:8080/api/v1/crl.pem | openssl crl -text -noout
openssl ocsp -issuer intermediate.pem -cert leaf.pem \
  -url http://localhost:8080/api/v1/ocsp -resp_text
```

## MFA

TOTP-based second factor:

1. `GET /api/v1/auth/mfa` — current status.
2. `POST /api/v1/auth/mfa/enroll` — returns a provisioning URI/secret (requires
   re-authentication if MFA is already enabled).
3. `POST /api/v1/auth/mfa/confirm` — confirm with a code.
4. Login then returns a `challenge`; complete it with
   `POST /api/v1/auth/mfa/verify`.

Challenges are stored server-side and claimed atomically, so a code cannot be
replayed. Enabling, disabling or changing the password revokes all sessions.

## SSH certificates

`POST /api/v1/ssh/certificates` signs an OpenSSH certificate. The principal is
bound to the calling user; only an administrator may request arbitrary
principals. The CA public key is at `GET /api/v1/ssh/ca-key`. An optional
`hz-ssh-agent` service performs signing.

## Keyring and HSM

Stored secrets (ACME account keys, sealed private keys, TOTP secrets) are sealed
with AES-256-GCM. The key is derived from `HORMOZ_KEYRING_SECRET` with Argon2id
and a persistent salt (`HORMOZ_KEYRING_SALT` or `keyring.salt`).

- Keep `HORMOZ_KEYRING_SECRET` stable across restarts; changing it makes old
  sealed values unrecoverable.
- Use `hz-admin seal` / `hz-unseal` for operational recovery; `hz-unseal -`
  reads the envelope from stdin so it never appears in the process list.
- **PKCS#11:** build with `CGO_ENABLED=1` and configure the token. The
  encrypt-then-MAC path derives its HMAC key from the token and returns a
  single generic error on authentication failure.

## Backup and restore

```bash
# Backup (encrypts the archive; stores a .sha256 alongside)
BACKUP_PASSPHRASE='...' scripts/backup.sh

# Restore into a scratch database first (rehearsal)
BACKUP_PASSPHRASE='...' scripts/restore.sh backup.enc

# Restore into the live database
BACKUP_PASSPHRASE='...' scripts/restore.sh backup.enc hormoz_ssl
```

Notes:
- The archive is AES-256 encrypted. GCM is used when the local OpenSSL supports
  it; otherwise the script falls back to AES-256-CBC and prints a warning that
  the fallback is **not authenticated**.
- Back up the **CA keys and passphrases separately** (offline). A database
  backup alone cannot re-issue or revoke with the original CA key.
- Restore validates the target database name and uses `tar --no-absolute-names`.
- Verify the checksum before restoring.

## Upgrade, rollback, uninstall

**Upgrade (binary):**

```bash
# Back up first
scripts/backup.sh
# Stop, replace, start
sudo systemctl stop hormoz-ssl
sudo install -m 755 hormoz-ssl /opt/hormoz-ssl/hormoz-ssl
sudo systemctl start hormoz-ssl
curl -fsS http://localhost:8080/api/health/ready
```

Migrations run automatically at startup and are applied once, in lexical order.
Back up the database before a version jump that includes migrations.

**Rollback:** keep the previous binary (e.g. `hormoz-ssl.prev`) and restore the
pre-upgrade database backup if a migration is incompatible, then start the old
binary.

**Uninstall:**

```bash
sudo systemctl disable --now hormoz-ssl
sudo rm /etc/systemd/system/hormoz-ssl.service
# Keep /opt/hormoz-ssl/.env, the database and CA keys unless you intend to
# destroy the CA. Removing them is irreversible.
```

## Security model

- **Passwords:** Argon2id with validated PHC parameters.
- **Sessions:** JWT with server-side session records; `sid` revocation is
  checked on every request. Logout revokes the session and clears the cookie.
- **CSRF:** cookie-authenticated state-changing requests require
  `X-Requested-With: XMLHttpRequest`; the cookie is `HttpOnly`, `SameSite=Strict`,
  and `Secure` when `HORMOZ_COOKIE_SECURE=true`.
- **RBAC:** permissions such as `certificates.read`, `certificates.issue`,
  `certificates.revoke`, `users.write`, `acme.write`, `audit.read`,
  `settings.write`, `renewal.run`. API key scopes are intersected with the
  owner's current role at request time.
- **Rate limiting / lockout:** per-IP global and per-endpoint buckets plus
  login lockout.
- **Input handling:** JSON body limits, parameterized SQL, domain/principal
  validation.
- **Secrets:** never logged; reset tokens are not returned by the API unless
  `HORMOZ_DEV_RESET_TOKEN=true` (development only).
- **Headers/CORS:** exact-origin CORS allowlist; set HSTS/CSP consistently at
  the edge (Caddy config in `deployment/caddy/`).
- **Audit:** authentication, session, MFA, password, certificate and admin
  actions are recorded.

Hardening checklist:

1. Rotate the bootstrap password after first login.
2. Use HTTPS everywhere (`HORMOZ_COOKIE_SECURE=true`, HSTS at the edge).
3. Keep the Root CA offline; only the intermediate is online.
4. Store `.env`, `CREDENTIALS.txt`, `keyring.salt` and backups with mode `0600`.
5. Restrict Grafana/Prometheus to localhost or the internal network.
6. Pin the CA fingerprint for clients; do not use `--insecure`.
7. Back up the database and CA keys, and rehearse a restore.

## Monitoring

- `GET /metrics` — Prometheus metrics. The endpoint is gated: it answers only
  private-network peers (loopback or RFC 1918), optionally gated by
  `HORMOZ_METRICS_TOKEN`. Expose it only on the internal network or protect
  it at the edge.
- `GET /api/health`, `/api/health/live`, `/api/health/ready`.
- Prometheus and Grafana are provisioned from `monitoring/`. Grafana is on
  `3001` by default; change the admin password and restrict access.

## Testing

```bash
# Backend
cd backend
CGO_ENABLED=0 go vet ./...
CGO_ENABLED=0 go build ./...
CGO_ENABLED=0 go test ./...

# Frontend (type-check + production build)
cd frontend
npm ci
npm run build

# Optional integration scripts (need a running stack)
scripts/test-mfa.sh
scripts/test-revocation.sh
tests/integration/api_flow.sh
```

Unit tests cover JWT/session behaviour, password/PHC validation and TOTP. The
integration scripts require the Docker stack and a reachable step-ca.

## Development

```bash
# Backend hot loop
cd backend
CGO_ENABLED=0 go run ./cmd/hormoz-api

# Frontend dev server (Vite) proxying the API
cd frontend
npm install
npm run dev
```

Environment for local development:

```bash
HORMOZ_DATABASE_URL='file:./hormoz.db?_foreign_keys=on&_journal_mode=WAL'
HORMOZ_JWT_SECRET="$(openssl rand -base64 48)"
HORMOZ_KEYRING_SECRET="$(openssl rand -base64 48)"
HORMOZ_BOOTSTRAP_ADMIN_PASSWORD='change-me-now-1234'
HORMOZ_COOKIE_SECURE=false
HORMOZ_ALLOWED_ORIGINS=http://localhost:5173
```

## Project layout

```
backend/
  cmd/hormoz-api/      API + embedded dashboard (dist/)
  cmd/hz-admin/        admin CLI (hash, seal)
  cmd/hz-unseal/       keyring recovery
  cmd/hz-ssh-agent/    SSH signing agent
  cmd/hz-probe/        health probe
  internal/api/        HTTP handlers, auth, ACME proxy, CRL/OCSP
  internal/auth/       passwords, JWT
  internal/ca/         step-ca client
  internal/crl/        CRL generation
  internal/crypto/     keyring, Argon2id, PKCS#11
  internal/store/      DB access + migrations
  internal/mfa/        TOTP
  internal/renewal/    renewal loop
frontend/              React + TypeScript dashboard
ca/                    offline root/intermediate scripts
deployment/            Caddy, systemd, service configs
monitoring/            Prometheus + Grafana
scripts/               backup, restore, security scan, helpers
tests/                 integration and drill scripts
docs/                  architecture, API, security, operations
```

## Known limitations

- **step-ca dependency:** signing is delegated to step-ca; it is not embedded.
- **OCSP needs issuer material:** without `HORMOZ_OCSP_ISSUER_*` it is disabled.
- **PKCS#11 needs CGO** and a working token; the default build stubs it.
- **No database encryption at rest:** use disk encryption and TLS to PostgreSQL.
- **Transparency log is internal**, not a public CT log.
- **Grafana default credentials** must be changed before exposure.
- **Git history:** earlier releases committed a TOTP seed and an EAB credential.
  Those files are removed from the working tree, but the values remain in
  history — **rotate them** and, if the repo is shared, purge history.
- **OCSP needs issuer material:** without `HORMOZ_OCSP_ISSUER_*` it is disabled.
- **PKCS#11 needs CGO** and a working token; the default build stubs it.
- **No database encryption at rest:** use disk encryption and TLS to PostgreSQL.
- **Transparency log is internal**, not a public CT log.
- **Grafana default credentials** must be changed before exposure.
- **Git history:** earlier releases committed a TOTP seed and an EAB credential.
  Those files are removed from the working tree, but the values remain in
  history — **rotate them** and, if the repo is shared, purge history.

## Troubleshooting

| Symptom | Likely cause / fix |
|---|---|
| `HORMOZ_DATABASE_URL is required` | Set the DB URL in `.env`. |
| `JWT secret must have high entropy` | Use `openssl rand -base64 48`. |
| Dashboard shows a blank page | `frontend/dist` was not embedded; run `./build.sh` (it copies into `backend/cmd/hormoz-api/dist`). |
| `could not sign in` | Wrong password, locked account, or MFA challenge not completed. |
| ACME order fails | step-ca unreachable or provisioner name mismatch (`HORMOZ_STEP_CA_NAME`). |
| TLS verification fails for clients | Install the Root CA and pin its fingerprint. |
| `429 Too Many Requests` | Rate limit hit; wait or raise `HORMOZ_RATE_LIMIT_*`. |
| CRL not updating | `HORMOZ_CRL_ENABLED` false or the CA admin token missing. |
| Old sealed values unreadable | `HORMOZ_KEYRING_SECRET`/salt changed. Restore the original. |

## License and acknowledgments

Licensed under the **GNU Affero General Public License v3.0 or later**
(AGPL-3.0-or-later). See `LICENSE`.

Built on:

- [smallstep/certificates](https://github.com/smallstep/certificates) — PKI engine
- [golang-jwt/jwt](https://github.com/golang-jwt/jwt) — JWT
- [go-acme/lego](https://github.com/go-acme/lego) — ACME reference
- React + TypeScript — dashboard
- Inter — typography
