# Hormoz SSL

A private Certificate Authority platform. Issue TLS certificates via ACME and manage them through a dashboard. The API is a single Go binary with an embedded dashboard; a Docker Compose stack is also provided for PostgreSQL, step-ca, a proxy, and monitoring.

## What it is

Hormoz SSL is a self-hosted private CA. It issues real TLS certificates (trusted by systems that install your Root CA), serves them via the ACME protocol (RFC 8555), and provides a React dashboard and REST API for management.

This is a private CA — certificates are not publicly trusted. They are trusted only by systems where you install the Hormoz SSL Root CA. Suitable for internal networks, homelabs, development, staging, and private clouds.

## Features

- **Certificate Authority** — ACME (RFC 8555) support, automatic renewal, revocation (CRL/OCSP), certificate transparency log, multiple profiles (TLS server, TLS client, code signing, SSH certificates)
- **Management** — React dashboard (dark/light mode), REST API with OpenAPI spec, audit logging, MFA (TOTP), SSH certificates
- **Security** — Argon2id password hashing, JWT sessions with revocation, rate limiting per IP/endpoint/API key, AES-256-GCM keyring, PKCS#11 hardware token support, HSTS/CSP headers
- **Deployment** — Single Go binary with embedded frontend, SQLite (development) or PostgreSQL (production), systemd service, no Docker required

## Quick Start (Linux)

One-line install:

```bash
curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash
```

Or with wget:

```bash
wget -qO- https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash
```

The installer downloads a release binary, verifies its SHA-256 checksum against the release `checksums.txt`, installs it to `$INSTALL_DIR`, and writes one-time credentials to `~/.config/hormoz-ssl/CREDENTIALS.txt` (mode 0600).

Start the server:

```bash
# Foreground (development)
hormoz-ssl

# Background (production)
hormoz-ssl &

# systemd (Linux production)
sudo systemctl enable --now hormoz-ssl
```

By default the API listens on plain HTTP at **http://localhost:8080**. Put it behind a TLS reverse proxy (see `deployment/caddy/`) before exposing it. Credentials are saved to `~/.config/hormoz-ssl/CREDENTIALS.txt` with mode 0600.

## Installation options

### Universal installer (recommended)

```bash
# Latest stable
curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash

# Specific version
VERSION=v1.0.0 curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash

# Custom install directory
INSTALL_DIR=~/.local/bin curl -fsSL https://raw.githubusercontent.com/bluedock/hormoz-ssl/main/install-universal.sh | bash
```

### Build from source

Requirements: Go 1.24+, Node.js 20+

```bash
git clone https://github.com/bluedock/hormoz-ssl
cd hormoz-ssl
./build.sh
```

Output: `./hormoz-ssl`, `./hz-admin`, `./hz-unseal`

## Configuration

All settings via environment variables or `.env` file:

```bash
HORMOZ_DATABASE_URL=file:./hormoz.db?_foreign_keys=on&_journal_mode=WAL
HORMOZ_JWT_SECRET=...
HORMOZ_KEYRING_SECRET=...
HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=...
HORMOZ_RATE_LIMIT_RPS=20
HORMOZ_RATE_LIMIT_BURST=60
HORMOZ_MAX_SESSIONS_PER_USER=10
HORMOZ_MIN_PASSWORD_LENGTH=14
HORMOZ_CERT_DURATION=2160h
HORMOZ_RENEW_BEFORE=720h
```

See `.env.example` for all options.

## Usage

### Dashboard

Navigate to the address of your API/proxy — manage certificates, domains, ACME accounts, users, and audit logs.

### CLI tools

```bash
hz-admin hash "password"
hz-admin seal "secret"
hz-admin unseal "enc:..."
hz-unseal "enc:..."
```

### REST API

```bash
curl -X POST http://localhost:8080/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"..."}'

# The browser dashboard uses an HttpOnly cookie; API clients use a bearer token.
curl -H "Authorization: Bearer <token>" http://localhost:8080/api/v1/certificates
```

### ACME client (certbot, acme.sh, Caddy)

```bash
certbot certonly --standalone   --server https://localhost:9443/acme/acme/directory   -d example.com
```

Clients must trust your Root CA. Fetch it from `/api/v1/ca/root.pem` and verify its SHA-256 fingerprint out of band before adding it to the system trust store. The one-line onboarding script requires `HORMOZ_CA_FINGERPRINT`.

## Security

Report vulnerabilities to: **security@hormoz-ssl.local**

See `SECURITY.md` for the disclosure policy.

Key security features:
- Argon2id password hashing (OWASP recommended)
- JWT with server-side session validation
- Automatic session revocation on sensitive changes
- Per-IP and per-endpoint rate limiting
- HSTS, CSP and security headers (configure them consistently at the reverse proxy)
- AES-256-GCM authenticated encryption
- Argon2id key derivation for software keyring
- PKCS#11 hardware token support
- Comprehensive audit logging

## How it works

Hormoz SSL is a single Go binary that embeds a React frontend. It runs four logical services inside one process:

1. **HTTP API server** — REST endpoints for certificates, domains, users, ACME accounts, and audit logs. Authenticated with JWT sessions; every sensitive action is written to the immutable audit log.
2. **ACME server** — RFC 8555 directory, registration, orders, authorizations, and challenges (HTTP-01, DNS-01, TLS-ALPN-01). Issues certificates through the embedded CA.
3. **Private CA** — step-ca engine (embedded or external) signs certificates using your Root CA and intermediate CAs. Maintains a CRL and OCSP responder for revocation.
4. **Keyring** — AES-256-GCM encrypted secret store with Argon2id key derivation. Supports PKCS#11 hardware tokens (YubiHSM, SoftHSM).

### Certificate issuance flow

1. Client (certbot, acme.sh, Caddy) contacts `https://your-ca:9443/acme/acme/directory`
2. ACME server validates domain ownership via the chosen challenge
3. CA signs the certificate and returns the leaf cert + chain
4. Client installs the certificate; your systems trust it after installing `~/.config/hormoz-ssl/ca/root_ca.crt`

### Data flow

```
Client (ACME / Dashboard / CLI)
        |
        v
HTTP API / ACME server (single Go binary)
        |
        v
SQLite (dev) or PostgreSQL (prod)  <- certs, users, audit log, domains
        |
        v
step-ca (embedded or external)     <- Root CA, intermediates, signing
        |
        v
Keyring (AES-256-GCM + Argon2id)   <- seals all stored secrets
```

### Project layout

- `backend/cmd/hormoz-api/` — main entry point
- `backend/cmd/hz-admin/` — admin CLI (hash, seal, unseal)
- `backend/cmd/hz-unseal/` — recovery tool
- `backend/internal/` — auth, crypto, store, ca, audit, renewal, config
- `frontend/` — React + TypeScript (embedded in the binary)
- `deployment/hormoz-ssl.service` — systemd unit for production
- `install-universal.sh` — one-line installer
- `build.sh` — build script

## Contributing

We welcome contributions.

```bash
# Development setup
git clone https://github.com/bluedock/hormoz-ssl
cd hormoz-ssl

# Build frontend
cd frontend && npm install && npm run build

# Build backend with embedded frontend
cd ../backend && go generate ./... && CGO_ENABLED=0 go build -o ../hormoz-ssl ./cmd/hormoz-api

# Run tests
go test ./...
```

## Acknowledgments

- smallstep/certificates — Go PKI library
- golang-jwt/jwt — JWT implementation
- go-acme/lego — ACME client reference
- React + TypeScript — Frontend
- Inter Font — Typography
