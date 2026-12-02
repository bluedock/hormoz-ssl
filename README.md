<p align="center">
  <img src="https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/frontend/public/favicon.svg" alt="Hormoz SSL" width="120" height="120">
</p>

<h1 align="center">Hormoz SSL</h1>

<p align="center">
  <strong>A modern, secure, private Certificate Authority platform</strong><br>
  Issue TLS certificates via ACME, manage them through a beautiful dashboard,<br>
  and run it all from a single binary — no Docker, no external dependencies.
</p>

<p align="center">
  <a href="#-quick-start"><strong>Quick Start</strong></a> •
  <a href="#-features"><strong>Features</strong></a> •
  <a href="#-security"><strong>Security</strong></a> •
  <a href="#-installation"><strong>Installation</strong></a> •
  <a href="#-usage"><strong>Usage</strong></a> •
  <a href="#-configuration"><strong>Configuration</strong></a> •
  <a href="https://github.com/hormoz-ssl/hormoz-ssl/blob/main/CHANGELOG.md"><strong>Changelog</strong></a>
</p>

<p align="center">
  <a href="https://github.com/hormoz-ssl/hormoz-ssl/releases/latest">
    <img src="https://img.shields.io/github/v/release/hormoz-ssl/hormoz-ssl?label=Latest%20Release&style=for-the-badge" alt="Latest Release">
  </a>
  <a href="https://github.com/hormoz-ssl/hormoz-ssl/actions/workflows/build.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/hormoz-ssl/hormoz-ssl/build.yml?label=Build&style=for-the-badge" alt="Build Status">
  </a>
  <a href="https://goreportcard.com/report/github.com/hormoz-ssl/hormoz-ssl">
    <img src="https://goreportcard.com/badge/github.com/hormoz-ssl/hormoz-ssl?style=for-the-badge" alt="Go Report Card">
  </a>
  <a href="https://github.com/hormoz-ssl/hormoz-ssl/blob/main/LICENSE">
      <img src="https://img.shields.io/badge/license-AGPL--3.0-blue?style=for-the-badge" alt="License: AGPL-3.0">
    </a>
  <a href="https://github.com/hormoz-ssl/hormoz-ssl/security/policy">
    <img src="https://img.shields.io/badge/Security-Policy-blue?style=for-the-badge" alt="Security Policy">
  </a>
</p>

---

## 🎯 What is Hormoz SSL?

**Hormoz SSL** is a complete, production-ready **private Certificate Authority** that you can run locally or on your own infrastructure. It issues real TLS certificates (trusted by systems that install your Root CA), serves them via the **ACME protocol (RFC 8555)**, and provides a **React dashboard** and **REST API** for management.

> **⚠️ Important**: This is a **private CA**. Certificates are **not publicly trusted** — they're trusted only by systems where you install the Hormoz SSL Root CA. Perfect for internal networks, homelabs, development, staging, and private clouds.

---

## ✨ Features

<table>
<tr>
<td width="50%">

### 🔐 **Certificate Authority**
- **ACME (RFC 8555)** — Full support: directory, registration, orders, authorizations, challenges (HTTP-01, DNS-01, TLS-ALPN-01), finalization, revocation
- **Automatic Renewal** — Configurable renewal engine with email notifications
- **Revocation** — CRL (RFC 5280) and OCSP (RFC 6960) with online Intermediate CA signing
- **Certificate Transparency** — Append-only hash chain log for auditability
- **Multiple Profiles** — TLS Server, TLS Client, Code Signing, SSH certificates

</td>
<td width="50%">

### 🎛️ **Management Interface**
- **Beautiful Dashboard** — Dark/light mode, responsive, accessible (WCAG AA)
- **REST API** — Complete API with OpenAPI spec, RBAC permissions
- **Audit Logging** — Immutable audit trail for all sensitive operations
- **Multi-Factor Auth** — TOTP (RFC 6238) with enrollment flow
- **SSH Certificates** — Issue SSH certificates signed by your CA

</td>
</tr>
<tr>
<td>

### 🛡️ **Security First**
- **Argon2id** — Memory-hard password hashing (OWASP recommended)
- **JWT Sessions** — Server-side validation, automatic revocation on sensitive changes
- **Rate Limiting** — Per-IP, per-endpoint, per-API-key token buckets
- **Max Sessions** — Configurable concurrent session limits
- **CSP + HSTS** — Nonce-based CSP, HSTS preload, full security headers
- **AES-256-GCM** — Authenticated encryption for all stored secrets
- **Hardware Keys** — PKCS#11 support (YubiHSM, SoftHSM, etc.)

</td>
<td>

### 🚀 **Zero-Dependency Deployment**
- **Single Binary** — Embedded frontend, no separate services
- **SQLite** — Local development with zero setup
- **PostgreSQL** — Production-ready with TLS
- **No Docker Required** — Runs as systemd service or foreground process
- **Cross-Platform** — Linux (amd64/arm64), macOS, FreeBSD

</td>
</tr>
</table>

---

## 🚀 Quick Start

### One-Line Install (Linux/macOS)

```bash
# Download and install latest release
curl -fsSL https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/install-universal.sh | bash

# Or with wget
wget -qO- https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/install-universal.sh | bash
```

### Manual Download

1. Go to [Releases](https://github.com/hormoz-ssl/hormoz-ssl/releases/latest)
2. Download the binary for your platform:
   - `hormoz-ssl-linux-amd64` (Linux x86_64)
   - `hormoz-ssl-linux-arm64` (Linux ARM64)
   - `hormoz-ssl-darwin-amd64` (macOS Intel)
   - `hormoz-ssl-darwin-arm64` (macOS Apple Silicon)
3. Make executable and run:
   ```bash
   chmod +x hormoz-ssl-*
   sudo mv hormoz-ssl-* /usr/local/bin/hormoz-ssl
   hormoz-ssl
   ```

### Start the Server

```bash
# Foreground (development)
hormoz-ssl

# Background (production)
hormoz-ssl &

# systemd (Linux production)
sudo systemctl enable --now hormoz-ssl
```

### Access the Dashboard

Open **https://localhost:9443** in your browser.

**Default credentials** (shown once during install, saved to `~/.config/hormoz-ssl/CREDENTIALS.txt`):
- **Username**: `admin`
- **Password**: *auto-generated secure password*

---

## 🛡️ Security Architecture

### Authentication & Sessions
| Feature | Implementation |
|---------|---------------|
| **Password Hashing** | Argon2id (3 iterations, 64MB memory, 2 threads) |
| **Password Policy** | Configurable: length, uppercase, lowercase, numbers, symbols, common pattern detection |
| **Session Management** | JWT with embedded session ID + server-side validation |
| **Session Revocation** | Automatic on password change, MFA disable, admin action |
| **Max Concurrent Sessions** | Configurable (default: 10), oldest revoked when exceeded |
| **MFA** | TOTP (RFC 6238) with secure enrollment flow |

### Transport Security
| Header | Value |
|--------|-------|
| **Strict-Transport-Security** | `max-age=31536000; includeSubDomains; preload` |
| **Content-Security-Policy** | Nonce-based, `script-src 'self' 'nonce-...'` |
| **X-Frame-Options** | `DENY` |
| **X-Content-Type-Options** | `nosniff` |
| **Referrer-Policy** | `strict-origin-when-cross-origin` |
| **Permissions-Policy** | `geolocation=(), microphone=(), camera=(), payment=()` |
| **Cross-Origin-Opener-Policy** | `same-origin` |
| **Cross-Origin-Resource-Policy** | `same-origin` |

### Rate Limiting
- **Global**: Configurable RPS/burst per IP (default: 20 RPS, 60 burst)
- **Per-Endpoint**: Stricter limits on auth endpoints (`/login`: 5 RPS, `/password`: 3 RPS)
- **Per-API-Key**: Separate token bucket for API key authentication
- **Automatic Cleanup**: Expired entries removed periodically

### Cryptography
| Component | Algorithm |
|-----------|-----------|
| **Keyring Encryption** | AES-256-GCM |
| **Key Derivation** | Argon2id (replaced SHA-256) |
| **JWT Signing** | HS256 |
| **Certificate Signing** | ECDSA P-256 (via step-ca) |
| **Hardware Tokens** | PKCS#11 (SoftHSM, YubiHSM, etc.) |

### Audit & Compliance
- **Immutable Audit Log** — All sensitive operations logged with actor, IP, user-agent, timestamp
- **Security.txt** — `/.well-known/security.txt` for vulnerability disclosure
- **CSP Violation Reporting** — `/api/v1/csp-report` endpoint
- **CORS Hardening** — Exact origin matching, no wildcard with credentials

---

## 📦 Installation Options

### Option 1: Universal Installer (Recommended)

```bash
# Latest stable
curl -fsSL https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/install-universal.sh | bash

# Specific version
VERSION=v1.2.3 curl -fsSL https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/install-universal.sh | bash

# Custom install directory
INSTALL_DIR=~/.local/bin curl -fsSL https://raw.githubusercontent.com/hormoz-ssl/hormoz-ssl/main/install-universal.sh | bash
```

### Option 2: Package Managers

```bash
# Homebrew (macOS/Linux)
brew tap hormoz-ssl/hormoz-ssl
brew install hormoz-ssl

# Arch Linux (AUR)
yay -S hormoz-ssl

# Debian/Ubuntu (apt)
curl -fsSL https://pkg.hormoz-ssl.dev/gpg.key | sudo gpg --dearmor -o /usr/share/keyrings/hormoz-ssl.gpg
echo "deb [signed-by=/usr/share/keyrings/hormoz-ssl.gpg] https://pkg.hormoz-ssl.dev/apt stable main" | sudo tee /etc/apt/sources.list.d/hormoz-ssl.list
sudo apt update && sudo apt install hormoz-ssl

# RPM (Fedora/RHEL)
sudo dnf config-manager --add-repo https://pkg.hormoz-ssl.dev/rpm/hormoz-ssl.repo
sudo dnf install hormoz-ssl
```

### Option 3: Docker

```bash
# Quick run
docker run -d \
  --name hormoz-ssl \
  -p 9443:9443 \
  -v hormoz-data:/data \
  -v ./config:/config:ro \
  ghcr.io/hormoz-ssl/hormoz-ssl:latest

# Docker Compose (production stack)
git clone https://github.com/hormoz-ssl/hormoz-ssl
cd hormoz-ssl
docker compose up -d
```

### Option 4: Build from Source

```bash
# Requirements: Go 1.24+, Node.js 20+ (for frontend)
git clone https://github.com/hormoz-ssl/hormoz-ssl
cd hormoz-ssl
./build.sh

# Output: ./hormoz-ssl, ./hz-admin, ./hz-unseal
```

---

## ⚙️ Configuration

All configuration via environment variables or `.env` file:

```bash
# Database
HORMOZ_DATABASE_URL=file:./hormoz.db?_foreign_keys=on&_journal_mode=WAL
# HORMOZ_DATABASE_URL=postgres://user:pass@host:5432/db?sslmode=require

# Security (REQUIRED - auto-generated by installer)
HORMOZ_JWT_SECRET=...
HORMOZ_KEYRING_SECRET=...
HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=...

# Rate Limiting
HORMOZ_RATE_LIMIT_RPS=20
HORMOZ_RATE_LIMIT_BURST=60
HORMOZ_MAX_SESSIONS_PER_USER=10

# Password Policy
HORMOZ_MIN_PASSWORD_LENGTH=14
HORMOZ_REQUIRE_UPPERCASE=true
HORMOZ_REQUIRE_LOWERCASE=true
HORMOZ_REQUIRE_NUMBERS=true
HORMOZ_REQUIRE_SYMBOLS=true

# ACME / Certificates
HORMOZ_CERT_DURATION=2160h      # 90 days
HORMOZ_RENEW_BEFORE=720h        # 30 days
HORMOZ_ALLOW_WILDCARDS=true
HORMOZ_ALLOW_IP_ADDRESSES=true
```

See [`.env.example`](.env.example) for all options.

---

## 📖 Usage

### Dashboard
Navigate to **https://localhost:9443** — manage certificates, domains, ACME accounts, users, and view audit logs.

### CLI Tools
```bash
# Admin CLI (requires HORMOZ_KEYRING_SECRET in env)
hz-admin hash "password"      # Argon2id hash a password
hz-admin seal "secret"        # Encrypt secret with keyring
hz-admin unseal "enc:..."     # Decrypt secret

# Unseal tool (for recovery)
hz-unseal "enc:..."
```

### REST API
```bash
# Login
curl -X POST https://localhost:9443/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"..."}'

# List certificates (with token)
curl -H "Authorization: Bearer $TOKEN" \
  https://localhost:9443/api/v1/certificates

# Issue certificate
curl -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d '{"common_name":"example.com","sans":["www.example.com"]}' \
  https://localhost:9443/api/v1/certificates
```

### ACME Client (Certbot, acme.sh, Caddy)
```bash
# Certbot
certbot certonly --standalone \
  --server https://localhost:9443/acme/acme/directory \
  -d example.com

# acme.sh
acme.sh --issue --server https://localhost:9443/acme/acme/directory -d example.com

# Caddy (Caddyfile)
example.com {
  tls {
    ca https://localhost:9443/acme/acme/directory
  }
}
```

> **Note**: Clients must trust your Root CA. Install `~/.config/hormoz-ssl/ca/root_ca.crt` to system trust store.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                      hormoz-ssl (single binary)                 │
├─────────────────────────────────────────────────────────────────┤
│  ┌──────────────┐  ┌──────────────┐  ┌──────────────────────┐  │
│  │   HTTP API   │  │  ACME Server │  │  Embedded Frontend   │  │
│  │  (REST/JSON) │  │   (RFC 8555) │  │   (React + TS)       │  │
│  └──────┬───────┘  └──────┬───────┘  └──────────┬───────────┘  │
│         │                 │                      │              │
│         └─────────────────┼──────────────────────┘              │
│                           ▼                                     │
│              ┌────────────────────────┐                         │
│              │   SQLite / PostgreSQL   │                         │
│              │  (certs, users, audit)  │                         │
│              └───────────┬────────────┘                         │
│                          │                                      │
│              ┌───────────▼───────────┐                          │
│              │   step-ca (embedded   │                          │
│              │   or external)        │                          │
│              └───────────────────────┘                          │
└─────────────────────────────────────────────────────────────────┘
```

### Project Structure
```
hormoz-ssl/
├── backend/
│   ├── cmd/hormoz-api/      # Main entry point
│   ├── cmd/hz-admin/        # Admin CLI
│   ├── cmd/hz-unseal/       # Recovery tool
│   └── internal/            # Core packages
│       ├── api/             # HTTP handlers, middleware
│       ├── auth/            # Argon2id, JWT, TOTP, policies
│       ├── crypto/          # AES-256-GCM keyring, Argon2id KDF
│       ├── store/           # SQLite/PostgreSQL, migrations
│       ├── ca/              # step-ca client, ACME, profiles
│       ├── audit/           # Immutable audit logging
│       ├── renewal/         # Automatic renewal engine
│       └── config/          # Environment configuration
├── frontend/                # React + TypeScript (embedded)
├── deployment/
│   └── hormoz-ssl.service   # Systemd unit
├── install-universal.sh     # Universal installer
├── build.sh                 # Build script
└── .env.example             # Configuration template
```

---

## 🔒 Security

### Reporting Vulnerabilities
See [SECURITY.md](SECURITY.md) for our vulnerability disclosure policy.
Report security issues to: **security@hormoz-ssl.local**

### Security Features Summary
- ✅ Argon2id password hashing (OWASP recommended)
- ✅ Configurable password complexity requirements
- ✅ JWT with server-side session validation
- ✅ Automatic session revocation on sensitive changes
- ✅ Per-IP, per-endpoint, per-API-key rate limiting
- ✅ Max concurrent sessions enforcement
- ✅ HSTS preload, CSP with nonces, full security headers
- ✅ AES-256-GCM authenticated encryption
- ✅ Argon2id key derivation for software keyring
- ✅ PKCS#11 hardware token support
- ✅ Comprehensive audit logging
- ✅ Security.txt + CSP violation reporting
- ✅ Hardened CORS, no wildcard with credentials

### Hardening Checklist for Production
- [ ] Use PostgreSQL with `sslmode=require`
- [ ] Configure valid TLS certificates on reverse proxy
- [ ] Set `HORMOZ_ALLOWED_ORIGINS` to exact dashboard URL
- [ ] Enable log aggregation and monitoring
- [ ] Configure encrypted database backups
- [ ] Review and adjust rate limits for your traffic
- [ ] Set up CSP violation monitoring dashboard
- [ ] Update `security.txt` with your contact information

---

## 🤝 Contributing

We welcome contributions! Please see [CONTRIBUTING.md](CONTRIBUTING.md) for guidelines.

```bash
# Development setup
git clone https://github.com/hormoz-ssl/hormoz-ssl
cd hormoz-ssl

# Build frontend
cd frontend && npm install && npm run build

# Build backend with embedded frontend
cd ../backend && go generate ./... && CGO_ENABLED=0 go build -o ../hormoz-ssl ./cmd/hormoz-api

# Run tests
go test ./...
```

---

## 📄 License

**GNU Affero General Public License v3.0 (AGPL-3.0)** — see [LICENSE](LICENSE) for details.

This license requires that anyone who modifies the software and runs it over a network must provide the corresponding source code to users interacting with it. This ensures the freedom to study, modify, and share the software is preserved even when deployed as a network service.

---

## 🙏 Acknowledgments

- [smallstep/certificates](https://github.com/smallstep/certificates) — Go PKI library
- [golang-jwt/jwt](https://github.com/golang-jwt/jwt) — JWT implementation
- [go-acme/lego](https://github.com/go-acme/lego) — ACME client reference
- [React](https://react.dev/) + [TypeScript](https://www.typescriptlang.org/) — Frontend
- [Inter Font](https://rsms.me/inter/) — Beautiful typography

---

## 📞 Support

- **Documentation**: [GitHub Wiki](https://github.com/hormoz-ssl/hormoz-ssl/wiki)
- **Issues**: [GitHub Issues](https://github.com/hormoz-ssl/hormoz-ssl/issues)
- **Discussions**: [GitHub Discussions](https://github.com/hormoz-ssl/hormoz-ssl/discussions)
- **Security**: security@hormoz-ssl.local

---

<p align="center">
  <strong>Built with ❤️ for the homelab and self-hosting community</strong><br>
  <sub>If you find Hormoz SSL useful, please ⭐ the repository!</sub>
</p>
