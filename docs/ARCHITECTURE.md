# Architecture

## Overview

```
                    ┌──────────────────────────────────────────┐
   Browser  ───────▶│  Caddy (edge)                            │
   ACME client ────▶│  :8080 HTTP → :9443 HTTPS                │
                    │  /  → frontend    /api/* → api           │
                    │  /acme/* → step-ca                       │
                    │  /.well-known/acme-challenge/* → step-ca  │
                    └───────────────┬──────────────────────────┘
                                    │ hormoz-app (internal)
              ┌─────────────────────┼─────────────────────┐
              ▼                     ▼                     ▼
        ┌──────────┐          ┌──────────┐        ┌──────────────────┐
        │ frontend │          │   api    │        │  challenge-      │
        │ nginx    │          │  Go      │        │  responder       │
        │ React SPA│          │          │        │  (HTTP-01)       │
        └──────────┘          └────┬─────┘        └──────────────────┘
                                   │
                    ┌──────────────┴───────────────┐
                    ▼                              ▼
            ┌───────────────┐             ┌────────────────┐
            │   postgres    │             │    step-ca     │
            │ (management)  │             │  (issuance)    │
            └───────────────┘             └────────┬───────┘
                                                   │ one-time signing
                                          ┌────────▼─────────┐
                                          │  offline Root CA │
                                          │  (never online)  │
                                          └──────────────────┘
```

## Components

### Offline Root CA

`ca/offline-root/` holds the Root CA:

- `root_ca_key.pem`  -  an encrypted private key (PKCS#8, AES-256-CBC), 20-year
  validity, generated with OpenSSL;
- `root_ca_cert.pem`  -  the self-signed Root certificate;
- `root.pass`  -  the passphrase file, mode `0600`;
- `bootstrap/`  -  the material needed to create an Intermediate.

The Root key is used exactly once, inside a short-lived container that runs
`step ca init` and signs the Intermediate. It is never copied into
`ca/step-ca/`, never mounted into a long-running container and never reachable
from the network.

### Online Intermediate CA

`ca/step-ca/` holds the online material:

- `config/ca.json`  -  the CA configuration, listing the `admin` (JWK) and
  `acme` (ACME) provisioners;
- `secrets/intermediate_ca_key`  -  the encrypted Intermediate key;
- `secrets/password`  -  the Intermediate key password;
- `certs/intermediate_ca.crt`, `certs/root_ca.crt`  -  the chain.

step-ca serves the RFC 8555 directory at `/acme/<provisioner>/directory`, so
the live directory is `/acme/acme/directory`.

### Management API (Go)

`backend/` is a Go 1.26 service:

| Package | Responsibility |
|---|---|
| `internal/api` | HTTP routing, handlers, middleware, OpenAPI |
| `internal/auth` | Argon2id hashing, JWT, API key generation |
| `internal/audit` | the append-only audit log |
| `internal/ca` | the ACME client (golang.org/x/crypto/acme) |
| `internal/config` | environment configuration |
| `internal/crypto` | the AES-256-GCM keyring |
| `internal/renewal` | the renewal engine |
| `internal/store` | PostgreSQL access and migrations |

The API is the only component that talks to step-ca, and it does so over ACME
only. The API never holds a CA private key: it holds the ACME **account** key,
which is sealed with the keyring before it is written to the database.

### Dashboard

`frontend/` is a React 18 + TypeScript application built with Vite. It talks
to the API through the reverse proxy, so the browser never needs the
container-internal address.

### Challenge responder

`deployment/challenge-responder/` answers
`/.well-known/acme-challenge/<token>` on port 80 **inside the compose
network**. It serves the token from the platform database, or from a shared
webroot volume when an external ACME client wrote the file itself.

This solves the HTTP-01 problem on a host where port 80 is already taken: the
responder is never published on the host, so it cannot collide with an
existing service. Docker's embedded DNS resolves the validation target to it
through a network alias.

### Data model

| Table | Purpose |
|---|---|
| `roles`, `users` | RBAC: the role holds a JSONB permission list |
| `api_keys` | hashed API keys with a display prefix and scopes |
| `domains` | the names this authority may certify |
| `acme_accounts` | the ACME accounts, with the key sealed in `jwk->>'d'` |
| `acme_orders`, `acme_authorizations`, `acme_challenges` | the ACME flow |
| `certificates` | the issued leaves with their SANs, chain and fingerprint |
| `revocations` | the revocation records |
| `audit_events` | the append-only audit trail |
| `system_config`, `sessions` | settings and session bookkeeping |

## Threat model (STRIDE)

| Threat | Mitigation | Where |
|---|---|---|
| **Spoofing**  -  an attacker impersonates the CA | The Root CA key never leaves the offline host; the API holds only an ACME account key; the API trusts the CA's certificate against the Hormoz SSL chain | `ca/`, `internal/ca` |
| **Spoofing**  -  an attacker steals a session | Argon2id passwords, HS256 JWT with an expiry, account lockout after 5 failures, API keys stored as SHA-256 hashes | `internal/auth` |
| **Tampering**  -  a certificate is altered in the database | The database is internal; every privileged action is written to an append-only audit log; the ACME account key is sealed with AES-256-GCM | `internal/audit`, `internal/crypto` |
| **Tampering**  -  the CA configuration is altered | `ca/step-ca/` is mounted read-only into the container; the file permissions are `0600` and owned by uid 1000 | `docker-compose.yml` |
| **Repudiation**  -  an operator denies an action | Every issuance, renewal, revocation, login and permission denial is recorded with the actor, the resource, the IP and the user agent | `audit_events` |
| **Information disclosure**  -  a CA private key leaks | The Root key is offline; the API container cannot mount `ca/certs` or `ca/offline-root`; the ACME account key is encrypted at rest; no endpoint ever returns a private key | `docker-compose.yml`, `internal/crypto` |
| **Information disclosure**  -  a secret leaks through the API | The API never returns a password hash or an API key twice; the responses are checked by the integration test | `tests/integration/api_flow.sh` |
| **Denial of service**  -  the API is flooded | A per-IP token bucket limiter, a global rate limit, the request body capped at 1 MB, and HTTP timeouts | `internal/api/server.go` |
| **Denial of service**  -  the database is exhausted | The container has a memory limit, PostgreSQL has its own limits, and the renewal engine is a single ticker | `docker-compose.yml` |
| **Elevation of privilege**  -  a viewer issues a certificate | Every route declares the permission it needs; the permission comes from the role in the database, not from the client | `internal/auth`, `internal/api` |
| **Elevation of privilege**  -  a wrong domain is certified | The ACME challenge must be solved by whoever controls the domain; the platform only issues after the CA validated the authorization | step-ca |
| **Elevation of privilege**  -  an SSRF through the challenge flow | The domain is validated syntactically, the resolution rejects loopback and link-local addresses, and the CA resolves the name itself | `internal/ca/util.go` |
| **Repudiation**  -  an issuance is not traceable | The `audit_events` table records the actor, the action, the resource, the status, the IP and the details as JSON | `internal/audit` |

## Network segmentation

| Network | Members | External? |
|---|---|---|
| `hormoz-edge` | caddy | yes |
| `hormoz-app` | caddy, api, frontend, step-ca, challenge-responder, grafana | no (`internal: true`) |
| `hormoz-data` | postgres, api | no (`internal: true`) |
| `hormoz-metrics` | prometheus, grafana | no (`internal: true`) |

The certificate authority is never published on the host. Only Caddy is, and
it is the single ingress point.

## Certificate issuance flow

1. An operator (or an API key) posts a list of domains.
2. The API validates the names syntactically and rejects IP literals unless
   they are explicitly allowed.
3. The API finds or creates the ACME account; the account key is sealed with
   the keyring.
4. The API creates an ACME order and reads the authorizations.
5. For HTTP-01, the API computes the key authorization, stores it, and asks
   the CA to validate. The CA fetches the token from the domain.
6. The API finalises the order with a freshly generated ECDSA P-256 key.
7. The CA issues the certificate and returns the leaf and the chain.
8. The API stores the certificate, the chain, the SANs, the serial and the
   SHA-256 fingerprint, and writes an audit event.

## Renewal flow

The renewal engine runs every 15 minutes by default. It selects the active
certificates whose `not_after` is inside the renewal window, re-runs the same
issuance path and marks the previous certificate as superseded (revoked with
the reason "superseded by renewal").
