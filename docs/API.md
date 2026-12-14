# API

The management API is served by the Go service under `/api/v1` and documented
in OpenAPI 3.1 at `/openapi.yaml`. The live document is served by the running
deployment:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
     https://ca.hormoz-ssl.local:9443/openapi.yaml
```

## Authentication

Two mechanisms are accepted in the `Authorization: Bearer` header:

| Credential | Format | Notes |
|---|---|---|
| Session token | JWT (HS256) | returned by `POST /api/v1/auth/login`, valid for 12 hours |
| API key | `hsk_…` | returned once by `POST /api/v1/api-keys`, carries explicit scopes |

```bash
PW=$(grep '^HORMOZ_BOOTSTRAP_ADMIN_PASSWORD=' .env | cut -d= -f2-)
TOKEN=$(curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/login \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$PW\"}" \
  | python3 -c 'import sys,json;print(json.load(sys.stdin)["access_token"])')
```

## The second factor

An account with a second factor answers the sign in in two steps. The first
step returns a short-lived challenge instead of a session token:

```json
{"mfa_required": true, "challenge": "G_AUCGcodSgztGpjKGEEPStm-XR0sOxV"}
```

The second step sends that challenge together with the one-time code and
receives the session token:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/mfa/verify \
  -H 'Content-Type: application/json' \
  -d '{"challenge":"<challenge>","code":"<code>"}'
```

The challenge is valid for five minutes and can only be used once. A wrong
code counts as a failed attempt of the login: the challenge dies after five
wrong codes, and the account is locked after the configured number of failed
logins. A code that was already used is refused even with a new challenge.

When the phone of the user is gone, a recovery code replaces the code of the
authenticator app:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/mfa/recovery \
  -H 'Content-Type: application/json' \
  -d '{"challenge":"<challenge>","code":"<recovery code>"}'
```

A recovery code can only be used once. The codes are handed out when the
second factor is enabled and are shown only once; the database holds their
hash.

The enrolment returns the secret and the URI that the authenticator app
scans. The password of the user is required, so a stolen session alone
cannot turn the second factor on or off:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/auth/mfa/enroll \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"password":"<password>"}'
```

The secret is stored sealed in the database. It is never returned by any
other endpoint.

An administrator turns the second factor of a user off when no recovery code
is left. The sessions of the user are revoked and the recovery codes are
deleted:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/users/2/mfa/reset \
  -H "Authorization: Bearer $TOKEN"
```

## Roles and permissions

| Role | Permissions |
|---|---|
| `admin` | `*`  -  everything |
| `operator` | issue, renew, revoke, manage domains and ACME accounts, run the renewal, read the audit log and the settings |
| `auditor` | read everything, including the audit log; run the renewal |
| `viewer` | read the certificates, domains and ACME accounts |

## Endpoints

### System

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/health` |  -  | database and CA health (503 when degraded) |
| GET | `/api/health/live` |  -  | liveness probe |
| GET | `/api/health/ready` |  -  | readiness probe |
| GET | `/metrics` | private peer or bearer token | Prometheus exposition; not proxied publicly, `HORMOZ_METRICS_TOKEN` adds a token gate |

### Authentication

| Method | Path | Permission | Purpose |
|---|---|---|---|
| POST | `/api/v1/auth/login` |  -  | sign in, obtain a token |
| POST | `/api/v1/auth/logout` | any | end the session |
| GET | `/api/v1/auth/me` | any | the current user and its permissions |
| POST | `/api/v1/auth/password` | any | change the own password |
| POST | `/api/v1/auth/mfa/verify` |  -  | finish a sign in that needs a one-time code |
| POST | `/api/v1/auth/mfa/recovery` |  -  | finish a sign in with a recovery code |
| GET | `/api/v1/auth/mfa` | any | whether the second factor is enabled and how many recovery codes are left |
| POST | `/api/v1/auth/mfa/enroll` | any | start the enrolment, needs the password, returns the secret and the otpauth URI |
| POST | `/api/v1/auth/mfa/confirm` | any | confirm the enrolment with the first valid code, returns the recovery codes |
| POST | `/api/v1/auth/mfa/disable` | any | turn the second factor off, needs the password and a code |
| POST | `/api/v1/users/{id}/mfa/reset` | `users.write` | turn the second factor of a user off and revoke its sessions |

### Certificates

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/certificates` | `certificates.read` | list, with `status`, `domain`, `q`, `limit`, `offset` |
| POST | `/api/v1/certificates` | `certificates.issue` | issue through ACME (HTTP-01) |
| GET | `/api/v1/certificates/{id}` | `certificates.read` | the details of one certificate |
| GET | `/api/v1/certificates/{id}/chain` | `certificates.read` | the PEM chain |
| GET | `/api/v1/certificates/{id}/download` | `certificates.read` | the PEM chain as a download |
| POST | `/api/v1/certificates/{id}/revoke` | `certificates.revoke` | revoke, with an RFC 5280 reason |
| POST | `/api/v1/certificates/{id}/renew` | `certificates.issue` | re-issue and supersede the old one |

Issue a certificate:

```bash
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
  -X POST https://ca.hormoz-ssl.local:9443/api/v1/certificates \
  -H "Authorization: Bearer $TOKEN" -H 'Content-Type: application/json' \
  -d '{"domains":["acme-test.local"],"auto_renew":true}'
```

The response:

```json
{
  "certificate": {
    "id": 283,
    "serial_number": "546826e99bcf8d89726a5f08843a33b",
    "common_name": "acme-test.local",
    "sans": ["acme-test.local"],
    "issuer": "CN=Hormoz SSL Intermediate CA,O=Hormoz SSL",
    "not_before": "2026-11-29T11:27:44Z",
    "not_after": "2026-11-30T11:27:44Z",
    "key_algorithm": "ECDSA",
    "signature_algorithm": "ECDSA-SHA256",
    "fingerprint_sha256": "…",
    "status": "active",
    "auto_renew": true,
    "expires_in_days": 1
  },
  "chain": "-----BEGIN CERTIFICATE-----\n…",
  "order_url": "https://step-ca:9000/acme/acme/order/…"
}
```

### Revocation

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/crl` |  -  | the certificate revocation list in DER |
| GET | `/api/v1/crl.pem` |  -  | the certificate revocation list in PEM |
| POST | `/api/v1/ocsp` |  -  | the OCSP responder, answers with `application/ocsp-response` |

The CRL and the OCSP responses are signed by the online Intermediate CA. The
CRL is rebuilt every few minutes and lists every revoked certificate; the
OCSP responder answers for a single serial number and reports `good`,
`revoked` or `unknown`.

```bash
# the revocation list
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
     https://ca.hormoz-ssl.local:9443/api/v1/crl -o crl.der
openssl crl -in crl.der -inform DER -noout -text

# the OCSP responder
openssl ocsp -issuer ca/public/intermediate_ca.crt -cert leaf.pem \
     -reqout req.der -no_nonce
curl -sk --resolve ca.hormoz-ssl.local:9443:127.0.0.1 \
     -X POST https://ca.hormoz-ssl.local:9443/api/v1/ocsp \
     -H 'Content-Type: application/ocsp-request' \
     --data-binary @req.der -o resp.der
openssl ocsp -respin resp.der -resp_text -CAfile ca/public/root_ca.crt
```

### Domains

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/domains` | `domains.read` | list |
| POST | `/api/v1/domains` | `domains.write` | register |
| GET | `/api/v1/domains/{id}` | `domains.read` | one domain |
| PATCH | `/api/v1/domains/{id}` | `domains.write` | update |
| DELETE | `/api/v1/domains/{id}` | `domains.write` | delete |

### ACME

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET | `/api/v1/acme/accounts` | `acme.read` | list the accounts (never the key) |
| POST | `/api/v1/acme/accounts` | `acme.write` | register an account |
| GET | `/api/v1/acme/directory` | `acme.read` | the directory of the backing CA |
| GET | `/api/v1/acme/orders` | `acme.read` | the recent orders |

### Users, keys, audit, settings

| Method | Path | Permission | Purpose |
|---|---|---|---|
| GET/POST | `/api/v1/users` | `users.read` / `users.write` | list, create |
| PUT/DELETE | `/api/v1/users/{id}` | `users.write` | update, delete |
| GET/POST | `/api/v1/api-keys` | `users.read` / `users.write` | list, create |
| DELETE | `/api/v1/api-keys/{id}` | `users.write` | revoke a key |
| GET | `/api/v1/audit` | `audit.read` | the audit trail |
| GET | `/api/v1/settings` | `settings.read` | the settings |
| PUT | `/api/v1/settings/{key}` | `settings.write` | store a setting |
| GET | `/api/v1/renewal/due` | `renewal.run` | the certificates inside the renewal window |
| POST | `/api/v1/renewal/run` | `renewal.run` | run the renewal now |

## Error format

```json
{"error": {"code": "forbidden", "message": "missing permission: certificates.issue"}}
```

| Code | HTTP | Meaning |
|---|---|---|
| `unauthorized` | 401 | no or invalid credential |
| `forbidden` | 403 | the credential lacks the permission |
| `invalid_request` | 400 | the body is malformed |
| `invalid_domain` | 400 | the name is not a valid domain |
| `invalid_verification` | 400 | the validation method is unknown |
| `domain_exists` | 409 | the domain is already registered |
| `user_exists` | 409 | the username is taken |
| `already_revoked` | 409 | the certificate is already revoked |
| `account_locked` | 429 | too many failed logins |
| `rate_limited` | 429 | the per-IP limiter fired |
| `acme_error` | 502 | the certificate authority refused the operation |
| `validation_failed` | 502 | the domain validation failed |
| `internal_error` | 500 | an unexpected failure |

## Guarantees

- No endpoint ever returns a CA private key.
- No endpoint returns an ACME account private key: it is sealed with
  AES-256-GCM before it reaches the database.
- An API key is returned exactly once, when it is created.
- Every privileged action is written to the audit log.

## The transparency log

The authority writes every certificate that it issues into a log, so the
operator and the customer can see that no certificate was issued outside
of the platform.

The log is a hash chain: every entry holds the hash of the entry before
it, and the hash of every entry covers its own content. A certificate
that was taken out of the log changes every hash after it, and the chain
does not verify any more.

| Endpoint | What it does |
|---|---|
| `GET /api/v1/transparency/log` | the whole log, the head of the chain and the size of it |
| `GET /api/v1/transparency/proof?serial=<serial>` | the entry of a certificate, the entries that follow it and the result of the check of the chain |
| `POST /api/v1/transparency/verify` | the check of a proof that a client holds, with the serial and the hash of the entry |

The proof carries the entries that follow the certificate, up to the head
of the chain, so a client can check the chain from the certificate to the
head without reading the whole log.

## The dns-01 challenge

The dns-01 challenge proves the control of a name with a record of the
type TXT under the name itself. It is the only challenge that works for
a wildcard and for a server that the authority cannot reach on the port
80.

The domain chooses the type of the challenge. A domain with the
verification `dns01` uses it, and so does every wildcard.

The domain carries the provider of its DNS in the notes, in the form of
a JSON object:

```json
{"provider":"cloudflare","token":"<the sealed token of the api>","zone":"example.com"}
```

The platform writes the record when the provider is there, and removes it
again after the validation. The providers that the platform carries are
Cloudflare and DigitalOcean.

When the domain carries no provider, the operator writes the record by
hand:

| Endpoint | What it does |
|---|---|
| `GET /api/v1/challenges/dns` | the challenges that wait for a record, with the value and the name of the record |
| `POST /api/v1/challenges/dns/retry` | the value of one challenge and the name of the record, so the validation can be tried again |

The address of the owner of a certificate goes in the same notes, in the
form `notify=owner@example.com`. The warning about a certificate that
ends soon goes there.

## The warnings about the certificates

The authority warns the owner of a certificate before it ends, and reports
the failures of the renewal.

The operator sets a server of mail in the environment:

```
HORMOZ_SMTP_HOST=
HORMOZ_SMTP_PORT=587
HORMOZ_SMTP_USERNAME=
HORMOZ_SMTP_PASSWORD=
HORMOZ_SMTP_FROM=
HORMOZ_SMTP_STARTTLS=true
HORMOZ_NOTIFY_TO=
```

When no server is configured, the messages go to the log of the service,
so nothing is lost.

## The external account binding

The provisioner `acme-eab` asks for the external account binding, which
links an account to a key that the operator gave the customer. The
customer signs the request of the account with that key, and the
authority checks the signature.

The directory of the provisioner is:

```
https://<the authority>/acme/acme-eab/directory
```

The platform issues the keys of the bindings itself, because the authority
of the open source project cannot create them in a deployment of its own.
The platform is the operator of the authority, so the binding belongs to
it, and the check of the signature happens in the proxy before the
request reaches the authority.

The keys are made through the API:

| Method | Path | What it does |
|---|---|---|
| `GET /api/v1/eab/keys` | the bindings, without their secret |
| `POST /api/v1/eab/keys` | makes a binding; the secret comes out once |
| `DELETE /api/v1/eab/keys/{id}` | revokes a binding |

The answer of a new binding carries the identifier of the key (`kid`) and
its secret:

```json
{
  "id": 1,
  "kid": "eab-GajhUZA8Zbh0rs8J",
  "name": "the name of the customer",
  "provisioner": "acme-eab",
  "secret": "the secret of the key, shown once"
}
```

The secret is sealed with the keyring before it reaches the database, and
it never comes out again. The operator gives the identifier and the secret
to the customer, who uses them with the ACME client:

```bash
certbot register \
  --server https://<the authority>/acme/acme-eab/directory \
  --eab-kid <the identifier> \
  --eab-hmac-key <the secret>
```

A binding belongs to one account. The second account that tries to use
it is refused, and so is an account that comes without a binding.

## The certificates of the ssh

A certificate of the ssh says who a person is and which machines they may
enter, without a password and without a key that sits on the machine of
the person. The authority signs it with the same authority that signs the
certificates of the tls.

| Method | Path | What it does |
|---|---|---|
| `POST /api/v1/ssh/certificates` | issues a certificate of the ssh |
| `GET /api/v1/ssh/ca-key` | the public key of the authority that signs them |

The request of the issuance:

```json
{
  "principal": "deploy@example.com",
  "valid_hours": 8,
  "comment": "the server of the team"
}
```

The answer carries the certificate, the private key of the user and the
certificate of the authority:

```json
{
  "certificate": "ssh-ed25519-cert-v01@openssh.com AAAA...",
  "private_key": "-----BEGIN OPENSSH PRIVATE KEY-----...",
  "ca_certificate": "ssh-ed25519 AAAA...",
  "principal": "deploy@example.com",
  "valid_after": "2026-12-01T12:00:00Z",
  "valid_before": "2026-12-01T20:00:00Z"
}
```

The private key of the user is made by the platform and it is shown once,
the same way the key of a certificate of the tls is. The machine that
trusts the certificates puts the certificate of the authority into its
known hosts:

```
@cert-authority *.example.com ssh-ed25519 AAAA...
```
