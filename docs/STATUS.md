# Status

Last updated: 2026-12-05 (UTC)

The date of this revision covers the security round that closed the findings
of `SECURITY_AUDIT.md`. The results of the live deployment below are from the
run of 2026-11-29 and were not re-run on the day of the revision; the checks
of the code that changed in the security round are listed in the section
"The round of the security hardening".

## The running deployment

| Service | State | Role |
|---|---|---|
| api | healthy | the management API, the revocation services and the renewal engine |
| caddy | healthy | the proxy, terminating TLS with a certificate of the CA |
| challenge-responder | healthy | answers the HTTP-01 challenges inside the network |
| frontend | healthy | the dashboard |
| grafana | healthy | the metrics dashboard |
| postgres | healthy | the database |
| prometheus | healthy | the metrics collection |
| step-ca | healthy | the online Intermediate CA and the ACME server |

## The verified results

| Check | Command | Result |
|---|---|---|
| ACME protocol | `tests/e2e/run_e2e.sh` | 10 passed, 0 failed |
| API contract | `tests/integration/api_flow.sh` | 41 passed, 0 failed |
| Persistence and resilience | `tests/persistence/restart_drill.sh` | 12 passed, 0 failed |
| Revocation services | `scripts/test-revocation.sh` | 11 passed, 0 failed |
| Hardware keyring | `scripts/test-pkcs11.sh` | 9 passed, 0 failed |
| The second factor | `scripts/test-mfa.sh` | 10 passed, 0 failed |
| The certificate of the proxy | `openssl s_client` | issued by the CA, the chain verifies, TLS 1.3, 90 days |
| The certificate of the address | `openssl s_client -noservername` | issued by the CA, the chain verifies, 90 days |
| The renewal timer | `systemctl list-timers hormoz-proxy-cert.timer` | active, the next run is scheduled |
| Backup and restore | `scripts/backup.sh`, `scripts/restore.sh` | verified against a scratch database |

The detailed output of every check is in `tests/RESULTS.md`.

## What is in place

**The PKI**

- The Root CA is offline, its key is encrypted and it is never mounted into a
  running container.
- The Intermediate CA is online and signs the certificates, the CRL and the
  OCSP responses.
- The chain verifies: `openssl verify -CAfile ca/public/root_ca.crt
  -untrusted ca/public/intermediate_ca.crt` returns `OK`.

**The certificate issuance**

- The ACME server speaks RFC 8555 over HTTP-01.
- An external client (Certbot, acme.sh) obtains a certificate from the same
  directory.
- The proxy itself is served with a certificate that the CA issued for its
  own hostname, so the dashboard is reachable with a chain that leads to
  the Root CA.

**The revocation**

- The CRL is at `/api/v1/crl` and `/api/v1/crl.pem` and lists every revoked
  certificate.
- The OCSP responder is at `/api/v1/ocsp` and answers for a single serial
  number.

**The secrets**

- The keyring runs on the PKCS#11 backend with a key that the token holds as
  `never extractable`.
- The ACME account keys, the leaf private keys and the one-time password
  secrets are sealed before they reach the database.
- The values that were sealed before the move to the token still open,
  because the envelope carries the algorithm that sealed them.

**The access**

- The accounts can require a time-based one-time password.
- The roles, the lockout, the rate limit and the audit log are in place.

## What is not in place

- **Caddy as an ACME client** is not tested. The stock image has no
  `step-ca` issuance module, and the generic ACME issuer needed more
  configuration work than the time allowed.
- **`certbot renew --dry-run`** is not tested. The renewal path through the
  webroot needs a further fix.
- **TLS-ALPN-01** is not tested end to end. HTTP-01 is proven, and DNS-01
  is in place with the providers of the DNS and with the answer by hand.
- **The certificates of the ssh** are proven on the level of the
  certificate itself, not against a live server of the ssh.
- **The audit event for the pending state of the two factor sign in** needed
  a wider constraint on `audit_events.status`, which the migration carries.
- **The second factor is per account.** The policy setting
  `HORMOZ_MFA_REQUIRED` exists but does not yet force it on every account.

## The known limitations

- The revocation services sign with the Intermediate CA key, which is
  mounted into the API container. In a split deployment the revocation
  services belong next to the CA instead, and the API only reads the
  revocations from the database.
- The software token in the deployment is a stand-in for a hardware
  appliance. The binding is the standard one, so a real module only needs
  the path in `HORMOZ_PKCS11_MODULE`.
- The proxy certificate is renewed by the systemd timer
  `hormoz-proxy-cert.timer`, which runs `scripts/renew-proxy-cert.sh` every
  day and only issues a new certificate when the one in place is close to
  its expiry. The ACME provisioner issues 90 days by default.

## The certificate audit

The script `scripts/audit-certificates.py` checks every certificate that the
platform knows, one by one. It reads the rows from the database and verifies,
for each of them, that the stored PEM parses, that the serial, the issuer,
the subject, the dates, the names, the algorithms and the fingerprint in the
database match the certificate itself, that the chain verifies against the
Root CA, that the certificate carries the extensions a server certificate
needs, that the status agrees with the dates and with the revocation table,
and that the revocation list and the OCSP responder agree with the database.

```bash
python3 scripts/audit-certificates.py
```

The last run:

```
  certificates checked: 361
  unverifiable chains:   280
  findings:              339
  CRITICAL: 0   MAJOR: 0   MINOR: 336   INFO: 3
```

The 280 chains that cannot be verified are the revoked certificates whose
validity has ended. A revoked and expired certificate does not verify, which
is the correct behaviour.

The 336 findings of the minor kind are the historical certificates that were
issued before the platform re-signed the leaf certificates, so they carry no
basic constraints. Every certificate that the platform issues now carries
`CA:FALSE` and the key usage a server certificate needs.

## What the audit found and what was fixed

| Finding | Severity | Fix |
|---|---|---|
| Nine certificates had expired while their status was still active | critical | the renewal engine marks the expired certificates, and the domain of the integration suite got a network alias so that its renewal works |
| The renewal run could hang on a certificate that cannot be validated | major | the run and every certificate inside it have a time limit |
| The leaf certificates carried no basic constraints | minor | the platform signs the certificate again with the online Intermediate CA and adds `CA:FALSE` and the key usage |
| The proxy certificate was valid for 24 hours | major | the provisioner claims set the duration to 90 days, and a timer renews it |

## The onboarding of a customer

The script `frontend/public/install.sh` joins a server of a customer to the
authority. It is served by the proxy and fetched with one command:

```bash
curl -sS https://<address-of-your-ca>:9443/install.sh | bash -s -- \
  --domain-or-ip server.example.com \
  --ca-url https://<address-of-your-ca>:9443 --token hsk_...
```

The script does four things:

1. it fetches the Root CA of the authority and checks it with OpenSSL, so
   a server cannot be tricked into trusting another authority;
2. it puts the Root CA into the trust store of the system, and runs
   `update-ca-certificates` or the tool of the distribution;
3. it requests a certificate with the ACME protocol of the authority, so
   the private key of the customer never leaves the server of the customer;
4. it writes a timer that renews the certificate before it ends.

The ACME client of the script is `frontend/public/hormoz_acme_client.py`.
It is a client of the standard protocol, and it needs nothing but
`python3`: the elliptic curve arithmetic and the signature are in the
client itself, so the script works on a system that has no OpenSSL and no
package of the system.

The API key of the customer is the credential of the request. It is made
with `POST /api/v1/api-keys`, and the scopes it needs are
`certificates.read`, `certificates.issue` and `certificates.revoke`.

## The proxy of the ACME path

The authority speaks the ACME protocol on an address that only the
internal network reaches. The clients outside see the public address, and
the directory of the authority names the internal addresses, so the proxy
of the platform rewrites them.

The proxy forwards the requests to the authority and rewrites:

- the addresses in the body of the directory;
- the addresses in the header of the answer, because the client follows
  them;
- the field of the host of the request, because the authority compares the
  address in the signature with the address of the request.

The signature itself stays as the client signed it. The address in the
protected part of the request is the public one, and the request goes out
with the public address in the field of the host, so the authority
compares two the same.

## The state of the production baseline

| | |
|---|---|
| certificates | 2: the certificate of the proxy and one revoked sample for the test |
| users | 1: the administrator |
| domains | 1: the hostname of the proxy |
| the audit | 0 findings: no critical, no major, no minor and no info |
| the backup | `backups/hormoz-ssl-*.tar.gz.enc`, 8.1 MB |

## The round of the security hardening

The round of 2026-12-05 closed the findings of `SECURITY_AUDIT.md`. What was
checked, and how, is listed here so that the state can be reproduced.

| Check | Command | Result |
|---|---|---|
| Build of the backend | `go build ./...` (Go 1.27.4) | passed |
| Static analysis of the backend | `go vet ./...` | passed |
| Tests of the backend | `go test ./...` | passed, the packages `api`, `auth`, `ca` and `mfa` carry the tests |
| Formatting | `gofmt -l .` | no file listed |
| Shell scripts | `shellcheck -x` on every tracked `*.sh` | 0 findings |
| Build of the dashboard | `npm ci && npm run build` | passed, Vite 7.3.8 |
| Dependencies of the dashboard | `npm audit --audit-level=high` | 0 vulnerabilities |
| The scan of the Go dependencies | `govulncheck ./...` | runs in the pipeline; the machine of the round could not reach the database of the scanner (HTTP 403), so the pipeline is the authority |

The tests that cover the round:

- `backend/internal/api/security_test.go` - the answer of the sign-in keeps
  the token away from the dashboard and gives it to the command line
  clients, the metrics endpoint stays closed, the rate limit keeps a bucket
  per API key, the credentials of the DNS are sealed.
- `backend/internal/ca/util_test.go` - the validation of the domain names
  refuses the illegal labels, the underscores and the misplaced wildcards.
- `backend/internal/ca/client_test.go` - a trust file that cannot be read
  stops the service, and the fingerprint of the authority pins the
  certificate.
- `backend/internal/auth/auth_test.go` - the rotation of the key of the
  session accepts the old tokens only during the window of the rotation.

The changes that a deployment must know about are in `CHANGELOG.md`; the
rotation of the credentials that were in the history of Git is listed in
`SECURITY_AUDIT.md` and in `docs/SECURITY.md`.
