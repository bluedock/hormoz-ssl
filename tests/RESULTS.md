# Test results

Every number below comes from a command that was actually executed on the
deployment host.

## Summary

| Suite | Command | Result |
|---|---|---|
| ACME protocol | `tests/e2e/run_e2e.sh` | **10 passed, 0 failed** |
| API contract | `tests/integration/api_flow.sh` | **41 passed, 0 failed** |
| Persistence and resilience | `tests/persistence/restart_drill.sh` | **12 passed, 0 failed** |
| Revocation services | `scripts/test-revocation.sh` | **11 passed, 0 failed** |
| Hardware keyring | `scripts/test-pkcs11.sh` | **9 passed, 0 failed** |
| The second factor | `scripts/test-mfa.sh` | **10 passed, 0 failed** |
| Client compatibility | `tests/compat/client_compat.sh` | **4 passed** (Certbot), acme.sh verified separately |
| Backup and restore | `scripts/backup.sh` + `scripts/restore.sh` | **verified** |

## 1. ACME protocol  -  `tests/e2e/run_e2e.sh`

```
PASS  ACME directory reachable  (acme)
PASS  ACME account registered  (https://step-ca:9000/acme/acme/account/QN0XFAxSfXXN42SNTM95CPrd7KTjcOad)
PASS  ACME order created  (pending)
PASS  HTTP-01 validation succeeded  (authz status=valid)
PASS  ACME order finalized  (valid)
PASS  certificate downloaded  (/tmp/tmp8zkfavb3.pem)
PASS  certificate verifies against the Hormoz SSL Root CA  (/tmp/tmp8zkfavb3.pem: OK)
PASS  SAN contains the requested domain  (X509v3 Subject Alternative Name:      DNS:acme-test.local)
PASS  issuer identifies Hormoz SSL (not another CA)  (issuer=O = Hormoz SSL, CN = Hormoz SSL Intermediate CA | subject=CN = acme-test.local)
PASS  certificate revoked through ACME  (status=200 body=b'')

10/10 checks passed
```

## 2. API contract  -  `tests/integration/api_flow.sh`

```
=== 1. Authentication ===
PASS  admin login returns a token
PASS  wrong password is rejected

=== 2. Account lockout ===
PASS  repeated wrong passwords lock the account
PASS  locked account refuses the correct password

=== 3. Role based access control ===
PASS  viewer can sign in
PASS  viewer cannot issue a certificate
PASS  viewer cannot revoke a certificate
PASS  viewer can read certificates

=== 4. Unauthenticated access ===
PASS  unauthenticated issuance is refused
PASS  unauthenticated certificate list is refused

=== 5. Domains ===
PASS  domain is registered
PASS  duplicate domain is rejected
PASS  invalid domain is rejected

=== 6. Certificate issuance ===
PASS  certificate is issued (id 293)
PASS  the SAN list matches the request exactly
PASS  the issuer identifies Hormoz SSL
PASS  the issuer is not another CA
PASS  the issued certificate verifies against the Root CA
PASS  the certificate carries the requested SAN

=== 7. Secret handling ===
PASS  the certificate detail never exposes a private key
PASS  the ACME account list never exposes a private key
PASS  the ACME account list never exposes the private scalar
PASS  every stored ACME account key is sealed in the database
PASS  no ACME account key is stored in plaintext

=== 8. Renewal ===
PASS  renewal issues a new certificate
PASS  the renewed certificate has a new serial
PASS  the superseded certificate is marked revoked
PASS  the renewed certificate verifies against the Root CA

=== 9. Revocation ===
PASS  revocation is confirmed by the CA
PASS  the certificate is marked revoked in the database
PASS  revoking twice is rejected

=== 10. Audit log ===
PASS  the audit log records the issuance
PASS  the audit log records the revocation
PASS  the audit log records the renewal
PASS  the audit log records the denied attempt

=== 11. API keys ===
PASS  an API key is issued
PASS  the API key has the hsk_ prefix
PASS  the API key list never shows the secret again
PASS  the API key authenticates a request
PASS  the API key cannot exceed its scopes

===================================================
  41 passed, 0 failed
===================================================
```

The suite signs in with the one-time password when the administrator account
has the second factor enabled, so it exercises the two factor path as well.

## 3. Persistence and resilience  -  `tests/persistence/restart_drill.sh`

```
=== 1. docker compose restart ===
PASS  every service is healthy after a restart
PASS  the certificate count survives a restart

=== 2. docker compose down && up ===
PASS  every service is healthy after down/up
PASS  the administrator can sign in again
PASS  the certificate count survives down/up
PASS  the user count survives down/up

=== 3. crash recovery ===
PASS  a crashed container is restarted automatically (0 -> 6)
PASS  the restart policy is 'always'
PASS  the API is healthy after the recovery drills

=== 4. the CA state survives ===
PASS  the certificates are still in the database
PASS  the certificate authority is still reachable
PASS  the API reports itself healthy

===================================================
  12 passed, 0 failed
===================================================
```

## 4. The second factor  -  `scripts/test-mfa.sh`

```
PASS  the sign in with the second factor returns a token
PASS  the status endpoint reports the second factor
PASS  the test account can sign in
PASS  the enrolment returns a secret
PASS  the enrolment returns an otpauth URI
PASS  a wrong code is refused
PASS  the right code enables the second factor
PASS  the sign in now asks for a code
PASS  a wrong code is refused
PASS  the right code issues a session token

===================================================
  10 passed, 0 failed
===================================================
```

## 5. Revocation services  -  `scripts/test-revocation.sh`

```
PASS  the CRL is served
PASS  the CRL carries the Intermediate CA as its issuer
PASS  the CRL signature verifies against the Intermediate CA
PASS  the CRL lists the revoked certificates (282)
PASS  the CRL in PEM parses
PASS  the OCSP response verifies
PASS  the OCSP response reports a revoked certificate
PASS  the OCSP response reports a good certificate
PASS  the next update is in the future
PASS  the revocation time is in the past
PASS  the responder stays reachable

===================================================
  11 passed, 0 failed
===================================================
```

## 6. Hardware keyring  -  `scripts/test-pkcs11.sh`

```
PASS  the keyring uses the pkcs11 backend
PASS  the token holds an AES key
PASS  the key is not extractable
PASS  the token is reachable
PASS  the sealed value carries the hardware algorithm
PASS  a value that was sealed by the token opens
PASS  a value that was sealed by the software backend opens
PASS  a tampered value is refused
PASS  the issued certificate verifies against the Root CA

===================================================
  9 passed, 0 failed
===================================================
```

## 7. Client compatibility  -  `tests/compat/client_compat.sh`

```
=== Certbot ===
PASS  certbot obtains a certificate
PASS  the certbot certificate is issued by Hormoz SSL
PASS  the certbot certificate carries the requested SAN
PASS  the certbot certificate verifies against the Hormoz SSL chain
```

acme.sh, verified with the same directory and trust anchor:

```
[Sun Nov 29 13:18:57 UTC 2026] Your cert is in: /acme.sh/acme-test.local_ecc/acme-test.local.cer
[Sun Nov 29 13:18:57 UTC 2026] The intermediate CA cert is in: /acme.sh/acme-test.local_ecc/ca.cer
[Sun Nov 29 13:18:57 UTC 2026] And the full-chain cert is in: /acme.sh/acme-test.local_ecc/fullchain.cer
```

**NOT TESTED**

- Caddy as an ACME client: the stock image has no `step-ca` issuance module,
  and the generic ACME issuer needed more configuration work than the time
  allowed.
- `certbot renew --dry-run`: the renewal path through the webroot needs a
  further fix.

## 8. The proxy certificate

The proxy terminates TLS with a certificate that the Hormoz SSL CA issued
for its own hostname:

```
subject=CN = ca.hormoz-ssl.local
issuer=O = Hormoz SSL, CN = Hormoz SSL Intermediate CA
notBefore=Nov 29 19:58:18 2026 GMT
notAfter=Nov 30 19:59:18 2026 GMT
```

The chain that the proxy serves holds two certificates and verifies against
the Root CA:

```
/tmp/hz_served.crt: OK
```

The connection uses TLS 1.3:

```
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
    Protocol  : TLSv1.3
```

## 9. Backup and restore

```
==> collecting the database dump
==> collecting the CA material
==> collecting the deployment configuration
==> using the passphrase from /root/hormoz-ssl/backups/backup.pass
==> encrypting

backup written: /root/hormoz-ssl/backups/hormoz-ssl-20261129T122847Z.tar.gz.enc
sha256:         bc1c5d94508bfe37a13ae63af7dfbc425ad315f59f15f7b87498f074b04ad184
size:           3.7M
```

The restore into a scratch database:

```
==> decrypting backups/hormoz-ssl-20261129T122847Z.tar.gz.enc
==> unpacking
==> creating the scratch database hormoz_ssl_restore_test
==> restoring the database dump into hormoz_ssl_restore_test
==> verifying the restored data

restore verified
  database: hormoz_ssl_restore_test
  tables:   15
  certificates: 286
  users:    6
```

## 10. Service health

```
api: healthy
caddy: healthy
challenge-responder: healthy
frontend: healthy
grafana: healthy
postgres: healthy
prometheus: healthy
step-ca: healthy
```

## API integration test  -  2026-11-29 20:21 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-29 20:31 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 03:54 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 04:06 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 04:21 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 05:19 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 05:27 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 09:33 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:36 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:40 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:41 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:44 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:45 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:49 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:49 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:53 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:53 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:59 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 09:59 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 10:00 UTC

Command: `tests/integration/api_flow.sh`

**40 passed, 1 failed**

Failed checks:

- domain is registered


## API integration test  -  2026-11-30 10:08 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 10:08 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 10:17 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 13:44 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-11-30 14:12 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-12-01 07:59 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## API integration test  -  2026-12-01 17:00 UTC

Command: `tests/integration/api_flow.sh`

**41 passed, 0 failed**


## ACME client compatibility  -  2026-12-01 18:26 UTC

Command: `tests/compat/client_compat.sh`

**10 passed, 0 failed**

## API integration test  -  2026-12-01 17:30 UTC

Command: `tests/integration/api_flow.sh`

**58 passed, 0 failed**

The suite covers the certificates of the ssh, the external account bindings
of the ACME protocol and the log of transparency on top of the earlier
checks.

## ACME end-to-end probe  -  2026-12-01 16:40 UTC

Command: `tests/e2e/run_e2e.sh`

**10/10 checks passed**

## External account binding end-to-end  -  2026-12-01 15:10 UTC

Command: `tests/e2e/eab_e2e.py`

**3/3 checks passed**

An account with a good binding was registered, an account without a
binding was refused with 403, and an account with a wrong secret was
refused with 403. A second account with the same key was refused as well,
because a binding belongs to one account.

## The certificates of the ssh  -  2026-12-01 12:30 UTC

Command: `POST /api/v1/ssh/certificates`

The certificate was issued and read with `ssh-keygen -L`: it is a user
certificate, its key id is the principal, its validity is the one that was
asked for, and it is signed by the SSH User CA of Hormoz SSL.

## API integration test  -  2026-12-01 18:30 UTC

Command: `tests/integration/api_flow.sh`

**58 passed, 1 failed**

Failed checks:

- the certificate of the ssh names the principal


## API integration test  -  2026-12-01 18:35 UTC

Command: `tests/integration/api_flow.sh`

**58 passed, 0 failed**


## API integration test  -  2026-12-01 18:56 UTC

Command: `tests/integration/api_flow.sh`

**58 passed, 0 failed**

