# The system of Hormoz SSL

This document explains what the platform does, in plain words, and how the
parts fit together.

## What the platform is

Hormoz SSL is a private certificate authority. It issues certificates of
SSL/TLS from its own chain of trust, and it gives the operator a panel and
an API to run it.

A certificate of a public authority is trusted by every browser. A
certificate of Hormoz SSL is trusted only by the systems that install the
Hormoz SSL Root CA. That is the whole difference, and it is deliberate: the
platform never uses the name of another authority, and it is not a part of
any root program.

## The chain of trust

```
  Root CA                 the trust anchor, offline, the key encrypted
    |                      (never used to sign a certificate online)
    v
  Intermediate CA          online, signs every certificate that is issued
    |                      (the key lives in the container of the authority)
    v
  Certificate              the leaf, for a name, for a period of time
```

The root is what a client installs. The intermediate is what signs. The
leaf is what a server puts in place.

The revocation services (the CRL and the OCSP responder) sign with the
intermediate as well, so a client can check whether a certificate was
taken back.

## The parts of the deployment

| Service | What it does | Where the secrets are |
|---|---|---|
| `step-ca` | the authority: it signs the certificates | the key of the intermediate CA, in its own container |
| `api` | the platform: the API, the panel behind it, the renewal engine | the keyring, the ACME account keys, the leaf keys |
| `frontend` | the panel | none |
| `caddy` | the door of the platform: HTTPS, the ACME path, the challenge path | the key of its own certificate |
| `challenge-responder` | answers the HTTP-01 challenges of the names the platform certifies | none |
| `ssh-agent` | signs the certificates of the ssh | the key of the provisioner that signs them |
| `postgres` | the database | none |
| `prometheus`, `grafana` | the measurements | none |

The authority and the agent of the ssh are the only places where a signing
key lives. The platform never holds the key of the provisioner that signs
the certificates of the ssh, and the authority never holds the private key
of the platform.

## The ways a certificate is issued

1. **Through the API.** The operator asks the API for a certificate, the
   API speaks the ACME protocol to the authority, the challenge is solved,
   and the certificate comes back into the database of the platform.
2. **Through ACME from outside.** A client such as certbot, acme.sh or
   Caddy speaks the ACME protocol to the public address of the platform.
   The proxy of the platform forwards the request to the authority and
   rewrites the addresses of the directory.
3. **The certificates of the ssh.** The operator asks the API, the API
   asks the agent of the ssh, the agent makes the one-time token with the
   key of the provisioner and the authority signs the certificate.

## The proof of the work

Every part of the platform has a test that runs against the deployment:

| Test | What it proves |
|---|---|
| `tests/integration/api_flow.sh` | the API: the accounts, the roles, the issuance, the certificates of the ssh, the bindings, the log |
| `tests/e2e/run_e2e.sh` | the ACME protocol end to end, with the authority and the challenge |
| `tests/e2e/eab_e2e.py` | the external account binding of the ACME protocol |
| `tests/compat/client_compat.sh` | the clients of the standard: certbot, acme.sh and Caddy |
| `tests/persistence/restart_drill.sh` | the data survives a restart |

The results of the last runs are in `tests/RESULTS.md`.

## What is still open

- The renewal of a certificate of a client of the standard goes through the
  webroot, and it was fixed only for certbot.
- The TLS-ALPN-01 challenge is offered by the authority, but the platform
  does not use it.
- The certificates of the ssh are proven on the level of the certificate
  itself, not against a live server of the ssh.
- The software token of the keyring is a stand-in for a hardware
  appliance. The binding is the standard one, so a real module only needs
  the path in `HORMOZ_PKCS11_MODULE`.
