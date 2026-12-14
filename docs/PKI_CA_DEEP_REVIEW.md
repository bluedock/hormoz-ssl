# PKI and Certificate Authority  -  Deep Security Review

**Date:** 2026-12-02  
**Repository:** https://github.com/bluedock/hormoz-ssl  
**Reviewer:** PKI Security Engineer / Senior Go Engineer  
**Scope:** Root CA management, Intermediate CA management, certificate signing, issuance policies, expiration, revocation, CRL, OCSP, private key protection, CA backup and recovery, chain validation, key usage/EKU, SAN validation, domain ownership validation, certificate renewal, ACME protocol implementation  
**Status:** Deep review complete

> This document is the record of the review of 2026-12-02 and keeps its
> findings as they were written. The state of every item today is in
> `SECURITY_AUDIT.md` at the root of the repository.

---

## Executive Summary

Hormoz SSL is **not** itself a Certificate Authority in the cryptographic sense  -  it does not generate root/intermediate CA keys, sign CSRs, or run a CA process. Instead, it is an **ACME client/management layer** that talks to an external step-ca instance (or another ACME-compatible CA) over the ACME protocol (RFC 8555). The platform:

1. Provisions ACME accounts through the external CA
2. Creates ACME orders and handles challenges (HTTP-01, DNS-01, TLS-ALPN-01 via the step-ca client)
3. Receives issued leaf certificates from the external CA
4. **Re-signs** the received leaf certificate with an online Intermediate CA key held by the platform (`resignLeaf` in `resign.go`)
5. Stores the original (CA-issued) certificate and the re-signed version separately
6. Stores encrypted leaf private keys for renewal/revocation
7. Serves CRL and OCSP responses signed by the online Intermediate CA

This architecture creates several important architectural and security implications that are detailed below.

---

## 1. Root CA Management

### Finding 1.1  -  Critical: Root CA private keys are present on the API server filesystem

**Files:** `ca/offline-root/root_ca_key.pem`, `ca/offline-root/root.pass`, `ca/step-ca/secrets/passwords/admin`, `ca/step-ca/secrets/passwords/passwd`

**Technical Explanation:**  
The repository contains offline Root CA private keys and their passwords committed to the repository (or present on the server filesystem at `ca/offline-root/`). The `ca/init-root.sh` script generates the root CA, and `ca/init-stepca.sh` initializes step-ca with these keys. The Root CA private key and password are present unencrypted or weakly protected on the same filesystem that runs the API.

**Exploitation Scenario:**  
An attacker who gains read access to the server filesystem (via backup theft, container escape, or compromised application user) obtains the Root CA private key and can issue arbitrary certificates trusted by any system that installs the Hormoz SSL Root CA  -  effectively becoming a rogue CA for the entire private PKI.

**Remediation:**  
- Root CA private keys MUST be stored offline (air-gapped HSM or encrypted offline storage), never on the API server.
- The API server should only hold the Intermediate CA signing key (online), not the Root CA key.
- Root CA operations (issuing intermediate certificates, CRL signing) should be performed offline and the results imported.

**Verification:**  
- Confirm `ca/offline-root/root_ca_key.pem` and `root.pass` are not present on API servers.
- Confirm step-ca is configured with an Intermediate CA signing key only.

---

### Finding 1.2  -  Critical: Root CA and Intermediate CA keys and passwords stored in plaintext

**Files:** `ca/step-ca/secrets/passwords/admin`, `ca/step-ca/secrets/passwords/passwd`, `ca/step-ca/secrets/intermediate_ca_key`, `ca/revocation/intermediate_ca_key`, `ca/secrets/intermediate.pass`, `ca/secrets/stepca-intermediate.pass`, `ca/secrets/stepca.pass`

**Technical Explanation:**  
CA private keys and their passwords are stored as plaintext files on the filesystem. The step-ca container reads these to initialize its signing keys. The `intermediate_ca_key` is present both in `ca/revocation/` (for CRL/OCSP signing) and `ca/step-ca/secrets/` (for step-ca operation).

**Exploitation Scenario:**  
Filesystem compromise → Intermediate CA signing key theft → attacker can sign arbitrary certificates and CRLs/OCSP responses that are trusted by relying parties.

**Remediation:**  
- Move CA signing keys to an HSM or PKCS#11 token (the `crypto/keyring_pkcs11.go` infrastructure exists but is not wired to CA signing).
- Encrypt CA key files at rest with a key encryption key stored separately.
- Restrict file permissions to `0600` owned by the CA service user only (currently unclear if this is enforced).

**Verification:**  
- `stat -c '%a %U %G' ca/step-ca/secrets/intermediate_ca_key`  -  should be `0600 root root` or more restrictive.
- Confirm no CA private keys or passwords are committed to git.

---

## 2. Intermediate CA Management

### Finding 2.1  -  High: Intermediate CA signing key is online and used for both certificate re-signing and CRL/OCSP

**Files:** `backend/cmd/hormoz-api/main.go` (lines 69-98), `backend/internal/api/server.go` (crlIssuer, crlKey fields), `backend/internal/api/resign.go` (resignIssued)

**Technical Explanation:**  
The platform holds an online Intermediate CA signing key (`crlIssuer`, `crlKey`) that is used for:
1. Re-signing every issued leaf certificate (`resignLeaf`)
2. Signing CRLs
3. Signing OCSP responses

This single key is loaded at startup from configuration (`HORMOZ_OCSP_ISSUER_CERT`, `HORMOZ_OCSP_ISSUER_KEY`, `HORMOZ_OCSP_ISSUER_KEY_PASS`) and held in memory for the process lifetime.

**Exploitation Scenario:**  
Process memory dump or key extraction → attacker obtains the Intermediate CA signing key → can forge certificates, CRLs, and OCSP responses that appear valid to relying parties.

**Remediation:**  
- Use separate keys for certificate re-signing, CRL signing, and OCSP signing.
- Store the Intermediate CA key in an HSM/PKCS#11 token (PKCS#11 support exists for keyring but not for CA signing).
- Implement key rotation for the Intermediate CA signing key.

**Verification:**  
- Confirm `HORMOZ_OCSP_ISSUER_KEY_PASS` is not logged or exposed.
- Confirm CA signing key files are `0600` and owned by a dedicated service account.

---

## 3. Certificate Signing

### Finding 3.1  -  High: Certificate re-signing bypasses the original CA's constraints

**Files:** `backend/internal/api/resign.go` (resignLeaf, resignIssued), `backend/internal/api/handlers_certs.go` (handleIssueCertificate line 148-149)

**Technical Explanation:**  
The platform receives a leaf certificate from the external ACME CA (step-ca), then re-signs it with the online Intermediate CA key using `resignLeaf()`. The re-signed certificate:
- Keeps the same serial number, subject, SANs, public key, and validity
- Adds `BasicConstraintsValid: true, IsCA: false` (basic constraints)
- Adds Key Usage and Extended Key Usage from the selected profile

The original CA-issued certificate is stored as `CertificatePEM` and the re-signed version as `SignedPEM`. The `SignedPEM` is what gets served to clients.

**Exploitation Scenario:**  
If the external CA issues a certificate with dangerous extensions (e.g., `IsCA: true`), the platform re-signs it with `IsCA: false`, so this specific risk is mitigated. However, if the re-signing key is compromised, the attacker can re-sign any certificate with arbitrary extensions.

**Remediation:**  
- Validate the original CA-issued certificate's extensions before re-signing (reject `IsCA: true`, unexpected key usages).
- Document clearly which certificate is the "authoritative" one (original vs re-signed).
- The re-signed certificate's serial number matches the original, which creates ambiguity about which certificate is the "real" one.

**Verification:**  
- Confirm `resignLeaf()` explicitly sets `IsCA: false` and `BasicConstraintsValid: true` (it does).
- Confirm no code path serves `CertificatePEM` (the original) instead of `SignedPEM` to clients without explicit intent.

---

### Finding 3.2  -  Medium: Certificate serial numbers are not independently generated

**Files:** `backend/internal/api/resign.go` (line 46: `SerialNumber: leaf.SerialNumber`), `backend/internal/api/handlers_certs.go` (line 169: `SerialHex: fmt.Sprintf("%x", cert.SerialNumber)`)

**Technical Explanation:**  
Certificate serial numbers come from the external ACME CA (step-ca), not generated independently by the platform. The re-signed certificate preserves the original serial number.

**Exploitation Scenario:**  
If the external CA has weak serial number generation (predictable or duplicate serials), the platform inherits that weakness. Serial number collisions could cause confusion in revocation and transparency logging.

**Remediation:**  
- Generate independent serial numbers for re-signed certificates.
- Ensure serial numbers are at least 64 bits of randomness per RFC 5280.

**Verification:**  
- Confirm serial number uniqueness across the `certificates` table.
- Confirm serial numbers are not sequential or predictable.

---

## 4. Certificate Issuance Policies

### Finding 4.1  -  Medium: Profiles are predefined but not enforced per-user/per-role

**Files:** `backend/internal/ca/profiles.go` (profiles list), `backend/internal/api/handlers_certs.go` (line 42-51: profile selection)

**Technical Explanation:**  
Certificate profiles (tlsserver, tlsclient, client, codesigning, email, timestamping, ocsp signing) define Key Usage and Extended Key Usage. Any authenticated user with `certificates.issue` permission can request any profile. There is no per-user or per-role restriction on which profiles can be used.

**Exploitation Scenario:**  
A user with `viewer` role (who should only read certificates) could potentially obtain `codesigning` or `ocspsigning` capabilities if they can reach the issue endpoint through an IDOR or authorization bypass.

**Remediation:**  
- Add profile restrictions to roles (e.g., only `admin` can issue `ocspsigning` certificates).
- Validate profile permissions in the issue handler based on the principal's role.

**Verification:**  
- Confirm `handleIssueCertificate` checks the principal's permissions against the requested profile.
- Confirm `ocpsigning` profile is restricted to admin role.

---

### Finding 4.2  -  High: Wildcard certificate issuance requires `AllowWildcards` but no per-domain authorization

**Files:** `backend/internal/config/config.go` (line 146: `AllowWildcards`), `backend/internal/ca/util.go` (line 33-35: wildcard validation), `backend/internal/api/handlers_certs.go` (line 57: `NormalizeIdentifiers`)

**Technical Explanation:**  
Wildcard issuance is controlled by a single global boolean `HORMOZ_ALLOW_WILDCARDS`. If enabled, any authenticated user with `certificates.issue` can request wildcard certificates for any domain. There is no per-domain ownership check  -  a user could request `*.example.com` without owning or being authorized for `example.com`.

**Exploitation Scenario:**  
A malicious user requests `*.internal.company.com` wildcard, obtains a valid certificate, and uses it for MITM attacks against internal services.

**Remediation:**  
- Require domain ownership/authorization before issuing certificates (including wildcards).
- Maintain a domain registry where users/domains are associated, and check ownership before issuance.
- Require separate authorization for wildcard issuance beyond the global flag.

**Verification:**  
- Confirm domain ownership check exists before `NormalizeIdentifiers` is called for issuance.
- Confirm wildcard requests require explicit per-domain authorization.

---

## 5. Certificate Expiration

### Finding 5.1  -  Medium: Default certificate duration is 90 days with no maximum limit

**Files:** `backend/internal/config/config.go` (line 144: `HORMOZ_CERT_DURATION` default 2160h = 90 days), `backend/internal/api/handlers_certs.go` (issueRequest.DurationDays not used in issue handler  -  always uses config default)

**Technical Explanation:**  
The certificate duration is configured globally via `HORMOZ_CERT_DURATION` (default 90 days). The `issueRequest.DurationDays` field is defined but **not used** in `handleIssueCertificate`  -  the duration is always taken from the CA's response, not from the request.

**Exploitation Scenario:**  
Certificates valid for 90 days increase the window of opportunity if a certificate is compromised. There is no way to enforce shorter lifetimes for high-risk certificates.

**Remediation:**  
- Implement `DurationDays` in the issue handler with a maximum cap (e.g., 90 days).
- Allow per-certificate duration requests within the configured maximum.

**Verification:**  
- Confirm `DurationDays` is honored with a maximum cap.
- Confirm no certificate can be issued with validity > 90 days by default.

---

## 6. Certificate Revocation

### Finding 6.1  -  High: Revocation depends on external CA authorization validity

**Files:** `backend/internal/api/handlers_certs.go` (lines 326-373: handleRevokeCertificate), `backend/internal/ca/client.go` (lines 269-289: RevokeCertificate, RevokeCertificateWithKey)

**Technical Explanation:**  
Revocation via the ACME CA (step-ca) uses either:
1. The certificate private key (stored encrypted in `issued_keys`)  -  preferred per RFC 8555
2. The ACME account key  -  only accepted while the issuing authorization is still valid

The code comments acknowledge that step-ca only accepts account-key revocation "while the issuing authorization is still valid." After the authorization expires, certificate-key revocation must be used. The code attempts certificate-key revocation first, falls back to account-key, and records the result locally even if the CA rejects it.

**Exploitation Scenario:**  
If the certificate private key is not stored (e.g., the certificate was issued before key storage was implemented, or key storage failed), and the ACME authorization has expired, revocation cannot reach the CA. The certificate is marked revoked locally but remains valid in the CA's view.

**Remediation:**  
- Always store certificate private keys at issuance time (currently done via `storeLeafKey`).
- Implement a retry mechanism for CA revocation when the authorization has expired.
- Alert operators when `revoked_in_ca` is `false`.

**Verification:**  
- Confirm `storeLeafKey` is called for every issued certificate (line 211 in handlers_certs.go  -  yes).
- Confirm revocation failure is surfaced to the operator (yes, via `revoked_in_ca` field and audit log).

---

### Finding 6.2  -  Medium: CRL signing key is the same as certificate re-signing key

**Files:** `backend/internal/api/crl_generator.go`, `backend/internal/api/crl.go`, `backend/internal/crl/generator.go` (StepGenerator)

**Technical Explanation:**  
The CRL is signed by `crlIssuer`/`crlKey`, which is the same Intermediate CA key used for certificate re-signing. The CRL generator (`databaseCRLGenerator`) reads revoked certificates from the database and signs them. The `StepGenerator` queries step-ca's administrative API for revoked serials.

**Exploitation Scenario:**  
CRL signing key compromise → attacker can issue fraudulent CRLs that mark valid certificates as revoked (denial of service) or omit revoked certificates (hiding compromise).

**Remediation:**  
- Use a dedicated CRL signing key separate from the certificate signing key.
- Store CRL signing key in HSM/PKCS#11.

**Verification:**  
- Confirm CRL signing key is separate from certificate signing key (currently not  -  both use `crlIssuer`/`crlKey`).

---

## 7. OCSP Support

### Finding 7.1  -  High: OCSP responder uses the same key as certificate signing and CRL

**Files:** `backend/internal/api/ocsp.go` (buildOCSPResponse, handleOCSP), `backend/internal/api/ocsp_hash.go` (hashResponse, sha256Sum, issuerHashes)

**Technical Explanation:**  
The OCSP responder:
1. Parses the OCSP request
2. Looks up the certificate by serial number in the database
3. Determines status (good/revoked/unknown)
4. Signs the response with `issuer`/`key` from `s.ocspIssuer()` (same Intermediate CA key)

The OCSP response uses `ocsp.KeyCompromise` as the default revocation reason, then overrides with the mapped reason code. The response is signed with `ocsp.CreateResponse(issuer, issuer, template, key)`  -  note the issuer is passed twice (as both issuer and certificate), which is correct for self-signed or when the signer IS the issuer.

**Exploitation Scenario:**  
OCSP signing key compromise → attacker can sign fraudulent OCSP responses marking revoked certificates as "good" or valid certificates as "revoked."

**Remediation:**  
- Use a dedicated OCSP signing key (delegated OCSP responder per RFC 6960).
- Store OCSP signing key in HSM/PKCS#11.

**Verification:**  
- Confirm OCSP signing key is separate from certificate signing key (currently not).

---

## 8. Private Key Protection

### Finding 8.1  -  Critical: Leaf private keys are stored encrypted with a key derived from a single environment secret

**Files:** `backend/internal/api/handlers_certs.go` (line 211: `s.storeLeafKey`), `backend/internal/crypto/keyring.go` (AES-256-GCM with Argon2id), `backend/internal/crypto/backend.go` (deriveKey with fixed salt)

**Technical Explanation:**  
Leaf private keys are encrypted with AES-256-GCM using a key derived from `HORMOZ_KEYRING_SECRET` via Argon2id. The encrypted keys are stored in `issued_keys.encrypted_key` with the nonce in `issued_keys.nonce`. The salt for key derivation was previously fixed (now made per-deployment via `HORMOZ_KEYRING_SALT` after our P1.2 fix).

**Exploitation Scenario:**  
`HORMOZ_KEYRING_SECRET` compromise → all leaf private keys can be decrypted → attacker can impersonate any certificate subject, perform revocation with certificate keys, and decrypt past traffic (if forward secrecy is not used).

**Remediation:**  
- Store leaf private keys in an HSM or PKCS#11 token (not just encrypted at rest).
- Implement key rotation for the keyring secret.
- Require multi-party approval for keyring access.

**Verification:**  
- Confirm `storeLeafKey` encrypts with the keyring (yes).
- Confirm keyring secret is not logged (yes, config.Load says "Nothing secret is ever logged").

---

### Finding 8.2  -  High: ACME account keys (JWK) are stored in the database

**Files:** `database/migrations/0001_init.sql` (line 70: `jwk JSONB NOT NULL`), `backend/internal/store/queries.go` (CreateACMEAccount, GetACMEAccount)

**Technical Explanation:**  
ACME account JWKs (including private key material) are stored in the `acme_accounts.jwk` column as JSONB. The `signerFromJWK` function reconstructs the private key from this stored JWK.

**Exploitation Scenario:**  
Database compromise → all ACME account private keys exposed → attacker can issue certificates for any domain managed by those accounts.

**Remediation:**  
- Encrypt ACME account JWKs with the keyring (like leaf keys).
- Store ACME account keys in HSM/PKCS#11.

**Verification:**  
- Confirm `jwk` column is encrypted (currently plaintext JSONB  -  **not encrypted**).

---

## 9. Certificate Chain Validation

### Finding 9.1  -  Medium: No certificate chain validation on import

**Files:** `backend/internal/api/handlers_certs.go` (handleIssueCertificate), `backend/internal/ca/client.go` (ParseCertificate)

**Technical Explanation:**  
When certificates are issued via ACME, the chain comes from the CA. When certificates are imported (source: "import"), there is no chain validation  -  the imported certificate is stored as-is without verifying it chains to a trusted root.

**Exploitation Scenario:**  
An attacker imports a self-signed certificate claiming to be for a trusted domain, and it is accepted without chain validation.

**Remediation:**  
- Implement chain validation for imported certificates (verify signature chains to a trusted root).
- Require explicit trust anchor configuration for import validation.

**Verification:**  
- Confirm no chain validation exists for imported certificates (currently none).

---

## 10. Key Usage and Extended Key Usage

### Finding 10.1  -  Medium: Profile EKU assignments may be overly permissive

**Files:** `backend/internal/ca/profiles.go` (profiles), `backend/internal/api/resign.go` (keyUsageOf, extKeyUsageOf)

**Technical Explanation:**  
The `tlsserver` profile includes both `ServerAuth` and `ClientAuth` EKU, plus `DigitalSignature` and `KeyEncipherment` KU. A server certificate with `ClientAuth` EKU could be used for client authentication where it shouldn't be. The `ocspsigning` profile includes `OCSPSigning` EKU.

**Exploitation Scenario:**  
A server certificate with ClientAuth EKU is used to authenticate as a client to internal services, bypassing intended access controls.

**Remediation:**  
- Review and restrict EKU assignments per profile (tlsserver should not include ClientAuth unless explicitly needed).
- Document the intended use of each profile.

**Verification:**  
- Confirm `tlsserver` profile includes `ClientAuth` (yes, line 50)  -  consider whether this is intentional.

---

## 11. Subject Alternative Name Validation

### Finding 11.1  -  High: Domain validation is syntactic only  -  no ownership verification

**Files:** `backend/internal/ca/util.go` (ValidateDomainName, NormalizeIdentifiers), `backend/internal/api/handlers_certs.go` (line 57: NormalizeIdentifiers called, but no ownership check)

**Technical Explanation:**  
`ValidateDomainName` performs syntactic validation (label length, hyphens, wildcards, TLD not numeric) but does NOT verify domain ownership. The ACME challenge solving (`solveChallenges`, `solveHTTP01`) happens after validation, but there is no pre-issuance check that the user owns or is authorized for the domain.

**Exploitation Scenario:**  
A user requests a certificate for `example.com` without owning it. If the ACME challenge can be solved (e.g., via DNS challenge with compromised DNS credentials, or HTTP-01 on a server they control), they get a valid certificate for a domain they don't own.

**Remediation:**  
- Implement domain ownership registry: users must register/prove domain ownership before requesting certificates.
- Check domain authorization before issuing.

**Verification:**  
- Confirm no domain ownership check exists before certificate issuance (currently none  -  only ACME challenge validation).

---

## 12. Domain Ownership Validation

### Finding 12.1  -  High: DNS-01 challenge credentials are stored in plaintext

**Files:** `database/migrations/0001_init.sql` (line 56: `dns_credentials BYTEA`), `backend/internal/api/dns_provider.go` (DNS provider credentials)

**Technical Explanation:**  
DNS provider credentials (API keys, secrets) are stored in the `domains.dns_credentials` column as BYTEA. It's unclear if these are encrypted with the keyring. The `dns_provider.go` manages DNS challenges but the credential storage encryption status needs verification.

**Exploitation Scenario:**  
Database compromise → DNS provider credentials exposed → attacker can create DNS records for any domain and obtain certificates via DNS-01 challenge.

**Remediation:**  
- Encrypt DNS credentials with the keyring (AES-256-GCM via SealAndWrap).
- Rotate DNS credentials regularly.

**Verification:**  
- Confirm `dns_credentials` are encrypted (currently unclear  -  need to verify in dns_provider.go).

---

## 13. DNS Challenge Abuse

### Finding 13.1  -  Medium: DNS-01 challenge has no rate limiting per domain

**Files:** `backend/internal/api/challenge_dns.go`, `backend/internal/api/challenge.go`

**Technical Explanation:**  
DNS-01 challenges allow wildcard certificates and certificates for servers not reachable on port 80. There is no rate limiting per domain or per user for DNS challenge requests.

**Exploitation Scenario:**  
An attacker floods DNS challenge requests for a target domain, potentially causing rate limiting at the DNS provider or distracting from a real compromise.

**Remediation:**  
- Add per-domain rate limiting for DNS challenges.
- Require domain authorization before allowing DNS-01 challenges.

**Verification:**  
- Confirm no per-domain rate limiting for DNS challenges (currently none).

---

## 14. Challenge Token and Credential Leakage

### Finding 14.1  -  Medium: Error messages may leak ACME challenge tokens

**Files:** `backend/internal/api/handlers_certs.go` (error messages include `err.Error()`), `backend/internal/api/acme_proxy.go` (error forwarding)

**Technical Explanation:**  
ACME error responses include `err.Error()` which may contain challenge tokens, authorization URLs, or other sensitive data from the external CA. The `writeACMEError` function in `acme_proxy.go` forwards ACME error details.

**Exploitation Scenario:**  
Error messages reveal ACME challenge tokens or account URLs, enabling an attacker to complete challenges or enumerate account state.

**Remediation:**  
- Sanitize error messages before returning to clients (generic messages, log details server-side).
- Never return raw ACME error bodies to clients.

**Verification:**  
- Confirm error messages don't include raw ACME responses (currently they do  -  `err.Error()` is returned).

---

## 15. Certificate Serial Numbers

### Finding 15.1  -  Medium: Serial numbers come from external CA, no platform-level uniqueness guarantee

**Files:** `backend/internal/api/resign.go` (SerialNumber preserved), `backend/internal/api/handlers_certs.go` (SerialHex stored)

**Technical Explanation:**  
Serial numbers are preserved from the external CA's certificate. The platform does not generate its own serial numbers for re-signed certificates.

**Exploitation Scenario:**  
If the external CA reuses serial numbers (weak implementation), the platform's certificate database and transparency log could have collisions, causing ambiguity in revocation and lookup.

**Remediation:**  
- Generate independent serial numbers for re-signed certificates (at least 64 bits random).
- Enforce uniqueness at the database level (unique constraint on SerialNumber  -  already exists).

**Verification:**  
- Confirm serial number uniqueness constraint exists (yes, `serial_number TEXT NOT NULL UNIQUE`).

---

## 16. Invalid Certificate Chain Rejection

### Finding 16.1  -  High: No chain validation on re-signed certificates

**Files:** `backend/internal/api/resign.go` (resignLeaf), `backend/internal/api/handlers_certs.go` (handleIssueCertificate)

**Technical Explanation:**  
The platform re-signs the leaf certificate with the Intermediate CA but does NOT validate that the original certificate chains to a trusted root. The `ParseCertificate` function only parses the PEM, it doesn't verify the chain.

**Exploitation Scenario:**  
A compromised external CA issues a certificate for a domain, the platform re-signs it, and it is served as valid  -  but there's no additional validation beyond what the external CA did.

**Remediation:**  
- Implement chain validation: verify the re-signed certificate chains to the configured Root CA.
- Maintain a trust anchor store.

**Verification:**  
- Confirm no chain validation exists (currently none  -  only parsing).

---

## 17. Revocation Operations Reliability

### Finding 17.1  -  High: Revocation may succeed locally but fail at the CA

**Files:** `backend/internal/api/handlers_certs.go` (lines 367-373: handleRevokeCertificate fallback logic)

**Technical Explanation:**  
When revocation fails at the CA (both certificate-key and account-key methods fail), the code still records the revocation locally (`caRevoked = false`) and returns success to the client. The client sees `"revoked_in_ca": false` but the HTTP status is 200 OK.

**Exploitation Scenario:**  
An operator revokes a certificate believing it's revoked everywhere, but the CA still considers it valid. Relying parties checking with the CA (OCSP/CRL) see the certificate as valid.

**Remediation:**  
- Return an error (non-200) when CA revocation fails, or make the local revocation conditional on CA revocation.
- Implement retry with backoff for CA revocation.
- Alert on `revoked_in_ca: false`.

**Verification:**  
- Confirm revocation API returns 200 even when CA revocation fails (currently yes  -  **should be fixed**).

---

## 18. CA Operations Auditability

### Finding 18.1  -  Medium: CA operations are audited but CA key access is not

**Files:** `backend/internal/audit/audit.go`, `backend/internal/api/handlers_certs.go` (auditEvent calls)

**Technical Explanation:**  
Certificate issue and revocation are audited with serial numbers, domains, and timestamps. However:
- CA key access (signing operations) is not audited separately.
- Intermediate CA key usage for re-signing, CRL, and OCSP is not logged per-operation.
- Keyring access (decrypting leaf private keys) is not audited.

**Exploitation Scenario:**  
An insider abuses the CA signing key to issue unauthorized certificates. Without per-operation audit logs, the abuse is only discoverable via certificate transparency log monitoring.

**Remediation:**  
- Log every CA signing operation (certificate re-signing, CRL signing, OCSP signing) to the audit log.
- Log every keyring decryption (leaf key access) to the audit log.
- Alert on unusual signing patterns.

**Verification:**  
- Confirm CA signing operations are not individually audited (currently not  -  only issue/revoke API calls are audited).

---

## 19. step-ca Dependency  -  Responsibilities and Integration Boundaries

The platform depends on **step-ca** (Smallstep) as the underlying ACME CA. The division of responsibilities is:

| Responsibility | step-ca (external CA) | Hormoz SSL (platform) |
|---|---|---|
| Root CA key generation | ✅ | ❌ |
| Intermediate CA key generation | ✅ | ❌ |
| Root CA certificate issuance | ✅ | ❌ |
| Intermediate CA certificate issuance | ✅ | ❌ |
| ACME protocol server (RFC 8555) | ✅ | ❌ (platform is an ACME client/proxy) |
| Account registration | ✅ | ✅ (manages ACME accounts) |
| Order creation | ✅ | ✅ (calls step-ca) |
| Challenge solving (HTTP-01/DNS-01/TLS-ALPN-01) | ✅ (validates) | ✅ (responds to challenges via proxy) |
| Certificate signing | ✅ (signs leaf) | ✅ (re-signs with intermediate key) |
| CRL generation | ✅ (step-ca admin API) | ✅ (platform CRL generator) |
| OCSP responses | ✅ (step-ca) | ✅ (platform OCSP responder) |
| Revocation processing | ✅ | ✅ (platform records locally) |
| Private key storage | ❌ (CA doesn't see leaf keys) | ✅ (encrypted in issued_keys) |

**Integration Boundaries:**
- The platform talks to step-ca via `https://step-ca:9000/acme/acme/directory` (default)
- The ACME proxy (`acme_proxy.go`) rewrites directory URLs from internal to public addresses
- EAB (External Account Binding) is verified by the platform before forwarding to step-ca
- step-ca's administrative API is queried for revoked serials (`StepGenerator` in `crl/generator.go`)

**Critical Dependency:** If step-ca is unavailable, the platform cannot issue new certificates or verify OCSP. CRL can be served from cache.

---

## 20. Positive Findings

| Control | File(s) | Assessment |
|---|---|---|
| Certificate profiles with KU/EKU | `ca/profiles.go` | Well-defined profiles |
| Domain name validation | `ca/util.go` | Syntactically thorough (wildcards, labels, TLD) |
| ACME account management | `store/queries.go`, `ca/client.go` | Full ACME account lifecycle |
| Certificate transparency log | `api/transparency.go` | Hash chain with verification |
| Leaf key encrypted at rest | `api/seal.go`, `crypto/keyring.go` | AES-256-GCM with Argon2id |
| Revocation with certificate key | `ca/client.go` | RFC 8555 compliant (certificate key preferred) |
| OCSP responder | `api/ocsp.go` | RFC 6960 compliant |
| CRL with caching | `crl/crl.go`, `crl/generator.go` | 24-hour cache, stale-serving fallback |
| Audit logging for issue/revoke | `api/handlers_certs.go` | Serial, domains, reason recorded |
| Chain validation of re-signed cert | `resign.go` | `IsCA: false`, `BasicConstraintsValid: true` |

---

## Recommendations Summary

| Priority | Recommendation | Effort |
|---|---|---|
| P0 | Move Root CA and Intermediate CA keys to HSM/PKCS#11; never store on API server | 2 weeks |
| P0 | Encrypt ACME account JWKs with keyring | 3 days |
| P0 | Fix revocation to return error when CA revocation fails | 2 days |
| P1 | Separate keys: certificate signing, CRL signing, OCSP signing | 1 week |
| P1 | Add domain ownership check before certificate issuance | 1 week |
| P1 | Sanitize ACME error messages (no raw CA errors to clients) | 2 days |
| P2 | Generate independent serial numbers for re-signed certificates | 3 days |
| P2 | Implement chain validation on certificate import | 4 days |
| P2 | Encrypt DNS provider credentials with keyring | 3 days |
| P3 | Add per-profile role restrictions | 3 days |
| P3 | Log all CA signing operations to audit log | 4 days |
| P3 | Cap certificate duration at 90 days with configurable maximum | 2 days |
