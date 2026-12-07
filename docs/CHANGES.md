# Changes

This file records the hardening work on this repository. It describes what the
code does now, not what was once planned.

## Authentication and MFA

A login for an unknown user runs a dummy Argon2 verification and returns the
same generic 401 as a wrong password. It does not call the password verifier
with an empty hash.

The second factor only counts a failed attempt when the code is invalid. A
valid code never raises the failure counter. `ClaimTOTPStep` records the used
time step so a code cannot be replayed with a new challenge. Recovery codes
have 100 bits of entropy and are stored as HMAC-SHA256 using a key derived from
`HORMOZ_KEYRING_SECRET`; they are regenerated through
`POST /auth/mfa/recovery-codes/regenerate`.

MFA activation from an enrollment token claims the token and writes the TOTP
secret in one transaction, so a crash cannot consume the token without
enabling the second factor.

`RecordMFAFailure` returns no error when the challenge is already used or
expired: that is a normal state, handled by the caller.

## Password reset

`POST /auth/password/reset/confirm` validates the token, the account status and
the password policy before it starts a transaction. Inside the transaction it
claims the token with `UPDATE ... WHERE used_at IS NULL AND expires_at > now()`
and requires exactly one affected row. A different count rolls back the
password update and the session revocation and returns 401. Concurrent use of
one token therefore succeeds at most once.

## Mail delivery

`notify.Sender` dials with the context deadline, sets a deadline on the
connection, closes the client on every path, and requires TLS unless the host
is loopback. Header values containing CR or LF are rejected. A failed send
returns an error and is logged; it is never reported as delivered. When no
mail server is configured, delivery returns an error.

## Database portability

Migrations are read from the embedded directory that holds them. Statements
avoid PostgreSQL-only syntax and use strictly ascending placeholders so both
PostgreSQL and SQLite bind the same values. The suite runs on SQLite locally
and on both drivers in CI. Applied migrations are protected by a hash manifest.

Migration 0009 adds the MFA failure columns, 0010 adds recovery codes, and
0011 adds the HMAC key identifier. Migration files are never edited after they
have been applied.

## Rate limits and client address

The IP-based limiter does not read the Authorization header. An unverified API
key cannot select a bucket. The visitor map is cleaned by a background janitor.
`HORMOZ_TRUSTED_PROXIES` names trusted CIDRs; only then is the right-most
untrusted `X-Forwarded-For` entry used as the client address.

## Password policy

Passwords are checked against the configured policy: minimum length (default
14), maximum 128 bytes, required character classes, and inequality with the
username and the local part of the email. A short list of common passwords is
rejected exactly. Password hashes use Argon2id with configurable parameters
(m=64 MiB, t=3, p=2 by default); existing hashes of other parameters still
verify. A bounded semaphore keeps concurrent verifications from exhausting
memory.

## Verification

Backend checks: `gofmt -l .`, `go vet ./...`, `go build ./...`, `go test ./...`.
CI additionally runs the suite with `-race`, staticcheck, gosec, govulncheck,
OpenAPI validation, migration and environment checks, shellcheck, and image
builds. PostgreSQL is available as a service in CI; local verification used
SQLite only.

Scripts and configuration that are no longer read by the code have been
removed, including `HORMOZ_DEV_RESET_TOKEN`, `HORMOZ_OCSP_NONCE_EXPIRY`,
`HORMOZ_CHECK_PWNED_PASSWORDS`, placeholder `var _ = pkg.X` declarations and
forwarding helpers that had no callers.
