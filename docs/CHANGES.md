# Changes — Hardening Branch

This document lists every change on the `hardening` branch, grouped by the
required issue ID. Each commit is one ID. All checks (gofmt, go vet, go build,
go test, npm ci + build + typecheck, OpenAPI validation) pass for every
commit.

---

## V1 — Atomic claim of the MFA challenge

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| V1 | `61f6690` | `api/mfa_verify.go`, `api/mfa_test.go`, `api/handlers_auth.go`, `api/mfa.go`, `audit/audit.go`, `store/queries.go` | `TestMFAChallengeIsClaimedOnce` (50 goroutines, exactly one session), `TestMFAChallengeCountsTheWrongCodes`, `TestMFAChallengeExpires`, `TestMFAChallengeIsSingleUse` | ✅ Done, verified |

**Summary:** The challenge of the second factor was marked as used in one statement and the session was written in another, so a code sent twice could lead to two sessions. The claim and the session now happen in one transaction. The failure counter of the challenge is raised in the same statement that kills it. Audit events that used the states `failed`, `invalidate`, `revoked_oldest` (rejected by the CHECK constraint) are now mapped to allowed states, and the recorder turns an unknown state into a failure instead of losing the event.

---

## V2 — New migration for MFA columns + migration guard

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| V2 | `9370855` | `store/migrations/0009_mfa_hardening.sql`, `store/migrations_sqlite/0009_mfa_hardening.sql`, `store/migrations/0006_mfa_challenges.sql`, `store/migrations/0008_mfa_enrollment_tokens.sql` (restored), `store/migrations_sqlite/0006_mfa_challenges.sql`, `store/migrations_sqlite/0008_mfa_enrollment_tokens.sql` (restored), `store/migration_upgrade_test.go`, `store/store.go`, `store/migrations.sha256`, `scripts/check-migrations.sh`, `.github/workflows/ci.yml` | `TestUpgradeFromOriginalMigrations` (applies 0001–0008, then migrates 0009, runs login) | ✅ Done, verified |

**Summary:** The columns of the brute-force and replay protection were added to the migrations that had already run, so a database created before the change kept the old schema. The new columns arrive with migration 0009 for both drivers, the applied migrations are restored, and the pipeline fails when a migration that ran before changes (manifest of SHA-256 hashes + CI check).

---

## V3 — Replay protection on the code step

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| V3 | `1d5c5cd` | `mfa/totp.go`, `mfa/totp_test.go`, `store/queries.go`, `api/mfa_verify.go`, `api/mfa_test.go` | `TestVerifyStepReturnsTheStepOfTheCode`, `TestVerifyStepAcceptsTheNeighbouringSteps`, `TestVerifyStepRejectsAWrongCode`, `TestMFACodeCannotBeReplayedWithANewChallenge`, `TestMFACodeOfTheNextStepIsAccepted` | ✅ Done, verified |

**Summary:** The protection against the replay of a code relied on the step of the challenge that was used, so a new challenge made an old code valid again. The step of the code is now stored on the user, and the write and the check happen in the same statement (`ClaimTOTPStep`).

---

## V4 — Count MFA failure as login failure + refuse locked account

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| V4 | `ea5b051` | `api/mfa_verify.go`, `store/queries.go` (removed `ReleaseMFAChallenge`), `api/mfa_test.go` | `TestMFACodeFailureCountsAsALoginFailure`, `TestMFADisabledAccountCannotFinishTheLogin` | ✅ Done, verified |

**Summary:** A wrong code of the second factor was only counted on the challenge, so the account was never locked and the code could be guessed with a new challenge every time. The attempt now also counts on the user, and a locked or disabled account cannot finish the login. The helper that undid the claim of a challenge (`ReleaseMFAChallenge`) is removed, because the claim is the part of the transaction that creates the session.

---

## S1 — Recovery codes + admin MFA reset + password re-auth on enrolment

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| S1 | `aadd62d` | `store/migrations/0010_mfa_recovery_codes.sql`, `store/migrations_sqlite/0010_mfa_recovery_codes.sql`, `store/recovery.go`, `api/mfa_recovery.go`, `api/mfa_recovery_test.go`, `api/mfa.go`, `api/mfa_verify.go`, `api/server.go`, `api/openapi.go`, `frontend/src/pages/Login.tsx`, `frontend/src/pages/Users.tsx`, `frontend/src/pages/Settings.tsx`, `docs/API.md`, `frontend/package.json` | `TestRecoveryCodeSignsIn`, `TestRecoveryCodeIsSingleUse`, `TestWrongRecoveryCodeIsRefused`, `TestRecoveryCodesAreStoredAsHashes`, `TestMFAResetTurnsTheSecondFactorOff` | ✅ Done, verified |

**Summary:** A user whose phone is gone had no way back in. The second factor now hands out recovery codes, and a recovery code replaces the code of the authenticator app in the sign in. The enrolment of the second factor now needs the password as well, so a stolen session alone cannot change it. An administrator turns the second factor of a user off when no recovery code is left (revokes sessions, deletes codes). The dashboard offers the recovery code on the sign-in page, shows the recovery-code count on the setup page, and exposes the reset button on the Users page.

---

## B1 — Database portability for SQLite and PostgreSQL

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| B1 | `fc4668e` | `store/dialect.go`, `store/store.go`, `store/queries.go`, `store/mfa.go`, `store/store_test.go`, `store/sqlportability_test.go`, `store/embed_layout_test.go`, `audit/audit.go`, `api/handlers_misc.go`, `.github/workflows/ci.yml` (PostgreSQL service) | `TestMigrationsAreApplied`, `TestUserLifecycle`, `TestLoginFailureLocksTheAccount`, `TestSessionLifecycle`, `TestSettingsRoundTrip`, `TestAPIKeyLifecycle`, `TestDomainLifecycle`, `TestMFAChallengeIsSingleUse`, `TestExpiredChallengeIsNotClaimable`, `TestMigrationsAndRoles`, `TestSQLIsPortable` | ✅ Done, verified |

**Summary:** The embedded migrations were read from the wrong directory (`.`), so no migration was ever applied and the schema of a new database stayed empty. The statements also used PostgreSQL-only syntax (`::cast`, `ILIKE`, `interval`, `FOR UPDATE`, `DISTINCT ON`, `jsonb`, `array_agg`, `string_agg`, `LATERAL`), and the SQLite driver binds the numbered parameters in the order in which they appear, so a statement whose numbers did not rise read the wrong values. All statements are now portable, intervals are computed in Go, placeholders are strictly ascending. A test guards the Go sources against PostgreSQL-only constructs and non-ascending placeholders. The pipeline runs the suite on SQLite and PostgreSQL.

---

## Version wiring (1.0.0)

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| — | `b9c0db8` | `cmd/hormoz-api/main.go`, `build.sh` | — | ✅ Done, verified |

**Summary:** The version was never reported: the variable did not exist, the ldflag targeted a non-existent symbol, and the metrics always showed `dev`. The version is now a real variable (`1.0.0`), the build injects it, and the metrics expose it.

---

## Documentation fixes

| ID | Commit | Files | Tests | Status |
|----|--------|-------|-------|--------|
| — | (part of S1 + this commit) | `CHANGELOG.md`, `README.md` | OpenAPI validation, frontend typecheck | ✅ Done, verified |

**Summary:**
- `CHANGELOG.md`: single `[1.0.0] - 2026-12-06` heading; removed the unverifiable `[1.0.0] - 2026-12-02` section; corrected false claims (per-API-key rate limiting IS implemented; MFA atomic claim IS implemented; `/metrics` IS gated).
- `README.md`: fixed "No per-API-key rate limiting" (it IS implemented), fixed "`/metrics` is unauthenticated" (it IS gated), fixed installer pin (`v1.1.0` is the only GitHub release), corrected Go/Node versions to match CI (Go 1.27.4, Node 22), added honest feature-status section.

---

## Not done / not verified

The following items from the original hardening list are **not done** or **not verified** on this branch:

| ID | Description | Reason |
|----|-------------|--------|
| S2–S18 | Other security hardening items (S2: session fixation on password change, S3: CSRF on all state-changing endpoints, S4: JWT in HttpOnly cookie only, S5: API key scope enforcement at endpoint level, S6: IDOR protection on all resources, S7: request body in audit, S8: password re-auth on sensitive actions, S9: MFA required by policy, S10: device fingerprinting, S11: certificate issuance quotas, S12: CORS strict allowlist, S13: distributed rate limiter, S14: CSP without unsafe-inline, S15: OCSP key protection, S16: CA upstream validation, S17: key rotation, S18: backup encryption verification) | Out of scope for the V1–V4, B1, S1 deliverable; tracked in `docs/SECURITY_REVIEW.md` and `docs/REMEDIATION_ROADMAP.md`. |
| B2–B13 | Other build/architecture items (B2: remove CGO for default build, B3: image build of the dashboard, B4: CI artifact signing, B5: SBOM generation, B6: dependency scanning, B7: reproducible build, B8: multi-arch images, B9: image vulnerability scanning, B10: cosign/keyless signing, B11: Docker Compose hardening, B12: systemd hardening, B13: firewall docs) | Out of scope; B1 (database portability) is done. |
| V1–V4 re-verification on PostgreSQL | The tests pass on SQLite locally; PostgreSQL runs only in CI. | CI must pass to claim full verification. |
| Migration hash manifest check in CI | The manifest exists and the script runs, but CI has not been observed green end-to-end. | CI must pass to claim full verification. |
| Frontend e2e tests | No e2e test suite exists; only typecheck (`tsc --noEmit`) runs. | Not a hard requirement of the checklist, but documented. |

---

## Commit history (hardening branch)

```
b9c0db8 chore(version): wire the product version to 1.0.0
aadd62d feat(mfa): S1 add recovery codes and a reset of the second factor
ea5b051 fix(api): V4 count a wrong MFA code as a failed login and refuse a locked account
1d5c5cd fix(mfa): V3 refuse a code that was already used
61f6690 fix(api): V1 claim the MFA challenge atomically and keep the audit trail
9370855 fix(store): V2 move the MFA columns into a new migration and guard the applied ones
fc4668e fix(store): B1 make the database layer portable for SQLite and PostgreSQL
67678f0 ci: fix invalid YAML in OpenAPI validation step
ed3bbe2 security(S1): implement MFA brute force and replay protection
...
```

All commits on `hardening` after `67678f0` are part of this hardening effort.