-- ============================================================================
-- Hormoz SSL - MFA brute-force / replay hardening (SQLite)
-- ============================================================================
ALTER TABLE mfa_challenges ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mfa_challenges ADD COLUMN max_failed_attempts INTEGER NOT NULL DEFAULT 5;
ALTER TABLE mfa_challenges ADD COLUMN last_failed_at TIMESTAMP;
ALTER TABLE mfa_challenges ADD COLUMN last_used_step BIGINT;

ALTER TABLE mfa_enrollment_tokens ADD COLUMN failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mfa_enrollment_tokens ADD COLUMN max_failed_attempts INTEGER NOT NULL DEFAULT 5;
ALTER TABLE mfa_enrollment_tokens ADD COLUMN last_failed_at TIMESTAMP;

ALTER TABLE users ADD COLUMN totp_last_step BIGINT NOT NULL DEFAULT 0;
