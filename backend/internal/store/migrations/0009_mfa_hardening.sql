-- ============================================================================
-- Hormoz SSL - MFA brute-force / replay hardening
-- ============================================================================
ALTER TABLE mfa_challenges ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mfa_challenges ADD COLUMN IF NOT EXISTS max_failed_attempts INTEGER NOT NULL DEFAULT 5;
ALTER TABLE mfa_challenges ADD COLUMN IF NOT EXISTS last_failed_at TIMESTAMPTZ;
ALTER TABLE mfa_challenges ADD COLUMN IF NOT EXISTS last_used_step BIGINT;

ALTER TABLE mfa_enrollment_tokens ADD COLUMN IF NOT EXISTS failed_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE mfa_enrollment_tokens ADD COLUMN IF NOT EXISTS max_failed_attempts INTEGER NOT NULL DEFAULT 5;
ALTER TABLE mfa_enrollment_tokens ADD COLUMN IF NOT EXISTS last_failed_at TIMESTAMPTZ;

ALTER TABLE users ADD COLUMN IF NOT EXISTS totp_last_step BIGINT NOT NULL DEFAULT 0;
