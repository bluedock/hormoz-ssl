-- ============================================================================
-- Pending TOTP enrolment is stored separately from the active secret.
-- Starting an enrolment must never disable an already-enabled second factor.
-- ============================================================================
ALTER TABLE users ADD COLUMN IF NOT EXISTS pending_totp_secret TEXT;
