-- ============================================================================
-- Hormoz SSL - MFA enrollment tokens (SQLite)
-- ============================================================================
CREATE TABLE IF NOT EXISTS mfa_enrollment_tokens (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash        TEXT NOT NULL UNIQUE,
    expires_at        TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    max_failed_attempts INTEGER NOT NULL DEFAULT 5,
    last_failed_at    TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_mfa_enrollment_tokens_user ON mfa_enrollment_tokens(user_id);
CREATE INDEX IF NOT EXISTS idx_mfa_enrollment_tokens_token ON mfa_enrollment_tokens(token_hash);
CREATE INDEX IF NOT EXISTS idx_mfa_enrollment_tokens_expires ON mfa_enrollment_tokens(expires_at);