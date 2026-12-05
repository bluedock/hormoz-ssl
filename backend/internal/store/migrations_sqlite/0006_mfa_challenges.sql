-- ============================================================================
-- Hormoz SSL - MFA challenge tokens (short-lived, single-use) - SQLite
-- ============================================================================
CREATE TABLE IF NOT EXISTS mfa_challenges (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id           INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash        TEXT NOT NULL UNIQUE,
    expires_at        TIMESTAMPTZ NOT NULL,
    used_at           TIMESTAMPTZ,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP,
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    max_failed_attempts INTEGER NOT NULL DEFAULT 5,
    last_failed_at    TIMESTAMPTZ,
    last_used_step    BIGINT
);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_user ON mfa_challenges(user_id);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_token ON mfa_challenges(token_hash);
CREATE INDEX IF NOT EXISTS idx_mfa_challenges_expires ON mfa_challenges(expires_at);