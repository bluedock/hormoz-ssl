-- ============================================================================
-- Hormoz SSL - recovery codes HMAC and regeneration (SQLite)
-- ============================================================================
ALTER TABLE mfa_recovery_codes ADD COLUMN hmac_key_id INTEGER NOT NULL DEFAULT 1;

CREATE TABLE IF NOT EXISTS mfa_recovery_hmac_keys (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    key_data    BLOB NOT NULL,
    created_at  TIMESTAMP NOT NULL DEFAULT (now()),
    revoked_at  TIMESTAMP
);

INSERT INTO mfa_recovery_hmac_keys (id, key_data, created_at)
VALUES (1, X'00', (now()))
ON CONFLICT (id) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_mfa_recovery_hmac_keys_revoked ON mfa_recovery_hmac_keys(revoked_at);
