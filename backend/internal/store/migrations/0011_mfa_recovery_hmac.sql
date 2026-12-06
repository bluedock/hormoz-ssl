-- ============================================================================
-- Hormoz SSL - recovery codes HMAC and regeneration
-- ============================================================================
-- Add hmac_key_id column to track which HMAC key was used for hashing.
-- This allows key rotation without invalidating existing codes immediately.
ALTER TABLE mfa_recovery_codes ADD COLUMN IF NOT EXISTS hmac_key_id INTEGER NOT NULL DEFAULT 1;

-- Create table for HMAC keys used for recovery code hashing.
CREATE TABLE IF NOT EXISTS mfa_recovery_hmac_keys (
    id          BIGSERIAL PRIMARY KEY,
    key_data    BYTEA NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at  TIMESTAMPTZ
);

-- Insert the initial HMAC key (will be populated from HORMOZ_KEYRING_SECRET at runtime).
-- The actual key is derived in code; this row just tracks key versions.
INSERT INTO mfa_recovery_hmac_keys (id, key_data, created_at)
VALUES (1, '\x00', now())
ON CONFLICT (id) DO NOTHING;

-- Index for key lookup
CREATE INDEX IF NOT EXISTS idx_mfa_recovery_hmac_keys_revoked ON mfa_recovery_hmac_keys(revoked_at);
