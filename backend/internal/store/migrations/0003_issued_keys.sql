-- =============================================================================
-- Hormoz SSL - issued private keys (encrypted, for renewal and revocation)
-- =============================================================================
CREATE TABLE IF NOT EXISTS issued_keys (
    id              SERIAL PRIMARY KEY,
    certificate_id  INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    algorithm       TEXT NOT NULL DEFAULT 'ECDSA-P256',
    encrypted_key   BYTEA NOT NULL,
    nonce           BYTEA NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (certificate_id)
);
CREATE INDEX IF NOT EXISTS idx_issued_keys_cert ON issued_keys(certificate_id);
