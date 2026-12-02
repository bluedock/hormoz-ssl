-- ============================================================================
-- Hormoz SSL - issued private keys (encrypted, for renewal and revocation, SQLite)
-- ============================================================================
CREATE TABLE IF NOT EXISTS issued_keys (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id  INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    algorithm       TEXT NOT NULL DEFAULT 'ECDSA-P256',
    encrypted_key   BLOB NOT NULL,
    nonce           BLOB NOT NULL,
    created_at      TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (certificate_id)
);
CREATE INDEX IF NOT EXISTS idx_issued_keys_cert ON issued_keys(certificate_id);
