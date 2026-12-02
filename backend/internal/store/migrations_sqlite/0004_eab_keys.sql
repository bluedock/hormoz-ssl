-- ============================================================================
-- Hormoz SSL - external account bindings of the ACME protocol (SQLite)
-- ============================================================================
-- A binding links an account of the ACME protocol to a key that the
-- operator gave to the customer. The customer proves the key with a
-- signature over the account, and the platform checks it against the key
-- it holds. The secret of the key is sealed with the keyring, so it
-- never sits in the database in the clear.
CREATE TABLE IF NOT EXISTS eab_keys (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    kid               TEXT NOT NULL UNIQUE,
    name              TEXT NOT NULL,
    encrypted_secret  TEXT NOT NULL,
    provisioner       TEXT NOT NULL DEFAULT 'acme-eab',
    created_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_at        TEXT,
    bound_at          TEXT,
    created_by        INTEGER REFERENCES users(id) ON DELETE SET NULL
);
CREATE INDEX IF NOT EXISTS idx_eab_keys_kid ON eab_keys(kid);
