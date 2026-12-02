-- ============================================================================
-- Hormoz SSL - core schema (SQLite)
-- ============================================================================
CREATE TABLE IF NOT EXISTS roles (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT NOT NULL UNIQUE,
    description   TEXT NOT NULL DEFAULT '',
    permissions   TEXT NOT NULL DEFAULT '[]',
    created_at    TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS users (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    username       TEXT NOT NULL UNIQUE,
    email          TEXT,
    password_hash  TEXT NOT NULL,
    role_id        INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','locked')),
    totp_secret    TEXT,
    mfa_enabled    INTEGER NOT NULL DEFAULT 0 CHECK (mfa_enabled IN (0,1)),
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   TEXT,
    last_login_at  TEXT,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);

CREATE TABLE IF NOT EXISTS api_keys (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    scopes       TEXT NOT NULL DEFAULT '[]',
    last_used_at TEXT,
    expires_at   TEXT,
    revoked_at   TEXT,
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);

CREATE TABLE IF NOT EXISTS domains (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    name             TEXT NOT NULL UNIQUE,
    status           TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','active','suspended','removed')),
    verification     TEXT NOT NULL DEFAULT 'unverified' CHECK (verification IN ('unverified','http01','dns01','tls-alpn01','manual')),
    verified_at      TEXT,
    verified_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    dns_provider     TEXT,
    dns_credentials  BLOB,
    auto_renew       INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0,1)),
    renew_before_days INTEGER NOT NULL DEFAULT 30 CHECK (renew_before_days BETWEEN 1 AND 365),
    notes            TEXT NOT NULL DEFAULT '',
    created_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at       TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_domains_status ON domains(status);

CREATE TABLE IF NOT EXISTS acme_accounts (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    email          TEXT NOT NULL,
    account_url    TEXT NOT NULL UNIQUE,
    ca_id          TEXT NOT NULL,
    jwk            TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','deactivated','revoked')),
    owner_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    last_used_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_acme_accounts_owner ON acme_accounts(owner_id);

CREATE TABLE IF NOT EXISTS acme_orders (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    order_url      TEXT NOT NULL UNIQUE,
    account_id     INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    identifiers    TEXT NOT NULL DEFAULT '[]',
    not_before     TEXT,
    not_after      TEXT,
    error          TEXT,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS acme_authorizations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    authz_url      TEXT NOT NULL UNIQUE,
    order_id       INTEGER REFERENCES acme_orders(id) ON DELETE CASCADE,
    identifier     TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    wildcard       INTEGER NOT NULL DEFAULT 0 CHECK (wildcard IN (0,1)),
    expires_at     TEXT,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS acme_challenges (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    challenge_url  TEXT NOT NULL UNIQUE,
    authz_id       INTEGER REFERENCES acme_authorizations(id) ON DELETE CASCADE,
    type           TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    token          TEXT,
    key_authorization TEXT,
    error          TEXT,
    validated_at   TEXT,
    created_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS certificates (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    serial_number     TEXT NOT NULL UNIQUE,
    common_name       TEXT NOT NULL,
    sans              TEXT NOT NULL DEFAULT '[]',
    certificate_pem   TEXT NOT NULL,
    chain_pem         TEXT NOT NULL DEFAULT '',
    issuer            TEXT NOT NULL,
    subject           TEXT NOT NULL,
    not_before        TEXT NOT NULL,
    not_after         TEXT NOT NULL,
    key_algorithm     TEXT NOT NULL DEFAULT '',
    signature_algorithm TEXT NOT NULL DEFAULT '',
    serial_hex        TEXT NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',
    source            TEXT NOT NULL DEFAULT 'acme' CHECK (source IN ('acme','api','import','manual')),
    domain_id         INTEGER REFERENCES domains(id) ON DELETE SET NULL,
    acme_account_id   INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    acme_order_id     INTEGER REFERENCES acme_orders(id) ON DELETE SET NULL,
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','revoked','superseded')),
    auto_renew        INTEGER NOT NULL DEFAULT 1 CHECK (auto_renew IN (0,1)),
    renewal_deadline  TEXT,
    revoked_at        TEXT,
    revocation_reason TEXT,
    created_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at        TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_certificates_not_after ON certificates(not_after);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_certificates_cn ON certificates(common_name);

CREATE TABLE IF NOT EXISTS revocations (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    serial_number  TEXT NOT NULL,
    reason         INTEGER NOT NULL DEFAULT 1,
    reason_text    TEXT NOT NULL DEFAULT '',
    revoked_at     TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    revoked_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    source         TEXT NOT NULL DEFAULT 'api' CHECK (source IN ('api','acme','system'))
);
CREATE INDEX IF NOT EXISTS idx_revocations_cert ON revocations(certificate_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    actor_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_label  TEXT NOT NULL DEFAULT 'system',
    action       TEXT NOT NULL,
    resource     TEXT NOT NULL DEFAULT '',
    resource_id  TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'success' CHECK (status IN ('success','failure','denied')),
    ip_address   TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    details      TEXT NOT NULL DEFAULT '{}',
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);

CREATE TABLE IF NOT EXISTS system_config (
    key         TEXT PRIMARY KEY,
    value       TEXT NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_by  INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address   TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    created_at   TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    expires_at   TEXT NOT NULL,
    revoked_at   TEXT
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
