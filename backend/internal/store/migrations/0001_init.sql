-- =============================================================================
-- Hormoz SSL - core schema
-- =============================================================================
CREATE EXTENSION IF NOT EXISTS "pgcrypto";
CREATE EXTENSION IF NOT EXISTS "citext";

CREATE TABLE IF NOT EXISTS roles (
    id            SERIAL PRIMARY KEY,
    name          CITEXT NOT NULL UNIQUE,
    description   TEXT NOT NULL DEFAULT '',
    permissions   JSONB NOT NULL DEFAULT '[]'::jsonb,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS users (
    id             SERIAL PRIMARY KEY,
    username       CITEXT NOT NULL UNIQUE,
    email          CITEXT,
    password_hash  TEXT NOT NULL,
    role_id        INTEGER NOT NULL REFERENCES roles(id) ON DELETE RESTRICT,
    status         TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','disabled','locked')),
    totp_secret    TEXT,
    mfa_enabled    BOOLEAN NOT NULL DEFAULT false,
    failed_logins  INTEGER NOT NULL DEFAULT 0,
    locked_until   TIMESTAMPTZ,
    last_login_at  TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_users_role ON users(role_id);

CREATE TABLE IF NOT EXISTS api_keys (
    id           SERIAL PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    key_hash     TEXT NOT NULL UNIQUE,
    prefix       TEXT NOT NULL,
    scopes       JSONB NOT NULL DEFAULT '[]'::jsonb,
    last_used_at TIMESTAMPTZ,
    expires_at   TIMESTAMPTZ,
    revoked_at   TIMESTAMPTZ,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_api_keys_user ON api_keys(user_id);

CREATE TABLE IF NOT EXISTS domains (
    id               SERIAL PRIMARY KEY,
    name             CITEXT NOT NULL UNIQUE,
    status           TEXT NOT NULL DEFAULT 'pending'
                     CHECK (status IN ('pending','active','suspended','removed')),
    verification     TEXT NOT NULL DEFAULT 'unverified'
                     CHECK (verification IN ('unverified','http01','dns01','tls-alpn01','manual')),
    verified_at      TIMESTAMPTZ,
    verified_by      INTEGER REFERENCES users(id) ON DELETE SET NULL,
    dns_provider     TEXT,
    dns_credentials  BYTEA,
    auto_renew       BOOLEAN NOT NULL DEFAULT true,
    renew_before_days INTEGER NOT NULL DEFAULT 30 CHECK (renew_before_days BETWEEN 1 AND 365),
    notes            TEXT NOT NULL DEFAULT '',
    created_at       TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_domains_status ON domains(status);

CREATE TABLE IF NOT EXISTS acme_accounts (
    id             SERIAL PRIMARY KEY,
    email          CITEXT NOT NULL,
    account_url    TEXT NOT NULL UNIQUE,
    ca_id          TEXT NOT NULL,
    jwk            JSONB NOT NULL,
    status         TEXT NOT NULL DEFAULT 'valid' CHECK (status IN ('valid','deactivated','revoked')),
    owner_id       INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_used_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_acme_accounts_owner ON acme_accounts(owner_id);

CREATE TABLE IF NOT EXISTS acme_orders (
    id             SERIAL PRIMARY KEY,
    order_url      TEXT NOT NULL UNIQUE,
    account_id     INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    identifiers    JSONB NOT NULL DEFAULT '[]'::jsonb,
    not_before     TIMESTAMPTZ,
    not_after      TIMESTAMPTZ,
    error          TEXT,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS acme_authorizations (
    id             SERIAL PRIMARY KEY,
    authz_url      TEXT NOT NULL UNIQUE,
    order_id       INTEGER REFERENCES acme_orders(id) ON DELETE CASCADE,
    identifier     TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    wildcard       BOOLEAN NOT NULL DEFAULT false,
    expires_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS acme_challenges (
    id             SERIAL PRIMARY KEY,
    challenge_url  TEXT NOT NULL UNIQUE,
    authz_id       INTEGER REFERENCES acme_authorizations(id) ON DELETE CASCADE,
    type           TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    token          TEXT,
    key_authorization TEXT,
    error          TEXT,
    validated_at   TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS certificates (
    id                SERIAL PRIMARY KEY,
    serial_number     TEXT NOT NULL UNIQUE,
    common_name       TEXT NOT NULL,
    sans              JSONB NOT NULL DEFAULT '[]'::jsonb,
    certificate_pem   TEXT NOT NULL,
    chain_pem         TEXT NOT NULL DEFAULT '',
    issuer            TEXT NOT NULL,
    subject           TEXT NOT NULL,
    not_before        TIMESTAMPTZ NOT NULL,
    not_after         TIMESTAMPTZ NOT NULL,
    key_algorithm     TEXT NOT NULL DEFAULT '',
    signature_algorithm TEXT NOT NULL DEFAULT '',
    serial_hex        TEXT NOT NULL DEFAULT '',
    fingerprint_sha256 TEXT NOT NULL DEFAULT '',
    source            TEXT NOT NULL DEFAULT 'acme' CHECK (source IN ('acme','api','import','manual')),
    domain_id         INTEGER REFERENCES domains(id) ON DELETE SET NULL,
    acme_account_id   INTEGER REFERENCES acme_accounts(id) ON DELETE SET NULL,
    acme_order_id     INTEGER REFERENCES acme_orders(id) ON DELETE SET NULL,
    status            TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active','expired','revoked','superseded')),
    auto_renew        BOOLEAN NOT NULL DEFAULT true,
    renewal_deadline  TIMESTAMPTZ,
    revoked_at        TIMESTAMPTZ,
    revocation_reason TEXT,
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at        TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_certificates_not_after ON certificates(not_after);
CREATE INDEX IF NOT EXISTS idx_certificates_status ON certificates(status);
CREATE INDEX IF NOT EXISTS idx_certificates_cn ON certificates(common_name);

CREATE TABLE IF NOT EXISTS revocations (
    id             SERIAL PRIMARY KEY,
    certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
    serial_number  TEXT NOT NULL,
    reason         INTEGER NOT NULL DEFAULT 1,
    reason_text    TEXT NOT NULL DEFAULT '',
    revoked_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_by     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    source         TEXT NOT NULL DEFAULT 'api' CHECK (source IN ('api','acme','system'))
);
CREATE INDEX IF NOT EXISTS idx_revocations_cert ON revocations(certificate_id);

CREATE TABLE IF NOT EXISTS audit_events (
    id           BIGSERIAL PRIMARY KEY,
    actor_id     INTEGER REFERENCES users(id) ON DELETE SET NULL,
    actor_label  TEXT NOT NULL DEFAULT 'system',
    action       TEXT NOT NULL,
    resource     TEXT NOT NULL DEFAULT '',
    resource_id  TEXT NOT NULL DEFAULT '',
    status       TEXT NOT NULL DEFAULT 'success' CHECK (status IN ('success','failure','denied')),
    ip_address   TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    details      JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_audit_created ON audit_events(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_audit_action ON audit_events(action);

CREATE TABLE IF NOT EXISTS system_config (
    key         TEXT PRIMARY KEY,
    value       JSONB NOT NULL,
    updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_by  INTEGER REFERENCES users(id) ON DELETE SET NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    id           TEXT PRIMARY KEY,
    user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    ip_address   TEXT NOT NULL DEFAULT '',
    user_agent   TEXT NOT NULL DEFAULT '',
    created_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at   TIMESTAMPTZ NOT NULL,
    revoked_at   TIMESTAMPTZ
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);

CREATE TABLE IF NOT EXISTS schema_migrations (
    version    TEXT PRIMARY KEY,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- The transparency log of the authority.
--
-- Every certificate that the platform issues goes into the log, and the
-- log is a hash chain: every entry holds the hash of the entry before it,
-- so a certificate that was taken out changes every hash after it.
CREATE TABLE IF NOT EXISTS transparency_entries (
    id             BIGSERIAL PRIMARY KEY,
    serial_number  TEXT NOT NULL UNIQUE,
    subject        TEXT NOT NULL,
    issuer         TEXT NOT NULL,
    not_before     TIMESTAMPTZ NOT NULL,
    not_after      TIMESTAMPTZ NOT NULL,
    leaf_hash      TEXT NOT NULL,
    previous_hash  TEXT NOT NULL DEFAULT '',
    entry_hash     TEXT NOT NULL,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_transparency_created ON transparency_entries(created_at);
