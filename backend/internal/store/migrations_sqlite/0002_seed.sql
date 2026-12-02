-- ============================================================================
-- Hormoz SSL - seed roles (idempotent, SQLite)
-- ============================================================================
INSERT INTO roles (name, description, permissions) VALUES
 ('admin',    'Full control over the CA, users and settings',
  '["certificates.read","certificates.issue","certificates.revoke","domains.read","domains.write","acme.read","acme.write","users.read","users.write","settings.read","settings.write","audit.read","renewal.run"]'),
 ('operator', 'Issue and revoke certificates, manage domains',
  '["certificates.read","certificates.issue","certificates.revoke","domains.read","domains.write","acme.read","renewal.run"]'),
 ('auditor',  'Read-only access to certificates, domains and audit logs',
  '["certificates.read","domains.read","acme.read","audit.read"]'),
 ('viewer',   'Read-only access to certificate inventory',
  '["certificates.read","domains.read","acme.read"]')
ON CONFLICT (name) DO NOTHING;
