-- ============================================================================
-- Hormoz SSL - role and permission seed (SQLite)
-- ============================================================================
INSERT INTO roles (name, description, permissions) VALUES
  ('admin', 'Full control over the certificate authority', '["*"]'),
  ('operator', 'Issues, renews and revokes certificates', '["certificates.read","certificates.issue","certificates.revoke","domains.read","domains.write","acme.read","acme.write","renewal.run","settings.read","audit.read"]'),
  ('auditor', 'Read-only access plus the audit log', '["certificates.read","domains.read","acme.read","audit.read","renewal.run","settings.read"]'),
  ('viewer', 'Read-only access to certificates and domains', '["certificates.read","domains.read","acme.read"]')
ON CONFLICT (name) DO UPDATE SET
  description = excluded.description,
  permissions = excluded.permissions;
