-- =============================================================================
-- Hormoz SSL - role and permission seed
-- =============================================================================
INSERT INTO roles (name, description, permissions) VALUES
  ('admin', 'Full control over the certificate authority', '["*"]'::jsonb),
  ('operator', 'Issues, renews and revokes certificates', '["certificates.read","certificates.issue","certificates.revoke","domains.read","domains.write","acme.read","acme.write","renewal.run","settings.read","audit.read"]'::jsonb),
  ('auditor', 'Read-only access plus the audit log', '["certificates.read","domains.read","acme.read","audit.read","renewal.run","settings.read"]'::jsonb),
  ('viewer', 'Read-only access to certificates and domains', '["certificates.read","domains.read","acme.read"]'::jsonb)
ON CONFLICT (name) DO UPDATE SET
  description = EXCLUDED.description,
  permissions = EXCLUDED.permissions;
