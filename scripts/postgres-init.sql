-- PostgreSQL initialisation for Hormoz SSL.
-- Creates a dedicated database and role for step-ca so that the CA state is
-- isolated from the management API schema.
DO $$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'stepca') THEN
    CREATE ROLE stepca LOGIN PASSWORD 'REPLACE_WITH_STEP_CA_DB_PASSWORD';
  END IF;
END
$$;
