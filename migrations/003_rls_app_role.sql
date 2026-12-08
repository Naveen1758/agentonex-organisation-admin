-- Phase 1.3: Non-superuser application role so PostgreSQL RLS policies cannot be bypassed.
-- SUPERUSER roles ignore even FORCE ROW LEVEL SECURITY; agx_app_user has NOBYPASSRLS.

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'agx_app_user') THEN
        CREATE ROLE agx_app_user
            WITH LOGIN PASSWORD 'agx_app_secret'
            NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    ELSE
        ALTER ROLE agx_app_user
            WITH NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS;
    END IF;
    EXECUTE 'GRANT CONNECT ON DATABASE ' || quote_ident(current_database()) || ' TO agx_app_user';
END
$$;

-- Also harden FORCE ROW LEVEL SECURITY on 001 tenant tables
ALTER TABLE tenant_layer_permissions FORCE ROW LEVEL SECURITY;
ALTER TABLE tenant_quotas FORCE ROW LEVEL SECURITY;

GRANT USAGE ON SCHEMA public TO agx_app_user;
GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenants,
    tenant_layer_permissions,
    tenant_quotas,
    tenant_users,
    user_role_assignments
TO agx_app_user;

-- Append-only permissions on immutable audit_ledger
GRANT SELECT, INSERT ON audit_ledger TO agx_app_user;
GRANT USAGE, SELECT ON SEQUENCE audit_ledger_id_seq TO agx_app_user;
