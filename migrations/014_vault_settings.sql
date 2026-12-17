-- Vault connection settings per organisation (and one platform row), kept across restarts and shared by replicas.
-- Credentials (token, AppRole secret id) are stored encrypted by the application; this table never holds them in clear.
CREATE TABLE IF NOT EXISTS vault_settings (
    scope_key TEXT PRIMARY KEY,                                   -- 'platform' or 'tenant:<uuid>'
    tenant_id UUID REFERENCES tenants(id) ON DELETE CASCADE,      -- NULL for the platform row
    config JSONB NOT NULL DEFAULT '{}'::jsonb,                    -- address, mode, mount, path, namespace, ... no credentials
    token_enc TEXT NOT NULL DEFAULT '',
    secret_id_enc TEXT NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CHECK ((scope_key = 'platform' AND tenant_id IS NULL) OR (scope_key = 'tenant:' || tenant_id::text))
);

ALTER TABLE vault_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE vault_settings FORCE ROW LEVEL SECURITY;

-- Data classification: internal; token_enc and secret_id_enc are sensitive (encrypted).
DROP POLICY IF EXISTS vault_settings_rls ON vault_settings;
CREATE POLICY vault_settings_rls ON vault_settings
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON vault_settings TO agx_app_user;
