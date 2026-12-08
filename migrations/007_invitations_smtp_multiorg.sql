-- Phase 7 Schema: Tokenized Email Invitations, Encrypted Org SMTP Settings, & Multi-Org Password Hygiene

ALTER TABLE tenant_users
    ADD COLUMN IF NOT EXISTS must_change_password BOOLEAN NOT NULL DEFAULT FALSE;

CREATE TABLE IF NOT EXISTS tenant_invitations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    email VARCHAR(255) NOT NULL,
    first_name VARCHAR(100) NOT NULL DEFAULT '',
    last_name VARCHAR(100) NOT NULL DEFAULT '',
    roles TEXT[] NOT NULL DEFAULT ARRAY['VIEWER']::TEXT[],
    allowed_layers TEXT[] NOT NULL DEFAULT ARRAY['LAYER_1']::TEXT[],
    mfa_required BOOLEAN NOT NULL DEFAULT FALSE,
    token_hash VARCHAR(128) NOT NULL UNIQUE,
    password_mode VARCHAR(32) NOT NULL DEFAULT 'SELF_SERVE' CHECK (password_mode IN ('SELF_SERVE', 'ADMIN_INITIAL')),
    initial_password_hash TEXT,
    must_change_password BOOLEAN NOT NULL DEFAULT FALSE,
    status VARCHAR(24) NOT NULL DEFAULT 'PENDING' CHECK (status IN ('PENDING', 'ACCEPTED', 'REVOKED', 'EXPIRED')),
    expires_at TIMESTAMPTZ NOT NULL,
    invited_by VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    accepted_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_tenant_invitations_tenant_email ON tenant_invitations(tenant_id, LOWER(email));
CREATE INDEX IF NOT EXISTS idx_tenant_invitations_token_hash ON tenant_invitations(token_hash);

CREATE TABLE IF NOT EXISTS tenant_smtp_settings (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    smtp_host VARCHAR(255) NOT NULL DEFAULT '',
    smtp_port INT NOT NULL DEFAULT 587 CHECK (smtp_port BETWEEN 1 AND 65535),
    smtp_username VARCHAR(255) NOT NULL DEFAULT '',
    smtp_password_enc TEXT NOT NULL DEFAULT '',
    from_email VARCHAR(255) NOT NULL DEFAULT '',
    from_name VARCHAR(120) NOT NULL DEFAULT 'AgentoNex',
    use_tls BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE tenant_invitations ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_invitations FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_smtp_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_smtp_settings FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_invitations_rls ON tenant_invitations;
CREATE POLICY tenant_invitations_rls ON tenant_invitations
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

DROP POLICY IF EXISTS tenant_smtp_settings_rls ON tenant_smtp_settings;
CREATE POLICY tenant_smtp_settings_rls ON tenant_smtp_settings
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenant_invitations,
    tenant_smtp_settings
TO agx_app_user;
