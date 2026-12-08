-- Phase 2 Schema: Organisation Security Settings & Usage/Cost Metering (RLS-locked to tenant_id)

CREATE TABLE IF NOT EXISTS tenant_security_settings (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    enforce_totp_mfa BOOLEAN NOT NULL DEFAULT TRUE,
    session_timeout_minutes INT NOT NULL DEFAULT 60 CHECK (session_timeout_minutes BETWEEN 15 AND 1440),
    auth_mode VARCHAR(32) NOT NULL DEFAULT 'OIDC_TOTP' CHECK (auth_mode IN ('OIDC_TOTP', 'ENTERPRISE_SAML')),
    saml_idp_entity_id VARCHAR(512),
    saml_sso_url VARCHAR(512),
    allowed_email_domains TEXT[] NOT NULL DEFAULT '{}'::TEXT[],
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_usage_snapshots (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    period_month VARCHAR(7) NOT NULL,
    layer_code VARCHAR(32) NOT NULL,
    active_users INT NOT NULL DEFAULT 0,
    active_agents INT NOT NULL DEFAULT 0,
    active_bi_dashboards INT NOT NULL DEFAULT 0,
    workflow_runs INT NOT NULL DEFAULT 0,
    tokens_consumed BIGINT NOT NULL DEFAULT 0,
    storage_used_gb NUMERIC(10, 2) NOT NULL DEFAULT 0,
    llm_cost_usd NUMERIC(12, 4) NOT NULL DEFAULT 0,
    infra_cost_usd NUMERIC(12, 4) NOT NULL DEFAULT 0,
    integration_cost_usd NUMERIC(12, 4) NOT NULL DEFAULT 0,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, period_month, layer_code)
);

CREATE INDEX IF NOT EXISTS idx_tenant_usage_period ON tenant_usage_snapshots(tenant_id, period_month);

ALTER TABLE tenant_security_settings ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_security_settings FORCE ROW LEVEL SECURITY;

ALTER TABLE tenant_usage_snapshots ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_usage_snapshots FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_security_settings_rls ON tenant_security_settings;
CREATE POLICY tenant_security_settings_rls ON tenant_security_settings
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

DROP POLICY IF EXISTS tenant_usage_snapshots_rls ON tenant_usage_snapshots;
CREATE POLICY tenant_usage_snapshots_rls ON tenant_usage_snapshots
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON
    tenant_security_settings,
    tenant_usage_snapshots
TO agx_app_user;
