-- Phase 8 Schema: Global Platform Integrations Hub (AI, SMTP, Identity, Observability, Storage, Webhooks)

CREATE TABLE IF NOT EXISTS global_integrations (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    category VARCHAR(32) NOT NULL CHECK (
        category IN ('AI', 'SMTP', 'IDENTITY', 'OBSERVABILITY', 'STORAGE', 'WEBHOOK')
    ),
    provider_key VARCHAR(64) NOT NULL,
    display_name VARCHAR(120) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    is_default BOOLEAN NOT NULL DEFAULT FALSE,
    config_json JSONB NOT NULL DEFAULT '{}'::jsonb,
    secrets_enc TEXT NOT NULL DEFAULT '',
    last_test_status VARCHAR(24) NOT NULL DEFAULT 'UNTESTED' CHECK (
        last_test_status IN ('UNTESTED', 'OK', 'FAILED')
    ),
    last_tested_at TIMESTAMPTZ,
    last_test_message TEXT NOT NULL DEFAULT '',
    updated_by VARCHAR(128) NOT NULL DEFAULT '',
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (category, provider_key)
);

CREATE INDEX IF NOT EXISTS idx_global_integrations_category ON global_integrations(category);

ALTER TABLE global_integrations ENABLE ROW LEVEL SECURITY;
ALTER TABLE global_integrations FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS global_integrations_rls ON global_integrations;
CREATE POLICY global_integrations_rls ON global_integrations
    USING (
        current_setting('app.current_role', true) IN ('SUPER_ADMIN', 'TENANT_ADMIN')
    )
    WITH CHECK (
        current_setting('app.current_role', true) IN ('SUPER_ADMIN', 'TENANT_ADMIN')
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON global_integrations TO agx_app_user;
