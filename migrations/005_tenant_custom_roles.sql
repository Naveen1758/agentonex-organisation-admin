-- Phase 6: Tenant Custom Roles (Studio-style permission builder) with strict RLS & anti-escalation guards

CREATE TABLE IF NOT EXISTS tenant_custom_roles (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    name VARCHAR(64) NOT NULL CHECK (
        length(trim(name)) >= 2
        AND upper(trim(name)) NOT IN ('SUPER_ADMIN', 'SUPPORT_AUDITOR')
    ),
    description TEXT NOT NULL DEFAULT '',
    permissions TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    allowed_layers TEXT[] NOT NULL DEFAULT ARRAY['LAYER_1']::TEXT[],
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (tenant_id, name)
);

CREATE INDEX IF NOT EXISTS idx_tenant_custom_roles_tenant_id ON tenant_custom_roles(tenant_id);

ALTER TABLE tenant_custom_roles ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_custom_roles FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_custom_roles_rls ON tenant_custom_roles;
CREATE POLICY tenant_custom_roles_rls ON tenant_custom_roles
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON tenant_custom_roles TO agx_app_user;

-- Widen user_role_assignments to permit tenant custom roles while strictly blocking platform privilege escalation
ALTER TABLE user_role_assignments DROP CONSTRAINT IF EXISTS user_role_assignments_role_name_check;
ALTER TABLE user_role_assignments ADD CONSTRAINT user_role_assignments_role_name_check
    CHECK (
        upper(trim(role_name)) NOT IN ('SUPER_ADMIN', 'SUPPORT_AUDITOR')
        AND length(trim(role_name)) >= 2
    );
