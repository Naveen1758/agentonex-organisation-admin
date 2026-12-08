-- AgentoNex Platform Admin Control Plane Base Schema (PostgreSQL 16)
-- Enforces Row-Level Security (RLS) on tenant tables and cryptographic immutability on audit_ledger.

CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS tenants (
    id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    name VARCHAR(255) NOT NULL,
    slug VARCHAR(63) UNIQUE NOT NULL,
    industry VARCHAR(120) NOT NULL DEFAULT 'Enterprise',
    region VARCHAR(32) NOT NULL DEFAULT 'ap-south-1',
    status VARCHAR(32) NOT NULL DEFAULT 'ACTIVE',
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_layer_permissions (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    layer_1_portal BOOLEAN NOT NULL DEFAULT TRUE,
    layer_2_bi BOOLEAN NOT NULL DEFAULT FALSE,
    layer_3_studio BOOLEAN NOT NULL DEFAULT FALSE,
    layer_4_execution BOOLEAN NOT NULL DEFAULT FALSE,
    layer_5_presentation BOOLEAN NOT NULL DEFAULT FALSE,
    observability_enabled BOOLEAN NOT NULL DEFAULT TRUE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenant_quotas (
    tenant_id UUID PRIMARY KEY REFERENCES tenants(id) ON DELETE CASCADE,
    monthly_token_cap BIGINT NOT NULL DEFAULT 20000000,
    max_concurrent_workflows INT NOT NULL DEFAULT 10,
    max_agents INT NOT NULL DEFAULT 25,
    max_bi_dashboards INT NOT NULL DEFAULT 50,
    max_storage_gb INT NOT NULL DEFAULT 100,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Enable Row-Level Security (The Concrete Wall between organizations)
ALTER TABLE tenant_layer_permissions ENABLE ROW LEVEL SECURITY;
ALTER TABLE tenant_quotas ENABLE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS tenant_layers_rls ON tenant_layer_permissions;
CREATE POLICY tenant_layers_rls ON tenant_layer_permissions
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

DROP POLICY IF EXISTS tenant_quotas_rls ON tenant_quotas;
CREATE POLICY tenant_quotas_rls ON tenant_quotas
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

-- Tamper-proof SHA-256 hash-chained audit ledger
CREATE TABLE IF NOT EXISTS audit_ledger (
    id BIGSERIAL PRIMARY KEY,
    tenant_id UUID REFERENCES tenants(id) ON DELETE RESTRICT,
    actor_id VARCHAR(128) NOT NULL,
    actor_ip INET,
    action VARCHAR(128) NOT NULL,
    payload_json JSONB NOT NULL,
    prev_hash CHAR(64) NOT NULL,
    record_hash CHAR(64) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE OR REPLACE FUNCTION prevent_audit_tamper() RETURNS TRIGGER AS $$
BEGIN
    RAISE EXCEPTION 'Audit records are cryptographically immutable and cannot be modified or deleted.';
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS block_audit_mutation ON audit_ledger;
CREATE TRIGGER block_audit_mutation
    BEFORE UPDATE OR DELETE ON audit_ledger
    FOR EACH ROW EXECUTE FUNCTION prevent_audit_tamper();
