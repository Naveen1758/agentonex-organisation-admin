-- Migration 006: Default 6-Digit TOTP MFA to OFF (toggleable ON by Organisation Admin) and store optional TOTP enrollment

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM information_schema.columns
        WHERE table_name = 'tenant_users' AND column_name = 'totp_secret'
    ) THEN
        ALTER TABLE tenant_security_settings
            ALTER COLUMN enforce_totp_mfa SET DEFAULT FALSE;

        UPDATE tenant_security_settings
            SET enforce_totp_mfa = FALSE;

        ALTER TABLE tenant_users
            ALTER COLUMN mfa_required SET DEFAULT FALSE,
            ADD COLUMN totp_secret VARCHAR(64),
            ADD COLUMN totp_enrolled BOOLEAN NOT NULL DEFAULT FALSE;

        UPDATE tenant_users
            SET mfa_required = FALSE
            WHERE totp_enrolled = FALSE;
    END IF;
END
$$;

CREATE TABLE IF NOT EXISTS org_mfa_enrollments (
    tenant_id UUID NOT NULL REFERENCES tenants(id) ON DELETE CASCADE,
    actor_id VARCHAR(128) NOT NULL,
    totp_secret VARCHAR(64) NOT NULL,
    enrolled BOOLEAN NOT NULL DEFAULT FALSE,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (tenant_id, actor_id)
);

ALTER TABLE org_mfa_enrollments ENABLE ROW LEVEL SECURITY;
ALTER TABLE org_mfa_enrollments FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS org_mfa_enrollments_rls ON org_mfa_enrollments;
CREATE POLICY org_mfa_enrollments_rls ON org_mfa_enrollments
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    )
    WITH CHECK (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR tenant_id = NULLIF(current_setting('app.current_tenant', true), '')::uuid
    );

GRANT SELECT, INSERT, UPDATE, DELETE ON org_mfa_enrollments TO agx_app_user;
