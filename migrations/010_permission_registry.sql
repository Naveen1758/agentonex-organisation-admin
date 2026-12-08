-- Phase 2 (RBAC): Dynamic permission registry.
-- Each subdomain service registers a permission manifest (features -> subfeatures -> actions, resource types).
-- The Role Builder renders only registered manifests. Global (not tenant-owned): any authenticated role may read,
-- only the registration path (connection role SUPER_ADMIN) may write.
-- Rollback: DROP TABLE IF EXISTS permission_registry_manifests;

CREATE TABLE IF NOT EXISTS permission_registry_manifests (
    subdomain_code VARCHAR(64) PRIMARY KEY,
    layer_code VARCHAR(32) NOT NULL,
    service VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    checksum CHAR(64) NOT NULL,
    manifest JSONB NOT NULL,
    registered_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_permission_registry_layer ON permission_registry_manifests(layer_code);

ALTER TABLE permission_registry_manifests ENABLE ROW LEVEL SECURITY;
ALTER TABLE permission_registry_manifests FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS permission_registry_read ON permission_registry_manifests;
CREATE POLICY permission_registry_read ON permission_registry_manifests
    FOR SELECT USING (true);

DROP POLICY IF EXISTS permission_registry_write ON permission_registry_manifests;
CREATE POLICY permission_registry_write ON permission_registry_manifests
    FOR ALL
    USING (current_setting('app.current_role', true) = 'SUPER_ADMIN')
    WITH CHECK (current_setting('app.current_role', true) = 'SUPER_ADMIN');

GRANT SELECT, INSERT, UPDATE ON permission_registry_manifests TO agx_app_user;
