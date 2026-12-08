-- Phase 7: Base role template tracking and per-layer resource-scoped access for custom roles

ALTER TABLE tenant_custom_roles
    ADD COLUMN IF NOT EXISTS base_role VARCHAR(64),
    ADD COLUMN IF NOT EXISTS resource_scopes JSONB NOT NULL DEFAULT '{}'::jsonb;
