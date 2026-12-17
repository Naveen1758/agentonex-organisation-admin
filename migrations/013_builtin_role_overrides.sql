-- Per-organisation edits of the built-in roles. A row whose name is a built-in role name replaces that role's
-- permissions and layers for this organisation only; is_hidden removes the role from the organisation's list.
ALTER TABLE tenant_custom_roles ADD COLUMN IF NOT EXISTS is_override BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE tenant_custom_roles ADD COLUMN IF NOT EXISTS is_hidden BOOLEAN NOT NULL DEFAULT FALSE;
