-- One measured storage figure per day for each organisation (and 'HOST' for the server disk), for 14-day forecasts.

CREATE TABLE IF NOT EXISTS platform_storage_daily (
    scope VARCHAR(64) NOT NULL,
    day DATE NOT NULL,
    used_bytes BIGINT NOT NULL,
    PRIMARY KEY (scope, day)
);

ALTER TABLE platform_storage_daily ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_storage_daily FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS platform_storage_daily_rls ON platform_storage_daily;
CREATE POLICY platform_storage_daily_rls ON platform_storage_daily
    USING (
        current_setting('app.current_role', true) = 'SUPER_ADMIN'
        OR scope = current_setting('app.current_tenant', true)
    )
    WITH CHECK (current_setting('app.current_role', true) = 'SUPER_ADMIN');

GRANT SELECT, INSERT, UPDATE, DELETE ON platform_storage_daily TO agx_app_user;
