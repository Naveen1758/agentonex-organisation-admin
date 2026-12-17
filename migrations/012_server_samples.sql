-- Server CPU / memory / disk percentages, sampled every few minutes and kept for 30 days (history graphs).
CREATE TABLE IF NOT EXISTS platform_server_samples (
    sampled_at TIMESTAMPTZ PRIMARY KEY DEFAULT NOW(),
    cpu REAL NOT NULL,
    memory REAL NOT NULL,
    disk REAL NOT NULL
);

ALTER TABLE platform_server_samples ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform_server_samples FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS platform_server_samples_rls ON platform_server_samples;
CREATE POLICY platform_server_samples_rls ON platform_server_samples
    USING (current_setting('app.current_role', true) = 'SUPER_ADMIN')
    WITH CHECK (current_setting('app.current_role', true) = 'SUPER_ADMIN');

GRANT SELECT, INSERT, DELETE ON platform_server_samples TO agx_app_user;
