CREATE TABLE serverscamp_auto_policies (
    server_id TEXT PRIMARY KEY NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    data TEXT,
    last_started_at INTEGER
);

CREATE TABLE serverscamp_auto_starts (
    server_id TEXT NOT NULL REFERENCES serverscamp_auto_policies(server_id) ON DELETE CASCADE,
    started_at INTEGER NOT NULL,
    PRIMARY KEY (server_id, started_at)
);

-- Each automatic start has its own warning, even if earlier starts are unacknowledged.
DROP INDEX idx_admin_alerts_unique_unacked;
CREATE UNIQUE INDEX idx_admin_alerts_unique_unacked
    ON admin_alerts(kind, COALESCE(server_id, '__GLOBAL__'))
    WHERE acked_at IS NULL AND kind <> 'server.serverscamp.auto_started';
