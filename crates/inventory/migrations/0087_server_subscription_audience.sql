CREATE TABLE server_subscription_audience (
    server_id TEXT PRIMARY KEY NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    user_id TEXT REFERENCES users(id) ON DELETE SET NULL
);

CREATE INDEX idx_server_subscription_audience_user_id ON server_subscription_audience(user_id);
