CREATE TABLE serverscamp_replacements (
    server_id TEXT PRIMARY KEY NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    data TEXT NOT NULL,
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    held INTEGER NOT NULL CHECK (held IN (0, 1) AND held <= active),
    provider_vps_id TEXT
);

CREATE UNIQUE INDEX serverscamp_one_active_replacement
    ON serverscamp_replacements (active) WHERE active = 1;
