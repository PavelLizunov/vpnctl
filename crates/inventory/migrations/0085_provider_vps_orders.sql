CREATE TABLE provider_vps_orders (
    id TEXT PRIMARY KEY NOT NULL,
    provider TEXT NOT NULL CHECK (provider IN ('clouding', 'serverspace')),
    account TEXT NOT NULL CHECK (length(trim(account)) > 0),
    data TEXT NOT NULL CHECK (json_valid(data)),
    active INTEGER NOT NULL CHECK (active IN (0, 1)),
    server_id TEXT UNIQUE REFERENCES servers(id) ON DELETE SET NULL,
    provider_vps_id TEXT CHECK (length(trim(provider_vps_id)) > 0),
    CHECK (server_id IS NULL OR provider_vps_id IS NOT NULL),
    UNIQUE (provider, account, provider_vps_id)
);

CREATE UNIQUE INDEX provider_vps_one_active_order_per_account
    ON provider_vps_orders (provider, account) WHERE active = 1;

-- Clouding identifies the account by its credential, which can rotate.
CREATE UNIQUE INDEX provider_vps_one_active_clouding_order
    ON provider_vps_orders (provider) WHERE active = 1 AND provider = 'clouding';
