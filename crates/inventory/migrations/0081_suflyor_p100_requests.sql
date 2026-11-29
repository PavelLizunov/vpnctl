-- Server-side approval requests for Suflyor's P100 compute access.
--
-- One row per approval cycle. A pending row is unique per account; once a
-- request is approved, denied or expired, an explicit new app request creates
-- a fresh row with a fresh opaque token. Historical rows stay behind so an old
-- Telegram button always resolves against the request it was sent for.
--
-- The token is deliberately NOT a VPN credential: it only binds a Telegram
-- chat to this request. It is random, URL-safe, and never derived from the
-- subscription token or VPNRouter device id.
--
-- `telegram_chat_id` / `telegram_user_id` are written once, by the first
-- private-chat /start that consumes the link. A second Telegram account is
-- rejected. The owner decision is authenticated by the numeric Telegram id in
-- the signed Telegram update; this table only records the outcome.

CREATE TABLE suflyor_p100_requests (
    id                  TEXT PRIMARY KEY NOT NULL,
    account_id          TEXT NOT NULL
                            REFERENCES users(id) ON DELETE CASCADE,
    state               TEXT NOT NULL DEFAULT 'pending'
                            CHECK (state IN ('pending', 'approved', 'denied')),
    start_token         TEXT NOT NULL UNIQUE
                            CHECK (length(start_token) BETWEEN 16 AND 64),
    created_at          TEXT NOT NULL
                            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    updated_at          TEXT NOT NULL
                            DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    expires_at          TEXT NOT NULL,
    claimed_at          TEXT,
    telegram_chat_id    INTEGER,
    telegram_user_id    INTEGER,
    decided_at          TEXT,
    decided_by          INTEGER,
    -- Set whenever the row became denied because its link deadline passed,
    -- including a status read that expired it before the next app request.
    expired_at          TEXT,
    -- Serializes one flush_outbox across concurrent webhook handlers. A
    -- crashed flush releases the row after the lease expires.
    outbox_lease_until  TEXT
);

-- At most one active request per account. A final row never blocks the next
-- cycle.
CREATE UNIQUE INDEX idx_suflyor_p100_requests_pending
    ON suflyor_p100_requests(account_id)
    WHERE state = 'pending';

CREATE INDEX idx_suflyor_p100_requests_latest
    ON suflyor_p100_requests(account_id);

CREATE INDEX idx_suflyor_p100_requests_state
    ON suflyor_p100_requests(state, created_at);

-- Telegram retries a webhook when the first attempt did not receive a 2xx.
-- The update id is the idempotency key: state changes and the outgoing
-- messages are committed with it in one SQLite transaction.
CREATE TABLE suflyor_p100_telegram_updates (
    update_id     INTEGER PRIMARY KEY NOT NULL,
    request_id    TEXT,
    received_at   TEXT NOT NULL
                      DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);

CREATE INDEX idx_suflyor_p100_telegram_updates_request
    ON suflyor_p100_telegram_updates(request_id)
    WHERE request_id IS NOT NULL;

-- Durable outgoing Telegram messages. A webhook returns 503 until every
-- pending row is delivered, so Telegram's own update retry flushes the rest.
-- `UNIQUE(request_id, kind)` prevents a retried update from sending a second
-- owner notification or subscriber decision.
CREATE TABLE suflyor_p100_telegram_outbox (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    request_id      TEXT NOT NULL
                        REFERENCES suflyor_p100_requests(id) ON DELETE CASCADE,
    chat_id         INTEGER NOT NULL,
    kind            TEXT NOT NULL,
    payload         TEXT NOT NULL CHECK (length(payload) <= 8192),
    created_at      TEXT NOT NULL
                        DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now')),
    sent_at         TEXT,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_attempt_at TEXT,
    last_error      TEXT,
    -- A row is leased while one sender owns it, so two concurrent retries
    -- cannot send the same message before sent_at is written.
    lease_until     TEXT,
    UNIQUE (request_id, kind)
);

CREATE INDEX idx_suflyor_p100_telegram_outbox_pending
    ON suflyor_p100_telegram_outbox(request_id, id)
    WHERE sent_at IS NULL;
