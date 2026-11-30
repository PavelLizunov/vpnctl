-- Stable, inference-only P100 access tokens. One token per user; the plaintext
-- value is retained so a client restart does not require re-issuing access.
-- The hash is the lookup key, the token itself is only returned by connect.
CREATE TABLE p100_tokens (
    user_id     TEXT PRIMARY KEY NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT NOT NULL UNIQUE CHECK (length(token_hash) = 64),
    token       TEXT NOT NULL UNIQUE CHECK (length(token) = 51),
    created_at  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%fZ', 'now'))
);
