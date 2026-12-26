-- Opt in only after a local restore drill. The last settings audit id is
-- also the generation for forms, scheduled backups and competing writers.
CREATE TABLE history_retention (
    id              INTEGER PRIMARY KEY CHECK (id = 1),
    inventory_id    BLOB NOT NULL CHECK (length(inventory_id) = 16),
    enabled         INTEGER NOT NULL DEFAULT 0 CHECK (enabled IN (0, 1)),
    revision        INTEGER NOT NULL DEFAULT 0 CHECK (revision >= 0),
    last_batch_hour INTEGER,
    last_backup_id  INTEGER NOT NULL DEFAULT 0,
    CHECK (enabled = 0 OR revision > 0)
);
INSERT INTO history_retention (id, inventory_id) VALUES (1, randomblob(16));

-- Keep a single status for the last completed cycle on an account. It
-- cannot be used by Telegram and no longer contains the original link.
ALTER TABLE suflyor_p100_requests ADD COLUMN history_retired INTEGER NOT NULL DEFAULT 0
    CHECK (history_retired = 0 OR (history_retired = 1 AND state <> 'pending'
        AND telegram_chat_id IS NULL AND telegram_user_id IS NULL AND decided_by IS NULL));

CREATE INDEX idx_history_evidence ON audit_log(target, action, id);
CREATE INDEX idx_history_manual ON audit_log(id) WHERE action = 'backup.self_test';
CREATE INDEX idx_history_scheduled ON audit_log(id) WHERE action = 'backup.snapshot';
CREATE INDEX idx_history_requests ON suflyor_p100_requests(updated_at)
    WHERE state IN ('approved', 'denied');
CREATE INDEX idx_history_updates ON suflyor_p100_telegram_updates(received_at);

-- Retire the association and receipt timestamp without forgetting exactly
-- which update ids were seen. Telegram can deliver out of order and can
-- restart numbering after inactivity, so a single high-water mark is unsafe.
-- Each signed 64-bit word represents 64 ids, including gaps.
CREATE TABLE suflyor_p100_replay (
    bucket INTEGER PRIMARY KEY,
    seen   INTEGER NOT NULL
);
CREATE TRIGGER suflyor_p100_remember_update
AFTER DELETE ON suflyor_p100_telegram_updates
BEGIN
    INSERT INTO suflyor_p100_replay (bucket, seen)
        VALUES (OLD.update_id >> 6, 1 << (OLD.update_id & 63))
        ON CONFLICT(bucket) DO UPDATE SET seen = seen | excluded.seen;
    SELECT RAISE(ABORT, 'missing Telegram replay protection')
    WHERE NOT EXISTS (
        SELECT 1 FROM suflyor_p100_replay
        WHERE bucket = OLD.update_id >> 6 AND seen & (1 << (OLD.update_id & 63)) <> 0
    );
END;
CREATE TRIGGER suflyor_p100_reject_replay
BEFORE INSERT ON suflyor_p100_telegram_updates
WHEN EXISTS (
    SELECT 1 FROM suflyor_p100_replay
    WHERE bucket = NEW.update_id >> 6 AND seen & (1 << (NEW.update_id & 63)) <> 0
)
BEGIN
    SELECT RAISE(IGNORE);
END;
