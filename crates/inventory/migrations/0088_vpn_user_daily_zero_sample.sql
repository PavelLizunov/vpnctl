-- A daily peak alone cannot tell whether a separate zero-byte tick occurred.
-- Catch-up and pre-purge rollups can prove it from any surviving raw ticks.
ALTER TABLE vpn_user_daily
    ADD COLUMN has_zero_byte_sample INTEGER NOT NULL DEFAULT 0
    CHECK (has_zero_byte_sample IN (0, 1));
