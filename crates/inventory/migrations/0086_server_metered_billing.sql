CREATE TABLE server_metered_billing (
    server_id TEXT PRIMARY KEY NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
    currency TEXT NOT NULL CHECK (
        length(CAST(currency AS BLOB)) = 3 AND currency GLOB '[A-Z][A-Z][A-Z]'
    ),
    monthly_estimate_micros INTEGER NOT NULL CHECK (
        typeof(monthly_estimate_micros) = 'integer' AND monthly_estimate_micros > 0
    ),
    hourly_rate_micros INTEGER,
    cadence TEXT NOT NULL CHECK (
        (cadence = 'hourly' AND typeof(hourly_rate_micros) = 'integer' AND hourly_rate_micros > 0)
        OR (cadence = 'ten-minutes' AND hourly_rate_micros IS NULL)
    )
);
