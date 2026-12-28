# Contract: traffic rollups and retention

## Intent and invariants

- At daemon start the retention task rolls up every UTC day still represented
  in raw VPN ticks (`catch_up_vpn_daily_rollups`), completing partial and
  missing daily rollups after multi-day downtime. Seek backwards through the
  timestamp index, starting at the latest raw timestamp. Commit each UTC day
  separately and yield outside the transaction for up to 100 ms so writers
  retrying a busy database have time to acquire it. A failure leaves
  completed days and their audits intact. Retry checks all days, including gaps.
  The hourly purge then rolls up only the days it is about to delete, so it
  never re-aggregates the whole retained history under the write lock.
- Rollup and raw deletion share one `BEGIN IMMEDIATE` transaction. A failed
  rollup leaves raw history intact. Raw retention removes only complete UTC
  days before midnight of the cutoff date; it never truncates a retained day.
  Previously stored totals never shrink if legacy retention trimmed their day.
  `purge_vpn_stats_older_than(0)` therefore keeps today's ticks.
- Preserve a measured zero independently of the daily flow peak. A raw tick
  with zero bytes in both directions and no active connections records a
  measured zero. A positive connection count alone supplies only flow evidence.
- Session retention uses `last_seen`, not `started_at`. Sessions observed within
  the poller's 15-minute continuity gap survive even a zero-day cleanup.
- Last activity survives deletion of subscription logs, active VPN ticks and
  sessions. Zero-byte, zero-connection ticks and unattributed traffic do not
  count. A persisted timestamp never moves backwards.

## Interface and data contract

- Existing method signatures remain unchanged. `u32::MAX` selects all retained
  history for `recent_vpn_stats_for_user`, `recent_vpn_stats_fleet`,
  `top_users_by_traffic`, `top_users_by_traffic_for_server` and
  `top_users_by_daily_traffic`. Bounded calls keep their rolling hour or
  calendar day definitions. Rankings and the user Traffic tab merge the same
  raw ticks and retained daily remainders for a given period and server.
- Calendar rankings start at midnight UTC on the first included date. Rolling
  rankings exclude the cutoff instant and use raw ticks on the partial first
  day. Both end at the current instant and exclude flow-only days. Today's
  rollup can contribute if it was recorded by now and contains no future
  ticks. If either check fails, only valid raw ticks count for that account
  and server today. Merging new evidence, including just a measured zero,
  keeps the later `last_rolled_up_at` so today's future totals cannot
  become eligible through catch-up.
- For each eligible day, the user's history includes the full daily totals
  when no ticks remain. Partially retained days supply only the positive
  difference between daily and raw bytes for each direction. Fleet charts
  use indefinitely retained hourly totals. The UI's
  `all` window expands its monthly buckets to include the oldest retained record.
- Migration 0088 adds `vpn_user_daily.has_zero_byte_sample`, initially false.
  Catch-up and pre-purge rollups set it when a measured zero is observed and
  never clear it. Legacy days with zero bytes and a zero peak already prove
  a measured zero. With a positive peak and no other evidence, leave the
  measurement unknown. No migration rewrites existing totals or peaks.
- User history restores only missing evidence at UTC midnight. Emit the
  positive byte remainder or missing peak once, plus a zero-byte,
  zero-connection row if a recorded zero is absent from the surviving ticks.
  Daily history preserves the fact of a zero. Its original time and the
  number of zero samples are unknown after raw cleanup.
- Migration 0062 adds global range indexes for the five cleanup predicates not
  covered by existing server/user-leading indexes: node health `ts`, quality
  samples `ts`, destination `date`, source-IP `date`, session `last_seen`.
- Migration 0063 adds `users.last_activity_at`, backfills retained activity and
  preserves exact timestamps before source-row deletion. Legacy daily-only
  activity is known to UTC-day precision and uses midnight of that day.
  Actual timestamp advances, changed rollups and nonempty VPN/session purges
  are audited; repeating a no-op does not create audit rows.
- These changes cannot recover raw history already lost before the fix.

## Verification checklist

- Multi-day downtime repairs both partial and absent daily totals before purge;
  repeated cleanup and rerolling a purged day preserve totals.
- Injected rollup failure retains raw rows and leaves audit unchanged.
- All-history user/fleet reads include old rollups; raw/daily overlap is counted
  once and bounded reads remain bounded. Charts include their oldest bucket.
- Check a mixed zero and flow day, a flow-only day, a measured zero without
  flows, partial raw retention and legacy rows before and after purge.
  Repeating a rollup must keep the evidence and produce no extra audit rows.
- Long-running active sessions survive cleanup and keep their identity.
- Last activity survives independent source purges; quiet/fresh users stay unused,
  and older deletions neither regress timestamps nor add no-op audit rows.
- `EXPLAIN QUERY PLAN` searches retention indexes for each telemetry cleanup.
