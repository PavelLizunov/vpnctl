# Bounded writes for traffic counters

## Intent and invariants

Reduce SQLite work and time under the write lock when the poller receives
many user counters. Keep the schema, APIs, polling interval and traffic
accounting rules unchanged. A tick, its server and user baselines, raw rows,
and the hourly aggregate still commit or roll back together.

## Data contract

- Resolve known users and their prior totals in bounded groups inside the
  existing immediate transaction. Validate duplicates across the entire input,
  including unknown users. Ignore unknown totals before integer conversion.
- The first tick seeds the baselines. A later tick may omit writes of equal
  user totals but must still account for restarts, pending bytes, resets and
  fresh observations. A newly seen user starts with a baseline.
- Preserve input order, unassigned rows, counter bounds, connection peaks
  and the number of deltas returned. Use bound SQL parameters. Do not split
  the transaction or calculate hourly totals separately for each group.

## Verification

Exercise first observation, restarts, duplicate IDs across groups, unknown
users and sparse, empty and dense changes. Fail an insert late in a multi-group
tick, check that the earlier work disappears, then retry exactly once. Compare
the original and candidate binaries with identical synthetic observations and
verify totals, baselines and row order before comparing CPU time.
