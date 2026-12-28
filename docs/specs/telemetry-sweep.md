# One read-only telemetry sweep per sing-box node

## Intent and invariants

Reduce the controller CPU spent starting multiple SSH clients for the same
observation. Keep a fresh authenticated connection per sweep, strict endpoint
verification, independent access probes, the existing schedule and node claim.
No changes to node configuration, credentials, traffic counters or schema.

## Interface and failure handling

- With the normal 30 s transport budget run the existing Clash, cumulative
  Stats and (only on Mobile) status commands concurrently in one SSH command.
  Use isolated Python 3 on the node. Do not store or log measurement payloads.
  Keep the helper's before/after generation check and the individual parsers.
  Subtract the wait for other readers from Clash and Stats freshness, using
  monotonic elapsed time on the node without trusting its wall clock.
- Bound each output and stop late children. A failed, invalid or timed-out
  source cannot manufacture a zero, advance its baseline or erase another
  source's success. Recheck the endpoint before each independent write.
- Keep independent reads for shorter budgets, an explicit unsupported runtime
  before collection or a source too large for the shared frame. Never replay
  ambiguous transport errors or broken frames. No SSH session reuse.
- Keep one immutable copy of the observed flow list for caching and attribution.
  A stale observation cannot overwrite a newer one.

## Verification

Exercise ordinary and Mobile command selection, partial failures, non-UTF-8,
slow and oversized sources, generation changes and malformed transport frames.
Check real collection with local fixtures only, and compare process counts,
controller CPU, collection errors and panel/API behavior before and after.
