# Live connection telemetry

## Intent and invariants

The admin interface reports observed flows from the primary sing-box Clash API.
Counts measure flows per node. Traffic counters, WireGuard peers, other kernels,
and the second endpoint of a chain are distinct observations. Subscription
output, billing, and node configuration retain their existing contracts.

## Observation contract

- One observation per source per node at a time. Poll immediately on startup and
  bound concurrency. Failed or slow nodes must not hold up later rounds for
  healthy nodes. A valid Clash response includes the connections array. An
  empty array measures zero. Invalid or missing responses are collection errors.
- Clash and sing-box Stats have independent outcomes. A helper or byte-storage
  failure must not discard a successful Clash snapshot or its live count.
  Cumulative accounting continues during Clash errors. Each source uses the
  actual configured interval. Successes expire after two intervals.
- Fleet summary and traffic views show measured flow counts with fresh-node
  coverage among eligible nodes and a count outside Clash coverage. No fresh snapshots display “no data”. Per-node details distinguish
  not configured, waiting, stale and failed observations. Label the primary
  sing-box scope, including nodes whose other VPN traffic is outside it.
- Users list, user detail and server grants confirm presence only from a
  matching username on a fresh Clash flow. Blank and unknown usernames remain
  unattributed. A source-IP correlation can describe a subscription request.
  It cannot confirm presence or assign all flows from a shared IP to one user.
- An attribution warning requires at least 15 minutes of continuous fresh
  Clash samples with at least five observed flows and no known usernames.
  Gaps and failed reads reset the streak and keep existing warnings open.
  A fresh positive attribution sample after the warning resolves it. An
  ineligible node's warning closes when the collector no longer applies.
  Subscription activity alerts report the limitation of per-user byte coverage.

## Verification

- Empty cache, explicit zero, mixed source coverage and stale or failed samples.
- Independent Clash/Stats failure paths, overlap protection and slow-node
  isolation. Verify an empty array and reject malformed responses.
- Named and unattributed flows sharing an IP, and missing user observations.
- One sample, an uninterrupted stall, a gap, unrelated bytes, and fresh
  reattribution. Keep byte accounting and subscription compatibility checks green.
