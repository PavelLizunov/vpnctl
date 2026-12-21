# Client VPN status in the fleet view

## Intent and invariants

Answer whether VPN data crossed the tested client route. Keep TCP port
reachability, node health, UDP results, and dated operator reports separate.
One observation cannot identify the cause of an outage, establish availability
for other networks, or prove that every protocol works. These labels do not
change subscriptions, alert policy, suppression, or replacement criteria.

## Interface and data

- Use the latest assurance observation per enabled protocol and server. Only a
  fresh client-route verified transfer counts as success. A verified TCP
  connection, other vantage, missing template, stale/future result, or
  unavailable control cannot confirm transfer.
- Put a failed client-route test first even when TCP succeeds. Scope each
  verdict to the protocols tested. Show coverage, time and unknowns, plus the
  separate port result, on the dashboard, server list and status tab.
- Label SSH and sing-box separately. Exclude unknown, future and older than
  20-minute service observations from the current running count. Link the
  monitoring page to the dashboard's VPN results.
- Count each server once per check category. Keep manual reports with their
  original timestamps and expiry. There is no new data store or public API.

## Verification

Cover TCP success with failed VPN, partial and missing results, neutral control
errors, timestamp boundaries, disabled protocols, UDP-only nodes, translations
and dashboard ordering. Compare live labels with a client transfer and a failed
transfer. Rollback restores the prior admin build and preserves observations.
