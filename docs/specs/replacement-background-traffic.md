# Low traffic during automatic VPS replacement

## Intent and invariants

An operator can opt one ServersCamp or Serverspace node into a 256 KiB
allowance. This permits brief, unattributed activity during a confirmed
outage. Short user sessions may also fit the allowance. Any observed live
connection blocks the start. Existing policies and jobs default to zero
traffic. Clouding and manual replacements keep their existing rules.

## Interface and data contract

- On the replacement page, change only the traffic rule of an enabled,
  idle policy. Compare the submitted revision and the stored policy, audit
  the change, rotate its revision and collect three fresh checks. Preserve
  provider, route, price, mode, cooldown and rolling limits.
- For opted-in nodes, sum all upload and download deltas across all accounts
  and unattributed rows in the closed six-minute window. Include outstanding
  counter remainders once. Saturate on overflow. Allow at most 262144 bytes
  and zero active connections in every sample. Read one database snapshot.
- Require a cumulative baseline at most 90 seconds old and connection samples
  (server-wide zero-byte rows) at most 90 seconds apart, including each edge.
  These nodes poll once per minute. Missing, invalid or stale data blocks
  replacement. Keep the existing strict mode for other sampling intervals.
- Require the same client route and all SSH and VPN TCP timeouts on three
  consecutive rounds. Check traffic before enqueue and around the final
  outage check before a parallel order or one-slot removal. A queued allowance
  needs the same approved policy revision. Reconcile existing paid intents
  as before. Report the measured bytes and limit in the start alert.

## Verification

Exercise 0, 6 KiB, 256 KiB, one extra byte, saturation, split counters,
connection-only activity, stale or gapped samples and other servers. Check
stale forms, active jobs, old policies, disabled approval, restart and alerts.
Verify both selected nodes in Admin without ordering a VPS. To revert, select
zero traffic on each replacement page before rolling back the daemon.
