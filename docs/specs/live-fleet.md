# Live VPN fleet in the admin dashboard

## Intent and invariants
Show an operator which nodes carry traffic and where actual end-to-end checks
succeed. Read existing observations only. No new probes, client telemetry,
subscription changes, request-time SSH, public API or per-user data in HTML.
A TCP handshake, traffic on a node and management access never imply a
successful client transfer. A management jump is not a client hop.

## Interface and data
The authenticated dashboard refreshes its fleet fragment once a minute while
visible. Keep the last snapshot on failure and clearly mark it stale. Rank
nodes by fresh connection count. Show provider, node, connections, distinct
non-service accounts with traffic over 15 minutes, raw VPN bytes over 15
minutes and 24 hours. Count a given account only once across nodes in the
summary. Count both directions and both legs of a relay, exclude known test
accounts. Indicate missing samples and incomplete totals. Distinguish direct
and configured client paths, label intermediate nodes and unavailable checks.
Only current, matching end-to-end evidence can confirm a route.

## Verification
- Check empty, partial, stale, failed and successful collections, equal
  timestamps, multiple nodes per account, excluded probes and idle nodes.
- Check authenticated access, provider escaping, direct vs chained routes,
  failed control, unknown evidence, refresh failure and recovery.
- Review narrow and wide layouts, both locales, focus and hidden-tab behavior.
- Rollback restores the previous dashboard binary and assets. No migration.

## Mobile ingress evidence

See [Mobile selection](mobile-selection.md) for cross-entrance ownership and
[Mobile egress distribution](mobile-egress-distribution.md) for the report.

Only for display callsigns ending in " Mobile", the existing scheduled poller
may also read the monitor's bounded status.json via the same pinned transport.
No remote read on dashboard refresh. Cache only the checked time, active exit
label (if verified) and verified route labels, guarded by current endpoint.
Do not infer a fixed exit from the name, publish raw monitor fields or
conflate the ingress-to-exit test with a full client test. Match only unique
current callsigns. Treat failed, stale, future or missing reports as unknown.

Internal inventory contract: SqliteInventory::fleet_vpn_activity(now: DateTime<Utc>)
returns FleetVpnActivity with nodes keyed by ServerId (accounts_15m, bytes_15m,
bytes_24h, last_sample), and a distinct accounts_15m fleet total. Use (start,
now] windows. Include only current vpn-exit servers. Include unattributed bytes
once. Only positive attributed bytes from non-test users count for accounts.
