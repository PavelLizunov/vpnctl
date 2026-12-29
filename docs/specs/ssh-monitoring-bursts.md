# SSH monitoring through a shared jump host

## Intent & invariants

Health, route, firewall and traffic pollers can all reach one SSH endpoint.
Avoid repeated unauthenticated key discovery while keeping independent SSH
authentication, strict host verification and the existing failure threshold.
Never infer VPN downtime or request a reboot from an SSH probe alone.

## Interface and data

- Pollers opt in with `SubprocessSshTransport::with_monitoring_cache()`.
  Only the verified public key is reused in-process for up to 15 minutes
  (128 entries). Direct probes and jump entry probes share an endpoint and
  pin. A target reached through a jump also includes the jump endpoint and pin.
  Concurrent misses share a result. A failed probe permits a fresh attempt.
  Deployment and provisioning retain operation-local caches.
- Offset periodic sweeps from traffic collection without changing their periods.
  Manual route checks start immediately. Keep `server.unreachable`, its existing
  recovery and delivery policy. Include the configured SSH hop in new warnings
  when applicable, without printing raw errors or claiming which hop failed.
- No schema, subscription, SSH policy or VPN route changes. Roll back by
  restoring the previous controller release.

## Verification

- Exercise concurrent first use, direct and jump reuse, pin and route changes,
  expiry, failure recovery and strict key verification.
- Check both locales, old payloads, escaped hop labels, recovery and panel counts.
- After release, compare SSH drops and automatic health samples for shared
  routes. Confirm VPN traffic separately.

## Graceful shutdown of read-only probes

- Background telemetry, node and access checks opt into
  `with_cancellable_monitoring()`. Dropping the waiting future cancels only
  its local SSH process group, including direct and jump discovery. Reap the
  child and join the pipe readers. A remote command may still finish. Keep
  ordinary SSH, password calls, uploads, deployments, firewall changes, the
  HA executor and HTTP log draining on their existing lifecycles.
- Standalone package reports also opt in. They refresh APT metadata and
  never install packages. Cancelling the local read does not imply the
  remote refresh stopped. The existing remote lock still applies. Leave
  both the pre-installation refresh and installation on ordinary SSH.
- A cancelled lookup must not poison a shared miss. Other callers may retry
  the discovery with their own lifetime. Keep independent authentication and
  all pin checks. `monitor_fingerprints(host, port)` runs fresh uncached
  discovery for drift checks. An empty response or failed helper remains
  inconclusive. Do not change the attempt schedule or its alert decision.
- Verify cancellation during discovery, fingerprint parsing and an active
  read, with unrelated work still running. Include a delayed standalone
  package report on a pinned host. Stop an isolated daemon during
  a burst of delayed probes and confirm that its log drains, no local child
  survives and it exits before the artificial delay elapses.

## Optional OpenSSH client for pinned monitoring

Reduce CPU spent opening fresh connections. Preserve poll frequency, deadlines,
pin checks on both hops, direct and jump route selection, and process-group
cancellation. Keep system SSH for provisioning, uploads, password authentication,
key discovery, ordinary commands, unpinned reads and the HA executor.

The trusted service environment may set `VPNCTLD_MONITOR_SSH` to the absolute
executable path of a separately maintained OpenSSH client. Only the final
command of a local cancellable monitor with a prepared pinned configuration
and no stdin qualifies. A jump inherits the same client through its absolute
program name. With the variable unset, use the existing system client.
Reject malformed configured paths. An attempted connection is never replayed
with another binary. Do not change PATH, library search paths for other tools,
system packages, user traffic, or inventory.

Check program selection, strict arguments, cancellation, failures without
retry and rollback. Compare fresh direct and jump connections, successful
polls per server and total service CPU in equal intervals. See the
[deployment procedure](../../scripts/monitor-ssh/README.md) for package
verification, updates and rollback.
