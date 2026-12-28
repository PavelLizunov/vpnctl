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
