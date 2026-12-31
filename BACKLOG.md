# vpnctl backlog

Open work comes first. The [implementation record](#implementation-record)
summarizes changes already in the source tree. Deployment and live acceptance
must be verified separately.

## Link an existing provider VPS in Admin

Add **Link existing VPS** to verify the provider resource and exact address
and attach its provider identity and observed settings to the existing
inventory row. Use provider read-back and any recorded order. Create no VPS
and preserve access, subscriptions and SSH routing.

## Corp telephony and portal verification

The portal now edits and restores [separately signed phone rules](docs/specs/corp-telephony.md).
Publication and restore reject IPv6 phone routes and proxy ranges that overlap
mandatory local exclusions. Keep that restriction until the client can route
them. Verify client receipt, effective routes, empty rules and offline recovery
on the target Windows version before claiming end-to-end support.

## Protocol-aware availability from multiple client networks

Current path detection uses existing aggregated TCP quality rounds and preserves
incident evidence; it does not establish successful VPN authentication, UDP
availability or a filtering cause. [Client-route VLESS checks](docs/specs/client-route-protocol-assurance.md)
already verify selected transfers. Extend Protocol Assurance with separate
network/endpoint identities, independent tests when SSH telemetry is stale,
probe-identity validity checks and control-target health. Replace duplicate
probes within a bounded handshake budget rather than increasing load. Add a
rate-limited web check action when full-path checks share that budget. Invalid
probe profiles must become Unknown without granting access to extra users.
See `docs/specs/current-path-availability.md`.

## Independent Boosty authorization

Quick Connect copies a browser session. The bridge can preserve and reuse its
tokens, but a browser logout, revocation or competing refresh can invalidate
that session. For the current import flow, use a separate private window and
close it after confirmation so ordinary browsing does not rotate the same grant.
Investigate a supported independent authorization before
promising unattended operation across browser-session revocation. Recovery
must remain a web action; never ask operators to extract credentials manually.

The guarded lapse writes, roster protection and report-bound confirmation are
specified in `docs/specs/boosty-session-reliability.md`.

## Remove the SQLx SQLite security backport

`vendor/sqlx-sqlite` preserves official SQLx 0.8.6 Rust sources and changes only
the SQLite dependency requirement to the fixed `libsqlite3-sys =0.39.1`.
Remove the root Cargo patch and vendor package when a reviewed published SQLx
release supports fixed bundled SQLite. Preserve inventory/migration compatibility
and re-run the gates in `docs/specs/dependency-security-remediation.md`.
Keep the inventory, backup and static musl checks described in
`docs/specs/dependency-security-backports.md`. The workspace declares Rust
1.89 as its minimum. SSH now uses the stable key libraries without advisory
exceptions. Keep the application password verifier on Argon2 0.5 until a
separate compatibility check covers existing admin and operator passwords.

## VexVPN single-server import compatibility

**Status:** client import behavior needs verification.

The owner-provided VexVPN screenshot rejects the provider's HTTPS subscription
and explicitly requests vless/vmess/trojan/ss server links. Verify the client's
actual import capabilities, then expose direct per-server VLESS links and QR
codes in the existing web delivery flow, with a one-artifact default. Encoding
the same unsupported subscription URL in another QR is not a compatibility fix.
App reference: https://apps.apple.com/ru/app/vexvpn/id6815689581 . Do not copy the
owner's screenshot subscription/device URL or token into Git or reports.

## Forced password change on first SSH login

**Status:** confirmed unsupported by the password-based setup transport.

A hoster can require a root password change before allowing any remote command.
The wizard/deploy-key push currently uses non-interactive sshpass and fails with
`Password change required but no TTY available`. After the password is changed
through the hoster's console, the existing web deploy-key form can install and
verify the key, and deployment can proceed. This is an onboarding gap, separate
from protocol defaults; it must not be described as an incorrect password.
A follow-up needs a web flow that completes the host-required password change,
keeps host-key verification, never logs or persists either password, and verifies
a fresh key-only session before declaring setup complete.

## Client recovery when a node's public IP is filtered

**Status:** design recorded; automatic client failover is not implemented.
Manual Cheburcheck diagnostics are separate from availability and routing.

Prefer Netherlands (`transip`) as a reachable entry, with Sweden as reserve.
`jump_via` restores SSH management only; compatible clients need
`client_detour_via`, an updated subscription and validated transfer through the
entry to the intended exit. URI-only/static WireGuard or AmneziaWG profiles need
their own recovery path. For direct access, investigate a new address from a
different prefix or a provider move; changing SNI/DNS cannot repair IP-level drop.

Next implementation should require repeated real transfer failures plus a
working reserve, respect format/grant compatibility and capacity, audit route
changes and use a stable recovery interval. Cheburcheck failures, 429 and
`uncertain` alone must not trigger changes for every subscriber.
See [recovery options](docs/operations/blocked-node-recovery.md) and the
[incident handoff](https://github.com/PavelLizunov/vpnctl/blob/9ecef81ac491e70f0e435a585b2df01755ba9b58/docs/incidents/2026-11-05-route-failover.md).

## Purge retained WgTurn and DNS Tunnel secrets (post-transition release)

**Status:** scheduled post-transition.

Following the approved removal of WgTurn (`0049_remove_wgturn.sql`) and DNS Tunnel
(`0050_remove_dns_tunnel.sql`), active bindings (`server_protocols`, `server_kernels`,
`grant_protocol_overrides`) were removed while `wgturn:*` and `dns-tunnel:*` server secrets
were intentionally retained in SQLite (`server_secrets` table) as rollback material for
one transition release window.

Once the transition release has settled in production across all nodes with legacy units
(`wgturn.service`, `wg-quick@wgturn-be`, `dns-tunnel.service`, `dns-tunnel-singbox.service`)
decommissioned via hoster console, schedule a separate verified migration to purge all
`wgturn:%` and `dns-tunnel:%` rows from `server_secrets`.

## Outstanding verification

- **SSH host key rotation.** Direct pinned servers have a
  `server.fingerprint.drift` alert. Verify the complete operator flow after
  rotation, including independent confirmation of the replacement key and
  [direct and jump access checks](docs/specs/ssh-access-status.md).
- **TLS provisioning.** Verify certificate and key creation on wizard, CLI
  and redeploy paths with a clean node.
- **Historical credential review.** Confirm retirement or rotation of the
  legacy subscription manager credential identified in the November 2026
  review. The old finding concerns repository history. Its present validity
  is unknown.

## Implementation record

The following entries describe source behavior. Earlier investigation notes
are preserved in the [previous backlog](https://github.com/PavelLizunov/vpnctl/blob/c9b003e7f5e49a16d8ed4a9692a1a9f2c2e404ef/BACKLOG.md).

### Corp portal

- [Portal controls](docs/specs/corp-portal-usability.md) include rule navigation
  and diagnostic deletion. [Route labels](docs/specs/corp-route-clarity.md)
  distinguish direct and VPN traffic.
- [Diagnostics](docs/specs/corp-diagnostics-readable.md) show the answer and
  suggested action before expandable evidence. Browser fixtures exercise
  search, keyboard navigation and stale sessions.
- [Telephony](docs/specs/corp-telephony.md) has independent revision history.
  The portal verifies stored envelopes before restoring a revision.

### Deploy All lock retry on concurrent user auto-deploy

**Status:** closed in code. `daemon/src/wizard_bootstrap/redeploy.rs` routes
Deploy All through `run_redeploy_when_idle`, waiting up to 300 s for each
server's `DeployGuard` (polling every 500 ms). A busy server reports a wait
step; a timeout still reports an error and requires a web Deploy retry.

### CI and static musl builds

The [CI artifact gate](docs/specs/ci-artifact-gate.md) combines the results
of the dedicated jobs for the same source revision. The static musl build
checks both executables before packaging.

### Cumulative per-user traffic attribution (Go helper)

**Status:** closed in code. `tools/singbox-stats-helper/` queries sing-box's
loopback V2Ray Stats API. `daemon/src/clash_poller.rs` uses
`SshStatsClient::cumulative_snapshot` and `record_vpn_cumulative_stats` for
per-user byte deltas with persisted baselines; Clash remains live connection
metadata, and AmneziaWG retains its independent poller. This removes the
active-connection sampling gap; it does not turn payload totals into hoster
wire-traffic billing or prove every production node has the required build.

See [the traffic accounting contract](docs/specs/traffic-accounting-v2.md) for
restart handling, failure behavior, retention and verification requirements.
