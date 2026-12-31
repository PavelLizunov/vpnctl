# vpnctl

[![CI](https://github.com/PavelLizunov/vpnctl/actions/workflows/ci.yml/badge.svg)](https://github.com/PavelLizunov/vpnctl/actions/workflows/ci.yml)
[![License: AGPL-3.0-or-later](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue.svg)](../LICENSE)
[![Rust](https://img.shields.io/badge/rust-1.89%2B%20(2024%20ed)-orange.svg)](../rust-toolchain.toml)
[![Platform](https://img.shields.io/badge/platform-Linux%20x86__64-lightgrey.svg)](#project-size)

vpnctl manages self-hosted VPN infrastructure on Linux. The daemon uses
SSH to configure nodes. Operators use the web admin UI for everyday work
and the CLI for automation and disaster recovery.

> **Canonical home:** [github.com/PavelLizunov/vpnctl](https://github.com/PavelLizunov/vpnctl).
> Issues and PRs go on GitHub. For stable downloads,
> use [Releases](https://github.com/PavelLizunov/vpnctl/releases/latest); the
> guide describes the contracts at the current source revision.

**Operating policy:** [Commercial operations runbook (RU)](specs/commercial-operations.md)
classifies update risks, staged rollout and rollback gates, and commercial go-live
prerequisites. It is a policy and acceptance checklist, not a production-readiness
certificate or a zero-downtime guarantee.

## Status

Operating in production across multiple nodes, with a bilingual EN/RU
admin UI, cumulative per-user sing-box V2Ray Stats accounting, and per-node
clash-api health probing.

The workspace version is [**0.11.0-rc.1**](https://github.com/PavelLizunov/vpnctl/releases/tag/v0.11.0-rc.1)
(pre-release, latest stable release is
[v0.10.0](https://github.com/PavelLizunov/vpnctl/releases/tag/v0.10.0)). A
release identifies a tagged source revision and its downloads. The build stamp
identifies the running binary. Use the [health check](#production-health-check)
to compare installations. The
[first tagged release](https://github.com/PavelLizunov/vpnctl/releases/tag/v0.9.0)
was v0.9.0, built from `3b22340`.

Both v0.10.0 and v0.11.0-rc.1 use inventory schema 90.
Upgrading from v0.9.0 advances the schema from 87 to 90.
Keep a verified pre-upgrade snapshot and test the
[restore procedure](specs/backup-restore.md) before upgrading. To roll back,
restore that snapshot with the previous release. Existing accounts keep VPN
eligibility by default. Review [account plans](specs/user-vpn-entitlement.md)
before granting server access to AI subscribers.

Automatic cleanup of audit and completed Suflyor P100 history starts disabled.
See [Backups and recovery](#backups-and-recovery) for the restore check and
explicit opt-in.

### Project size

The [generated project map](CODEBASE_INVENTORY.md) lists crates, migrations
and HTTP routes. Run `vpnctl registry` for current provisioning choices.
[Retired protocols](specs/protocol-retirement.md) remain available for existing
deployments until disabled.

| Aspect | Value |
|---|---|
| Protocols × Kernels | **15 protocols** available for new deployments across **7 kernels** (see [Architecture](#architecture)) |
| Inventory | SQLite via `sqlx`, audit-on-mutation |
| Toolchain | Rust **1.89+**, edition **2024** · builds and CI pin Rust **1.101.0** · static musl Linux x86_64 binaries (`x86_64-unknown-linux-musl`) |

### What ships today

| Area | State |
|---|---|
| Workspace + traits + CI | ✅ |
| SSH transport — system `ssh` for the daemon and CLI operations such as deploy, `russh` for CLI bootstrap and migration | ✅ |
| `vpnctl` CLI — server / user / grant / deploy / sub / status / migrate / bootstrap | ✅ |
| `vpnctld` daemon — REST API + `/sub/<token>` + Admin UI + per-IP rate-limit + persistent bans | ✅ |
| Inventory — sqlx + SQLite, migrations, audit_log, retention scheduler | ✅ |
| Kernels — `sing-box`, `amneziawg`, `caddy` (naive / vless-ws cover site), `xray`, `dnstt`, `turnrelay`, `turnrelay-relay` | ✅ |
| Protocols — `vless+reality`, `tuic-v5`, `hysteria2`, `wireguard`, `amneziawg3`, `naive`, `vless-ws`, `vless+xhttp`, `vless+grpc`, `dnstt`, `vmess`, `turnrelay`, `turnrelay-relay`, `trusttunnel`, `mieru` | ✅ (15 across 7 kernels) |
| SSH access — use the node's configured port, such as 22 for DigitalOcean or 2222 for Cloudzy | ✅ |
| Provider actions — order a first VPS from a configured Clouding or Serverspace vStack account; operator-enabled automatic replacement on eligible [Clouding](specs/clouding-replacement.md), [Serverspace vStack](specs/serverspace-vps-replacement.md) and [ServersCamp](specs/serverscamp-autoreplacement.md) servers | ✅ |
| Subscription audience — restrict a server to one granted account; token, app-config and CLI delivery follow it | ✅ |
| Add-server **wizard** (Phase E) — paste IP+root password, SSE-streamed bootstrap | ✅ |
| Backups — [default hourly SQLite snapshots and separate encrypted DR bundles](specs/backup-restore.md), restore CLI/web self-test + CI-protected byte-equality (`restore_e2e`) + in-product Disaster Recovery section | ✅ |
| Subscription endpoint — byte-equivalent migration from legacy Python server | ✅ |
| Chain-capable subscriptions — stock sing-box JSON plus capability-gated VPNRouter app-config metadata, both with fail-closed entry filtering | ✅ |
| Boosty subscription bridge — optionally auto-creates complete users for new eligible paid subscribers, grants current VPN-exit servers at creation, preserves existing users’ grants, and supports a configurable disable grace period | ✅ |
| Protocol visibility — per-(server, protocol) hide + per-(user, server, protocol) deny with OR-semantics | ✅ |
| DPI-risk tiers — Strong: `naive`, `trusttunnel`, `turnrelay-relay`, `turnrelay`, `vless+grpc`, `vless+reality`, `vless+xhttp`, `vless-ws`; Moderate: `amneziawg3`, `mieru`, `tuic-v5`, `vmess`; Weak: `dnstt`, `hysteria2`, `wireguard` | ✅ |
| Monitoring — 24h sub-fetch sparkline + heavy-users heatmap + filtered `/admin/sharing` risk page + per-user UA fingerprint heuristic | ✅ |
| Traffic accounting — cumulative per-user sing-box V2Ray Stats (Clash for live metadata; AmneziaWG independent) | ✅ |
| Audit timeline — paginated + filtered + CSV export | ✅ |
| Infra alerts — `admin_alerts` state-machine on Phase H node probe, Telegram bot transport, bulk-ack button | ✅ |
| **Uptime SLO** — per-server 24h/7d/30d chips on detail page + fleet-wide tile on dashboard | ✅ |
| English and Russian admin UI | ✅ |

For nodes with retired Shadowsocks 2022 enabled, the default is the legacy shared key. The server's **Protocols** tab can
switch AES methods to per-user keys for revocation on deploy, or back to shared
mode. After switching and deploying, every SS2022 user must re-import their
profile. See the [compatibility contract](specs/migration-compatibility.md#shadowsocks-2022-per-user-keys-d7-01).

### Operator web screens

| Screen | Main actions and data |
| --- | --- |
| **Dashboard** | Overview shows fleet health, quality and alerts. Activity shows uptime and traffic for the selected window. Sharing risk shows 30-day signals and links to user evidence. |
| **[Live fleet](specs/live-fleet.md)** | Review connections, traffic and [Mobile exits](#mobile-exits) at `/admin/live`. Check the observation time before relying on a result. |
| **Servers** | Add an SSH-managed node or order the first VPS from a configured provider. Open Billing for renewal dates, metered charges and provider balances. The dashboard marks nodes enrolled in [automatic replacement](specs/serverscamp-autoreplacement.md). |
| **Server details** | Status shows the latest probe, readiness and assurance. Activity shows traffic and server audit events. Protocols controls enabled and published protocols and [Boosty speed tiers](specs/boosty-bandwidth-tiers.md). Grants manages assigned users. Setup contains routing, subscription naming, billing and recovery settings. |
| **Users** | Filter and sort by fleet server and activity. Open an account to manage access, give the user [one import artifact](specs/operator-provisioning-delivery.md), and investigate activity or traffic. |
| **Monitoring** | Review fleet security and failed checks, run private reachability checks, and open [Cheburcheck](specs/cheburcheck.md) for node-specific results. |
| **Alerts, Audit, Settings** | Acknowledge alerts, filter or export audit events, and manage appearance, backups, notifications and controller settings. |
| **Boosty** | Connect the author account, review the last sync and manage subscriber links. The configured [author integration](specs/boosty-author-dashboard.md) adds subscriber, finance and inbox views. |
| **Corp** | The [corporate operator console](specs/corp-policy-operator.md) manages companies, routing policy, egress and delivery. The separate [company portal](specs/corp-portal-usability.md) exposes enrollment and diagnostics on its configured origin. |

### Mobile exits

A server name ending in ` Mobile` identifies an entrance. The separately
installed [coordinator and monitors](../scripts/mobile/README.md) keep each
account's primary and reserve exits distinct across entrances. A profile
without a distinct verified exit blocks traffic. A daemon update alone
does not install these components.

A successful check confirms HTTPS and the expected external IP from the
entrance. It does not measure throughput or prove that a particular site
works from the client's network. With European preference enabled, the UK
is in the same group as other European countries. The planner preserves
working active sessions and balances assignments by profile count. See
[selection and exclusions](specs/mobile-selection.md) and
[dashboard counts](specs/mobile-egress-distribution.md).

### Deployment state and service quality

Automatic deploy requests coalesce per server and reconcile the latest saved
configuration with bounded follow-up attempts. The server page distinguishes
queued, applying, failed/pending, unknown, and audit-confirmed application.
After a daemon restart, pending changes remain visible; unfinished jobs are not
automatically replayed. Use the web Deploy button to retry.

[Pause maintenance](specs/server-maintenance-pause.md) on an eligible
retired server to stop scheduled checks and deployments while keeping grants
and history. Hiding protocols alone leaves checks running. Resume verifies
the saved SSH route. Deploy the current configuration successfully before
publishing protocols again.

For [UDP-only servers](specs/udp-admin-availability.md), the availability
badge uses recent protocol checks. A successful transfer confirms only the
tested protocol. Missing evidence remains unknown.

Quality starts only after the first successful deployment and compares one
measured target set and vantage at a time. Ordinary redeploys do not reset
failures. Legacy samples remain stored as history but cannot be pooled into a
known current population. The failure percentage measures **TCP connection
attempts**, not packet loss or authenticated VPN connectivity. Configuration
application is separate from external protocol-assurance evidence; absent
external evidence remains **not checked**. Monitoring also offers a manual private
check of configured effective ports from the controller and reachable inventory
servers over their existing trusted SSH connections. Each observation identifies its
source; a server is not tested from itself, and an unavailable source is not a
failed target. It reports TCP connection results, not VPN handshakes or censorship;
UDP remains unchecked. Results are kept in memory until daemon restart, and hostname
targets use the first inventory-resolved IP. The **Node reachability** page compares
TCP ports across sources, updates automatically during a run, and separates UDP
ports and missing measurements from connection failures. On larger inventories,
repeat runs rotate batches of up to 32 ports and four server sources.

See the [deployment/readiness contract](specs/deploy-readiness-quality.md).
Migration 0056 is additive; binary rollback must use the documented
[pre-upgrade snapshot restore procedure](specs/backup-restore.md), not assume
an older binary accepts a database containing a newer migration.

### Backups and recovery

See the [backup/restore contract](specs/backup-restore.md) for the daemon's
hourly SQLite snapshots, the separate daily encrypted DR bundles, their
retention and off-site delivery, and the full recovery procedure.

Check the configured mode first. With `VPNCTLD_BACKUP_MODE=configuration-only`,
the daemon skips hourly snapshots, manual snapshot creation, restore self-tests
and automatic history cleanup. Existing downloads remain available. A separate
[configuration archive](specs/configuration-only-backups.md) cannot restore
accounts, subscriptions or history.

In inventory mode, automatic cleanup of audit and Suflyor P100 history is **off by default**.
Before enabling it, keep a verified recovery copy. In **Settings → Backups**,
create a local snapshot and run the restore self-test. Review the counts and
confirm the successful check within 15 minutes. Select **Enable automatic
cleanup**. The panel repeats the check and restores the same database in
isolation. If the snapshot changes or verification fails, create and check a
new one. This drill does not verify the separate encrypted recovery bundle.

The next successful hourly backup can remove a bounded batch of history
older than 90 days. Records still needed for deployment, delivery and replay
protection survive. The latest completed decision stays visible to Suflyor
after local Telegram message details and the original link are removed.
Cleanup does not erase messages on Telegram or old backups.
Review `backup.history_retention.purge` in **Audit** for
the counts. **Turn off cleanup** stops future batches. To recover a removed
record, inspect a pre-cleanup copy in isolation. A full rollback also reverts
later changes and may restore an earlier cleanup setting. Check that setting
again after recovery or HA failover. An older binary needs its pre-migration
backup. See [history retention](specs/history-retention.md).

### AmneziaWG 2.0 / 3.1 integration

The `amneziawg2` and `amneziawg3` protocols use separate sing-box endpoints,
UDP ports 51821/51822 and address pools 10.72.0.0/16 / 10.73.0.0/16,
with IPv6 pools fd72:72::/64 / fd73:73::/64. Client files route both IP families.
AWG server deployment requires a literal server IP so private destinations and
the configured node address can be rejected for VPN peers.
They do not change the legacy `wireguard` protocol or `amneziawg` kernel.
The operator can enable 3.1 on the server page. For an enabled version, download its native
`.conf` from the user's **Delivery** tab. These files require a client supporting
the specified AmneziaWG version; they are deliberately excluded from generic
sing-box subscriptions and share links.

Downloads require an enabled, granted user, a visible protocol and complete
key material. GET requests never generate or rotate keys. User WireGuard keys
are shared across these protocols: an explicit Generate/Rotate action also
changes existing WireGuard client identity. Server keys and profile seeds remain
stable across deploys; a partially stored server keypair is rejected rather than
silently replaced. Client addresses are derived from the user public key;
unrelated grant changes do not renumber them, and collisions fail closed.

**Kernel requirement:** use the [managed sing-box build](../tools/singbox-attr-patch/README.md).
Its predecessor `1.14.0-vpnctl.5` was verified against official AmneziaWG 3.1
with real TCP/UDP transfers; that historical result does not certify a new release.
`1.14.0-vpnctl.3` accepts
configuration but fails AWG3 data transfer and must not be used for this integration.
Protocol changes schedule a targeted automatic deployment using current inventory.
If a deployment is busy or the inventory changes during preparation, the server
page provides a manual retry; keys and profiles are preserved. See the
[AWG specification](specs/amneziawg2-3.md).

### TrustTunnel and Mieru

Enable either protocol from a managed sing-box server's **Protocols** tab.
[TrustTunnel](specs/trusttunnel.md) defaults to HTTP/2 clients on TCP/8444,
with an HTTP/3 listener on UDP/8444 and a pinned node certificate.
[Mieru](specs/mieru.md) defaults to TCP/8445. The same tab contains
settings for both protocols. Deploy settings changes before distributing
profiles. VPNRouter clients opt in with `trusttunnel-v1` or `mieru-v1`.

### Known gaps

- **SSH host key changes.** The monitor can raise `server.fingerprint.drift`
  for a directly reachable server with a pinned key. It skips jump targets.
  Verify any replacement fingerprint through the provider console before
  updating the pin. [SSH access checks](specs/ssh-access-status.md) report
  direct and jump access separately.
- **Client recovery.** An SSH jump restores management access only. See
  [blocked-node recovery](operations/blocked-node-recovery.md) for client
  routing options and limitations.

See [`AGENTS.md`](../AGENTS.md) for the agent contract and
[`docs/specs/`](specs/) for the standing contracts (architecture,
workflow, deployment, compatibility, backups). Deferred work lives in
[`BACKLOG.md`](../BACKLOG.md); operational history lives in git.

## Architecture

Two orthogonal abstractions — adding either side does **not** touch
the other:

| Trait | Meaning | Examples |
|---|---|---|
| `Kernel` | Node-side daemon that holds the connections | `sing-box`, `amneziawg`, `caddy`, `xray`, `dnstt`, `turnrelay`, `turnrelay-relay` |
| `Protocol` | Wire format presented to the client | `vless+reality`, `tuic-v5`, `hysteria2`, `wireguard`, `amneziawg3`, `naive`, `vless-ws`, `vless+xhttp`, `vless+grpc`, `dnstt`, `vmess`, `turnrelay`, `turnrelay-relay`, `trusttunnel`, `mieru` |

A `Kernel` declares which `Protocol`s it can host (`Kernel::supported_protocols()`).
`Registry::validate_server` catches incompatible combinations **before** an
SSH session opens.

Adding a new kernel (e.g. `xray`) = one new file in `crates/kernels/src/` +
one `register_kernel` line in `crates/kernels/src/registry.rs`. Adding a new
protocol = one new file in `crates/protocols/src/` + one `register_protocol`
line in the same shared builder. CLI, inventory, SSH layer, daemon, admin UI,
and crypto stay **unaffected**.

Protocols are **stateless** — per-server secrets arrive via `RenderCtx`,
never live on the protocol struct.

### Subscription formats

The public `GET /api/v1/sub/<token>` defaults to Mihomo YAML. The legacy
`GET /sub/<token>` keeps its sing-box and user-agent defaults. Explicit
`?format=mihomo` and `?format=sing-box` selectors are available.

- **[Mihomo / Omarchy](specs/mihomo-subscription.md)** supplies proxies,
  groups and rules. A bare core also needs local proxy or TUN settings.
  Supported routes include VLESS REALITY, TLS gRPC and WebSocket. See
  [certificate pinning](specs/self-signed-tls-pinning.md) for Trojan, AnyTLS,
  Hysteria2 and TUIC client requirements. Chains use `dialer-proxy` and omit
  targets without a usable entry.
- **Stock sing-box format** (`?format=sing-box`): Delivers stock sing-box JSON where chained targets
  carry native `detour` fields and disappear fail-closed when their entry has no usable outbound.
  Fork-only protocols such as `vless+xhttp` remain available to VPNRouter/sing-box-lx but are omitted from stock format exports.

A [desktop VPNRouter restriction](specs/desktop-subscription.md) limits
future delivery by platform and minimum managed core version. It does not
revoke credentials already delivered.

## Workspace layout

```
vpnctl/
├── crates/
│   ├── core/             traits Kernel & Protocol, Registry, domain types,
│   │                     build provenance (build_version)
│   ├── crypto/           UUID v4, x25519, REALITY short_id, password gen
│   ├── host-fingerprint/ ssh-keyscan wrapper + SHA256 validate_shape
│   ├── http/             shared HTTP client defaults for the CLI and daemon
│   ├── ssh/              SshTransport, system SSH and russh
│   ├── protocols/        wire formats and client configuration renderers
│   ├── kernels/          node engines and shared protocol registry
│   ├── inventory/        SqliteInventory, migrations, audit_log
│   └── boosty-bridge/    Boosty subscription → user reconcile/sync
├── cli/                  clap binary `vpnctl`
└── daemon/               axum binary `vpnctld` (admin UI + /sub + REST)
```

## Quickstart

Run the compiling recipes below on the HomeLab Linux worker. The
[agent workflow](specs/agent-workflow.md#remote-builds-and-tests) covers worker
access and the GitHub Actions validation path.

```bash
just check       # cargo check --workspace --all-targets
just test        # cargo test --workspace --all-targets
just clippy      # cargo clippy --workspace --all-targets -- -D warnings
just fmt         # rustfmt all crates
just deny        # cargo deny check (no openssl-sys, no native-tls)
just ci          # full validation on the worker

just run uuid          # generate a fresh UUID v4
just run registry      # list registered kernels & protocols
```

### Production health check

`vpnctld` exposes an unauthenticated, read-only liveness endpoint. Check the
daemon directly on its default listen address with:

```bash
curl --fail --silent --show-error http://127.0.0.1:18402/api/v1/health
```

The response is HTTP `200 OK` with a minimal JSON body. `version` is the
stable SemVer — machine-readable and safe to grep/parse. `build` adds
provenance: the same SemVer plus the short Git SHA the binary was built from
(`+unknown` when `VPNCTL_BUILD_SHA` is unset, even inside a Git checkout):

```json
{"status":"ok","version":"0.11.0-rc.1","build":"0.11.0-rc.1+a1b2c3d"}
```

**Release rule.** SemVer (`version`) changes only intentionally, when a
release is cut — it is the operator-facing contract. The build SHA (`build`)
is included only when `VPNCTL_BUILD_SHA` is set at compile time, so two daemons
that both report `version: 0.11.0-rc.1` can be distinguished by their supplied build SHA.
The same `<semver>+<sha>` stamp is shown in the admin UI footer/masthead and by
`vpnctl --version`, giving one provenance string across the deployed daemon
and CLI. GitHub Actions sets `VPNCTL_BUILD_SHA` for the release build.
In checkout-build mode, `scripts/deploy.sh` exports it before `cargo build`.
`vpnctl_core::build_version()` reads it via `option_env!`. Without that
environment variable the stamp falls back to `+unknown`.

Use the deployment's public base URL instead of `127.0.0.1:18402` to verify
the reverse-proxy path as well. This endpoint reports `vpnctld` process
liveness only: it does not read or mutate inventory and does not probe VPN
nodes.

`GET /api/v1/stats/sub-access` requires the same authentication as the admin
UI; its URL and JSON format are unchanged. The HTTP server allows up to 256
active connections and gives clients 15 seconds to finish request headers.
See the [deployment contract](specs/deployment.md) for runtime limits.

## Operator flows

Use the web UI for routine operations. The table lists CLI equivalents where
available and identifies recovery steps that require a stopped daemon or a
separate host. A [new web grant](specs/operator-provisioning-delivery.md)
requires fresh proof of SSH access over the configured deployment route.

User creation generates a WireGuard keypair by default in both web and CLI.
`vpnctl user add <name> --wireguard-pubkey <key>` keeps an external public key;
legacy `.conf` download requires both halves, otherwise use Generate/Rotate on
the user's Delivery tab and deploy the server.

| Goal | Web | CLI |
|---|---|---|
| Add a new server | `/admin/servers/new` wizard, SSE-streamed bootstrap | `vpnctl bootstrap <id> --address <ip> --trusted-fingerprint <SHA256:...>` (password via `--root-password` or `VPNCTL_ROOT_PW`; pass `--accept-new-host-key` only for explicit first-contact trust), then `vpnctl deploy <id>` |
| Add a user | `/admin/users` + form | `vpnctl user add <name>` |
| Grant a user access to a server | `/admin/users/<id>` per-server toggle | `vpnctl grant <user> <server>` |
| Get subscription URL / QR / config | `/admin/users/<id>` (clipboard / QR / `.conf` download) | `vpnctl sub <user>` |
| Set client 2-hop detour | `/admin/servers/<id>` («Client entry / Входной сервер») | `vpnctl server set-client-detour-via <target> <upstream>` (or `--clear`) |
| Hide a Weak protocol from public render | `/admin/servers/<id>` chip click | `vpnctl server protocol hide <id> <pid>` |
| Pin host fingerprint | `/admin/servers/<id>` → «auto via ssh-keyscan» button | `vpnctl server set-fingerprint <id> --from-keyscan` |
| Inspect Boosty bridge & income | `/admin/boosty` (1-click bookmarklet, MRR & roster) | `vpnctl boosty status` (global `--output json` for automation) |
| Manage server billing & P&L | `/admin/servers/billing` (multi-currency, P&L coverage) | (none; web-only) |
| Ack all infra alerts | `/admin/alerts` → «ack all (N)» button | (none; web-only) |
| Restore a decrypted SQLite snapshot | `/admin/settings/backups` self-test, then CLI restore with vpnctld stopped | `vpnctl restore <snapshot>` |
| Unpack an encrypted recovery bundle | Recovery host; restore extracted `inv.db` and the other files before starting vpnctld | `scripts/vpnctl-restore.sh <archive.tar.zst.age> <age-private-key-file>` |

CLI `migrate from-bash` verifies inventory-pinned SSH host keys. For a first
import without a pin, pass `--server <IP> --trusted-fingerprint <SHA256:...>`
using the fingerprint from the hoster's console. See the
[migration contract](specs/migration-compatibility.md).

CLI `user disable` and `user enable` save inventory state and list the pending
`vpnctl deploy <id>` commands needed to apply node access changes. Add `--deploy`
to immediately deploy that pending set; any failed deploy returns a nonzero exit
code while preserving the saved inventory state. CLI `sub`
exits nonzero on rendering errors. A file-only AmneziaWG profile
does not prevent exporting other supported URI links. See the
[CLI correctness contract](specs/cli-correctness.md).

### Client setup guides

User-facing setup instructions for all platforms (**iOS**, **Android**, **Windows**, **macOS**, **Linux**, **Android TV**) are documented in [`docs/CLIENT_GUIDES.md`](CLIENT_GUIDES.md).

### Connect with an already-installed deploy key

On `/admin/servers/<id>/setup`, use **Deploy key already installed**, enter the
SSH user (for example `debian`), and click **Check key and save**. No password or
reference key is required. The server must have a trusted host fingerprint pinned
in setup; non-root accounts must support passwordless `sudo`.
The daemon checks its existing deploy key and privileges before saving the user;
a failed check keeps the previous login. This action does not install keys,
deploy VPN configuration, grant access, or restart services. Key installation
via password/reference key remains a separate form on the same page. See the
[setup contract](specs/setup-existing-deploy-key.md).

### Client detour vs SSH jump_via

- **Client detour** (`client_detour_via`): configures a 2-hop VPN client outbound chain where a target server dials out through an entry server in generated subscriptions. Set via `/admin/servers/<id>` («Client entry / Входной сервер») or `vpnctl server set-client-detour-via <target> <upstream>` (`--clear` to remove).
- **SSH `jump_via`**: configures an SSH ProxyJump bastion host used exclusively by the control plane for node administration over SSH.

Client detour chaining is independent of SSH `jump_via`. It supports up to one hop across granted `vpn-exit` servers; self-reference, cycles, and nested chains are rejected. The VPNRouter app-config endpoint publishes a chained VLESS target only when the client advertises `detour-v1`; legacy and generic URI clients continue to receive the unchanged target-omitting response.

### Boosty status JSON

`vpnctl boosty status` keeps its human-readable text output by default. For
automation, the global output flag emits a stable, single-line JSON object:

```bash
vpnctl --output json boosty status
```

```json
{"enabled":true,"blog":"creator","access_token":"••••cdef","refresh_token":"••••3456","device_id":"••••wxyz","poll_interval_secs":3600,"auto_disable_lapsed":false,"grace_days":14,"auto_create_users":true,"linked_users":12}
```

`access_token`, `refresh_token`, and `device_id` are always masked as
`••••<last4>`; unset credentials are reported as `(unset)`. The command reads
the configured bridge state from the inventory and does not contact Boosty.

### Binary provisioning

Kernels that ship a prebuilt engine binary (such as the `naive` Caddy build)
install it from the control-node cache under `/var/lib/vpnctl/cache/`,
uploaded to the node and **SHA256-verified** there before an atomic install.
The install is **content-aware**: refresh the cached binary with a patched build
and the next `vpnctl deploy` reinstalls it automatically when the cache
binary's hash differs from the on-node copy — no manual on-node deletion needed.
An unchanged cache binary is a no-op (idempotent).

## SSH integration tests

Run the CI suites on a Linux worker with Docker, Bash and OpenSSH. The
fixture uses a pinned image and binds only to loopback.

```bash
bash crates/ssh/tests/support/sshd.sh --pull
cargo test --workspace --test e2e_sshd -- --ignored --nocapture
cargo test --workspace --test subprocess_ssh_e2e -- --ignored --nocapture
cargo test --workspace --test spec_password_auth -- --ignored --nocapture
```

The separate live-host suite requires an authorized test host and key.
Set all three variables explicitly.

```bash
VPNCTL_TEST_HOST='your-test-host' \
VPNCTL_TEST_USER='ssh-user' \
VPNCTL_TEST_KEY=$HOME/.ssh/id_ed25519 \
  cargo test -p vpnctl-ssh --test integration -- --ignored
```

## Roadmap (high-level)

- **v0.1** scaffold + CI ✅
- **v0.2** SSH transport, SQLite inventory, CLI subcommands ✅
- **v0.3** bootstrap fresh-node, ProxyJump, subscription URLs ✅
- **v0.4** daemon + REST + `/sub/<token>` + admin UI shell + dashboard ✅
- **v0.5** admin UI feature delivery — users/grants/regen/abuse-signal ✅
- **v0.6** backups + bash-migration ✅
- **v0.7** add-server wizard + protocol breadth (8 protocols) + monitoring + audit + UA fingerprint + Phase H node probe ✅
- **v0.8** restore close-out · uptime SLO chips · bulk-ack alerts · subscription-server migration · DPI-risk tiers · bilingual EN/RU ✅
- **v0.9** Xray/XHTTP · Boosty automation · fleet kernel versions and quality ranking · [first tagged release](https://github.com/PavelLizunov/vpnctl/releases/tag/v0.9.0) ✅
- **v0.10** Mobile exit selection · VPNRouter diagnostics · Suflyor model switching · audited backup downloads · optional 90-day history cleanup ✅
- **v0.11.0-rc.1** (pre-release) · maintenance pause · configuration-only backup mode · [dashboard startup](specs/dashboard-first-read.md) · [telemetry collection](specs/telemetry-sweep.md)
- **v1.0** _"everything in roadmap shipped + months of operating experience without rolling back"_

## License

AGPL-3.0-or-later.
