# Mobile exit coordination

[Selection policy](../../docs/specs/mobile-selection.md) · [Dashboard report](../../docs/specs/mobile-egress-distribution.md)

These files preserve the operational Mobile selection system independently of
the Rust daemon. A daemon release does not install these scripts. This is a
recovery guide for existing provisioned entrances. Provisioning a blank
machine, issuing grants and publishing the private route catalog are separate
operations.

## Verify from a clean checkout

On Linux with Python 3.11 or newer, run the following from the repository root.
The unit suite is also part of the CI test job.

```sh
scripts/mobile/test
scripts/mobile/lab/run
```

The lab requires unprivileged user and network namespaces, iproute2, OpenSSL,
curl and a compatible sing-box with gRPC, TLS and Clash API support. Set
`SING_BOX` to an absolute executable path if needed. The runner uses loopback
in a new network namespace and temporary credentials. It verifies real
HTTPS, two transports sharing an exit, fallback, selective blocking, a long
unrelated stream, missing grants, recovery and catalog expiry. Do not remove
isolation to work around an unavailable lab.

## Components and boundaries

| Checkout | Installed location | Role |
|---|---|---|
| `controller/` | `/opt/mobile-distinct-v1/` | Read-only inventory, verified SSH endpoints, matching and two-phase transfer |
| `systemd/` | `/etc/systemd/system/` on the controller | One-shot reconciliation and timer, 15 seconds after completion |
| `current/` | `/opt/kate-mobile/current/` on each entrance | Existing renderer, catalog refresh, probe and legacy rollback monitor |
| `exclusive-v1/` | `/opt/kate-mobile/exclusive-v1/` beside `current/` | Local policy enforcement and guarded monitor handoff |

The initial import was checked against the controller and three entrances.
The matching algorithm, units, balance, refresh and probe matched byte-for-byte.
The renderer is a template. Retain the provisioned certificate directory,
interpreter and local diagnostic label for each host. Changing the certificate
path also changes slot ordering. The repository monitor loads the sibling
`current/` for both tests and installation. This replaces a workstation-only
test fallback. The repository handoff additionally rejects optimized Python
and execution outside its installed directory.

Review of the import identified three corrections relative to the original
baseline. Global and shared inbound guards must run before account routes.
An ambiguous guard after a routing decision stops rendering. Manual rollback
also accepts a failed or inactive monitor, with the original block hook and an
active sing-box still required. Bootstrap collects recent activity itself.
Before upgrading the base renderer, check the per-host rendered config
and validate the new release
against its own reviewed manifest. The original handoff guard only accepts
the original base release.

Keep root ownership of installed code and units. Only the renderer and
refresh hook require executable mode. Keep the privileged handoff private to
root. Use the existing service identity and its pinned SSH configuration.
The controller needs its read-only inventory, deployment identity and separate
known-hosts files used by the catalog publishers. Use Python 3.11 explicitly
where the system interpreter is older. The monitor runs as sing-box under
`kate-mobile-monitor.service` with its existing watchdog and privileged
post-stop block hook. Preserve the existing sing-box preparation hook, service
overrides and publisher timers.

Never commit the inventory, manifests from live nodes, credentials, certificates,
private catalog, account mappings, policy snapshots or runtime reports.
Restore those through [protected backups](../../docs/specs/backup-restore.md).
The base renderer consumes provisioned TLS and probe credentials, sing-box
configuration and the catalog. A source checkout alone cannot regenerate them.
The coordinator recognizes exactly three logical entry names. Update its
inventory checks, matching capacity, endpoints and tests before adding another.

## Verified deployment on 2026-12-23

The Mobile coordinator and all three existing entrances were updated to
`b5ff004428da0f3c7ba2ed96b556cc432a68d986`. This revision identifies the
operational components, independently of the daemon build. The upgrade
kept the coordinated policies and per-host renderer settings. No bootstrap
or legacy monitor handoff was needed.

On each entrance the old and new rendered configurations matched after
normalizing rule order. Both passed sing-box validation. After each restart
we checked the installed files and verified that resolve, private-address
rejection and CIDR rejection precede the account routes in the running
configuration. Service-account HTTPS checks included a 1 MiB transfer and
matching exit addresses before and after the transfer. Reconciliation
confirmed disjoint permissions and no blocked profiles. The admin report
accounted for all assignments.

The entrance release directory `/opt/kate-mobile/releases/mobile-b5ff0044/`
holds the release manifest and the previous coordinated code in `previous/`.
The controller's `/opt/mobile-distinct-v1/releases/b5ff0044/` contains the
**pre-upgrade** coordinator backup. Use the coordinated rollback procedure
below for this release. The previous renderer predates the shared guard fix.
Verify rule ordering again after any restoration.

## Recovery

1. Stop the controller timer and let any running reconciliation finish. Keep
   healthy entrance monitors running. Verify pinned access, current inventory,
   replacement state, publishers, fresh catalogs, file ownership, the backup
   and the tested restore path. Compare the installed files to the intended
   Git revision, retaining the per-host renderer settings. Keep the previous
   release, units, overrides and protected state available for rollback.
2. For an existing coordinated installation restore only missing or damaged
   components. Do not bootstrap again over existing policies. Restore the
   controller files and units as a pair, reload systemd and use
   `coordinator.py check` as the unit user for a read-only summary. A check
   describes the proposed distribution and current duplicates. It does not
   apply a plan. Never print raw snapshots or account keys.
3. For a first transition from the legacy monitor, stage the files on all
   entrances before switching any. Use `handoff.py prepare` on each. It backs
   up and verifies the original unit and checks the provisioned base release
   against its trusted manifest. The bundled guard expects the original
   mobile-balance release. If missing or mismatched, recover the matching
   release and manifest before continuing. Never synthesize a trusted manifest
   from unverified files.
4. Only when **all** entrances still run the original monitor and **none**
   has an exclusive policy, run `coordinator.py initial` and inspect coverage.
   Run `coordinator.py bootstrap` once as the unit user with the timer
   inactive and `/run/mobile-distinct` owned by that user with mode 0700.
   Run this command separately from the short periodic service. It samples
   every six seconds plus request time for at least 180 seconds, in memory.
   Very short sessions between samples can be missed. A gap of 30 seconds,
   inventory change, or change in account mapping or pool aborts sampling.
   Only pending policies are written. Require confirmation
   from all entrances. On partial preparation stop, reconcile the staged
   state against the protected backup and keep the original monitors running.
   Never overwrite a partially active deployment with a new bootstrap.
5. For this initial transition use the installed `handoff.py enable` under
   systemd as root on **one entrance at a time**. Check the original sing-box
   PID, active flows, fresh observations, watchdog and restoration of the
   post-stop block hook before continuing. Pending monitors can retain
   working routes but cannot grant new ones. Stop on any regression.
6. When all monitors are ready, run the read-only check, start
   `mobile-distinct.service` once and verify actual selectors as well as policy
   ownership. Verify zero repeated exits per account, including reserves, no
   new auto-replacement assignments, and no unexplained blocks. Run HTTPS
   through a dedicated service account on each entrance, verify the external
   address before and after transfer, and reconcile aggregate counts in
   `/admin/live`. Enable and start `mobile-distinct.timer` only after success.
   Check subsequent cycles and the actual policy again. A failed transfer
   needs a fresh snapshot of all entrances before any grant is reissued.

## Rollback

For a coordinator fault stop the timer first. Retain the last disjoint local
permissions and repair coordination while catalog publication is healthy.
For an upgrade restore the previous coordinated release and compatible
protected state. Recheck all three before resuming the timer.

Rolling back the **first transition** to the old independent monitors can
reintroduce duplicates and automated replacement candidates. Use this only
for recovery when the coordinated release cannot be restored. With the timer
stopped, use the installed `handoff.py rollback` one entrance at a time. Verify
the guard, PID, active sessions, fresh status and service-account HTTPS after
each. Keep coordination disabled with legacy monitors. Protect remaining
policy files for reconciliation. Never replay a slot list against changed
accounts or restore a stale grant to an unverified endpoint.
