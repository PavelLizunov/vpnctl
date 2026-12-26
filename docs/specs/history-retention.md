# Opt-in history retention

## Intent and invariants

Keep at least 90 days of ordinary audit events and completed Suflyor P100
history. Migration 0090 starts **off**, even on existing installations. Preserve
the first and latest deploy evidence, pending changes, grants, retired kernels,
security and VPN check state, current consent and its drill, latest decision per
account and exact Telegram replay protection. No change to subscription bytes,
P100 entitlement, snapshot rotation or encrypted archives. This policy applies
only to the live inventory. The HA witness retains permanent recovery versions
under the [controller contract](controller-ha.md).

## Interface and data contract

- Settings → Backups uses the existing authenticated, same-origin
  `POST /admin/backup/self-test`. An empty body only checks the latest snapshot.
  For 15 minutes after the latest manual OK, the operator can explicitly post
  `history_enable=<check id>&restore_confirmed=yes`. Recheck the same fresh
  local file, run `restore_from` in private scratch space and compare the
  restored installation and policy generation. WARN, stale or replaced files,
  another inventory and superseded forms cannot enable cleanup.
  `history_disable=<revision>` needs no backup. Both changes compare state and
  audit the new generation in one writer transaction. A repeated form is 409.
- Only the existing leader's hourly backup scheduler initiates cleanup after
  a new, strictly OK, pinned and audited snapshot of the enabled generation.
  A failed snapshot, check, pin, rotation or audit skips the batch. Check the
  pinned copy again before taking the writer lock. Recheck its identity,
  generation and file metadata under `BEGIN IMMEDIATE`. Commit counts, replay bits
  and the consumed backup/hour with the deletions. A failed or ignored audit
  rolls back all of them. No deletion means no purge event. Restarts preserve
  consent and permit at most one nonempty batch per UTC hour. HA failover
  inherits the last replicated state, subject to the existing asynchronous RPO.
- Strictly before now minus 90 days, compare instants including offsets.
  Per batch, at most 500 eligible audit rows, 32 completed requests,
  128 related and 128 orphaned updates and 256 sent outbox rows. The closure
  and last change, receipts and last delivery attempts must all be old.
  Preserve pending and leased work, unknown dates, undelivered rows and
  anomalous cycles with more than eight receipts. Retire receipts and their
  request together only once all update associations are gone. For the latest
  cycle on each account, keep its decision, request ID and timestamps for
  status, replace the old link token and clear Telegram identifiers. Retired
  rows cannot be claimed or decided. The next cycle supersedes this status.
  Preserve a bound expiry until the subscriber notice has been delivered.
  Count retired decisions separately from deleted requests. Keep one bit
  per processed update ID in sparse 64-ID groups, without chat or request
  details. Never assume IDs arrive in order.

- Retain the first successful deploy since the current server was created
  and the last one. Compact repeated configuration changes and checks to the
  latest evidence per action and target, distinguishing grant servers and
  retired kernels. Keep tied grant timestamps used by the deployment check.

## Verification

- Exercise the real admin form, expiry, foreign snapshot and restore, disabled
  defaults, stale submissions, restart, parallel writers and audit rollback.
- Check exact cutoff and offset cases, active leases, recent delivery, pending
  requests, bounded backlog, replay after cleanup and empty-batch silence.
- See the [operator procedure](../guide.md#backups-and-recovery) and
  [restore contract](backup-restore.md) before enabling this policy.
