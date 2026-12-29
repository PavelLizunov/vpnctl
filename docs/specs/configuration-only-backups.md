# Configuration-only backups

## Intent and invariants

Some installations use a separate encrypted archive of host settings and the
deploy identity. That archive cannot restore the inventory, subscription
tokens or history. A read-only snapshot directory remains a second safeguard.
Keep old snapshots, their download audit and the configured history policy.
Never use a configuration archive as evidence for deleting data or replacing
a server.

## Interface and data contract

Read `VPNCTLD_BACKUP_MODE` once before starting vpnctld. Unset or `inventory`
preserves the [existing behavior](backup-restore.md). Only `configuration-only`
disables scheduled and manual inventory backups. Reject all other values,
including empty or non-Unicode values, before opening the database.

In this mode do not start the hourly task, verify or prune its snapshots, or
run its 90-day cleanup. Keep the independent service and its encryption key
management outside the daemon. The Backups page explains the limitation in
both languages without claiming a successful backup. Keep access to previous
downloads. Never offer to create or check a database snapshot or enable history
cleanup. Authenticated same-origin POSTs to `/admin/backup/snapshot` and
`/admin/backup/self-test` return 409 without doing that work, including stale
confirmation forms. A valid history disable form remains usable. No changes to
CLI recovery or the independent, mandatory pre-replacement safety check.

## Verification

- Check both locales with and without prior files, stale POSTs and unchanged
  downloads on disposable data. Check default scheduling and invalid startup.
- Keep the read-only mount. Restart, observe beyond the first scheduled tick,
  check the panel and logs, and compare existing files and history policy.
- Verify the encrypted archive separately by restoring to an isolated private
  directory and comparing contents and metadata. Do not restore into live paths.
