# Clouding VPS replacement

## Intent and invariants

Replace the VPS behind an existing direct VPN exit while preserving its vpnctl
server ID, grants, protocol keys, tuning and subscription tokens. Clouding uses
parallel replacement. The old VPS stays published until the candidate passes
SSH pinning, each configured protocol and any DNS/TLS cutover checks. A quota
or price change stops ordering. The existing ServersCamp modes retain their
contracts.

## Interface and data contract

- Set the inventory hoster to Clouding and open the server's Setup page to
  quote a replacement or enable automatic starts. The quote binds the
  provider VPS ID, flavor, image, disk, public firewall policy and hourly
  price. The existing outage monitor, Telegram queue, cooldown and daily cap
  apply. VPS names use the existing unique name containing `mini`.
- In `/etc/vpnctl/vpnctld.env`, set `VPNCTLD_CLOUDING_TOKEN_FILE` to the API
  token file and `VPNCTLD_CLOUDING_BOOTSTRAP_KEY` to a dedicated RSA private
  key that vpnctld can use without a passphrase. Suggested paths are
  `/var/lib/vpnctl/clouding/token` and `/var/lib/vpnctl/clouding/bootstrap_rsa`,
  in a directory owned by the service account with mode `0700`. Use mode
  `0600` for both files. The job and automatic policy record credential
  fingerprints and approved replacement data in SQLite. The provider binding
  and candidate address are committed with subscription cutover. The two
  credential files are recovered from the [daily encrypted bundle](backup-restore.md#daily-encrypted-disaster-recovery-bundles).
- Clouding uses the existing replacement probe (`VPNCTLD_SERVERSCAMP_HELPER`
  and `VPNCTLD_SERVERSCAMP_PROBE_CONFIG`) and verified inventory snapshot
  (`VPNCTLD_SERVERSCAMP_SNAPSHOT_DIR` when configured). See the
  [shared probe and snapshot setup](serverscamp-replacement.md).
- Clouding creates a server asynchronously. Commit the order intent before
  the single POST. Reconcile by the unique attempt name and matching flavor,
  image and disk, or by the exact server ID in the response. The API does not
  document idempotent order replay. An unresolved result stays visible in
  Admin for read-back and explicit reconciliation. Release the old VPS
  only after candidate verification and confirm removal through provider
  read-back. Keep provider request and audit data free of raw tokens.
- Install from the approved image using the RSA bootstrap public key and the
  source's public firewall settings. On the pinned candidate, use the RSA
  key to install the existing controller deploy public key, verify deploy-key
  access, remove the bootstrap authorization, and verify deploy-key access
  again before probing or publishing. Unsupported private dependencies or
  provider settings that cannot be reproduced stop the plan before ordering.

## Verification

- Exercise Clouding pagination, status and quota parsing, order timeout and
  restart without duplicate POST, quote drift and candidate identity mismatch.
- Confirm stale requests or wrong provider credentials cannot mutate either
  provider. Run the existing ServersCamp replacement and inventory suites.
- Verify Admin and controller probe access with installed artifacts before
  enabling a live automatic policy.
- Verify the installed daily backup script includes both Clouding credentials
  at their configured paths and that a restore preserves both files.
