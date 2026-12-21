# Clouding VPS replacement

## Intent and invariants

Replace the VPS behind an existing direct VPN exit while preserving its vpnctl
server ID, grants, protocol keys, tuning and subscription tokens. Clouding uses
parallel replacement. The old VPS stays published until the candidate passes
SSH pinning, each configured protocol and any DNS/TLS cutover checks. Manual
and automatic replacement can verify the source through one pinned SSH
gateway with a direct client route, and move management to direct SSH after
cutover. Clouding automatic starts strictly require zero VPN traffic. A quota
or price change stops ordering. The existing ServersCamp modes retain their
contracts.

## Interface and data contract

- Set the inventory hoster to Clouding and open the server's Setup page to
  quote a replacement or enable automatic starts. The quote binds the
  provider VPS ID, flavor, image, disk, public firewall policy and hourly
  price. The existing outage monitor, Telegram queue, cooldown and daily cap
  apply. VPS names use the existing unique name containing `mini`.
- A source using an SSH gateway must be a VPN exit with a public IPv4, root
  SSH on port 22 and a direct client route. The quote records the inventory
  gateway and both host pins. The controller verifies deploy-key access along
  this route before recording the paid order intent, including for an already
  bound VPS. A change to the approved source, gateway or client route stops
  progress. Changing only the inventory gateway preserves an existing
  authorized automatic policy; the changed gateway and both host pins are
  verified again before the next paid order.
- Automatic starts require three consecutive SSH and VPN timeouts on the
  approved direct client route and port set, strict zero VPN traffic, the
  approved provider identity and price, and a free slot. The replacement page
  shows recent traffic and a manual client-route check. A changed client route
  requires explicit reapproval of the current quote; a page read never counts
  as outage evidence.
- Candidate SSH always connects directly. For a source with a gateway, cutover
  also requires the controller to reach the pinned candidate by deploy key and
  connect directly to every declared effective TCP port. REALITY and XHTTP
  declare their public service ports, and WebSocket declares its public front
  port. An empty port set fails verification. The real VPN route probe still
  applies. A failed cutover check keeps the original endpoint and allows the
  operator to resume or discard the candidate. Successful cutover clears the
  original node's gateway in the same inventory transaction that switches the
  endpoint and provider binding. Recheck direct SSH, TCP and client routing
  before every retirement DELETE, including an authorized retry. A failed
  retirement check can be resumed in Admin. Provider read-back can continue
  without a new SSH or TCP check.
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
  (`VPNCTLD_SERVERSCAMP_SNAPSHOT_DIR` when configured). Optionally set
  `VPNCTLD_CLOUDING_REPLACEMENT_HELPER` to an absolute path to a trusted
  executable for manual Clouding route preflight, VPN probes and WebSocket TLS
  checks. It uses the bundled helper's request protocol and probe config.
  When preflight receives a WebSocket hostname, it must also confirm the
  hostname has a single DNS-only A record pointing to the original IPv4, has
  no AAAA or CNAME records, and return the original A record for cutover.
  When the override is unset, those checks use the shared helper. DNS changes
  and read-back, certificate staging, automatic outage checks and ServersCamp
  always use the shared helper. See the [shared probe and snapshot
  setup](serverscamp-replacement.md).
- Clouding creates a server asynchronously. Commit the order intent before
  the single POST. Reconcile by the unique attempt name and matching flavor,
  image and disk, or by the exact server ID in the response. The API does not
  document idempotent order replay. After 24 hours an operator can close an
  unresolved order by entering the exact attempt name and confirming in the
  original account or with support that no pending request can produce a VPS.
  vpnctl checks the complete provider list for that attempt again before
  closing it. Release the old VPS after candidate verification and confirm
  removal through provider read-back. Keep provider request and audit data free
  of raw tokens.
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
- Exercise gateway and target pin drift, automatic gateway start and enable,
  strict zero traffic, rejection of invalid routes or client detours, direct
  SSH or service-port failure, route-change reapproval, and atomic clearing of
  the gateway on cutover.
- Verify Admin and controller probe access with installed artifacts before
  enabling a live automatic policy. Check manual Clouding helper selection and
  shared fallback; automatic Clouding outage checks always use the shared
  helper.
- Verify the installed daily backup script includes both Clouding credentials
  at their configured paths and that a restore preserves both files.
