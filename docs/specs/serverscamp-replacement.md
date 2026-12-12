# ServersCamp Simple VPS replacement

## Intent and invariants

Restore a node when its IPv4 has stopped working from the affected client network.
Check the existing VPN transport from that network, an independent route with a
working control target, and the provider's VM state. A single failed SSH or ping
probe cannot establish an address block. Route platform suspension, unpaid state
and protocol faults to their own recovery actions.

ServersCamp assigns the IPv4 on creation. Reinstall, restart and resize preserve
it. Simple VPS currently offers Bucharest only. Simple VPS bills hourly, including
stopped instances, starting at creation. Creating one requires a balance that
covers a full plan month. On `vps-std-1g` at €1.50 per 720 hours, 14 days cost
€0.70 before extras. Budget €2.20 before extras to cover those 14 days and leave
the €1.50 minimum for the next creation. The standard €10 trial credit expires
in ten days, so check its expiry when budgeting for two weeks.
[Simple VPS reference](https://serverscamp.com/docs/products/vps/reference) ·
[Region](https://serverscamp.com/docs/looking-glass) ·
[Trial terms](https://serverscamp.com/docs/trial-accounts)

## Current runbook

1. **Preflight.** Match the account, provider VPS ID and current IPv4 via the
   VPS list. Confirm the plan, image, stock, balance, quota and DNS access.
   Capture the node's protocols, visibility, grants, per-grant UUIDs and overrides,
   display settings, routing dependencies, DNS and recoverable credentials in the
   protected inventory/archive. Verify the applicable restore path for destructive
   steps.
2. **Provision.** With a spare slot, create the replacement beside the old VPS.
   With one slot, confirm the outage, hide the old endpoint, and check that
   fresh subscriptions exclude it before deleting the VPS. Previously imported
   profiles may still need a refresh. Deletion removes its disk and provider
   backups. Wait for its detail to return 404 and for the list and quota to
   release the slot. Keep the old inventory record until cutover is verified.
   Before create, record the account, unique requested VPS name, UTC request
   time, parameters and `Idempotency-Key`. Save the returned `vps_uuid` and poll
   for `running`. On an ambiguous response, reconcile the VPS list against
   the recorded attempt. Within 24 hours replay only the same body and key.
   After 24 hours, resume only from a uniquely identified candidate or stop
   for reconciliation before another paid request.
   [Create](https://serverscamp.com/docs/products/vps/api/create) ·
   [Delete](https://serverscamp.com/docs/products/vps/api/delete)
3. **Prepare.** Verify a different public IPv4 and reachability from the
   affected route. Use the vpnctl add-server wizard, pin the SSH host key and
   verify the deploy key on the controller's actual route. Give a mini-tier
   node the display name `<callsign> mini` and set the uniform sing-box cap
   to 30 Mbit/s per user. On the tested three-protocol setup, this cap applies
   to REALITY. XHTTP and the separate WebSocket backend have no cap from this
   setting. Recreate the source's enabled protocols with subscriber visibility
   off. Verify the operator-controlled profile before publishing. Migrate the
   exact grant scope, preserving supported per-grant identities and overrides,
   then redeploy and check the applied grants. Keep user subscription tokens.
   [Provisioning and grants](operator-provisioning-delivery.md) ·
   [Per-user bandwidth](user-bandwidth.md)
4. **Verify and retire.** From the affected route verify the handshake and
   traffic for every future visible transport. On the probe client only,
   resolve existing protocol hostnames to the candidate IP while keeping
   the production hostname and SNI. For HTTPS or WebSocket, stage a valid
   certificate for that hostname first, for example with ACME DNS-01.
   Switch the public DNS record only after those probes pass. Publish the
   verified replacement and hide the old endpoint. Reload using
   existing subscriptions and verify expected access, exclusions and absence
   of the retired address. Restore previous DNS and visibility after a failed
   cutover if the old VPS still works. Move routing dependencies. With a spare slot,
   delete the old VPS after this check. Remove the old inventory record last.
   Verify absence from both the provider VPS list and vpnctl.

If create returns `402`, replenish the balance. A documented `403` quota
error, or a `409` with a quota error in the response, requires slot
verification. A `409` stock error calls for a stock recheck. A `409` on
delete means the VPS is busy; recheck its state before retrying.
On any failed check after creation, including a repeated IP, unreachable
route, TLS/transport failure or grant mismatch, keep or take the candidate
out of user delivery and pause. Show its current hourly cost and give
the operator a choice to retain it for diagnosis or delete it by UUID and
confirm slot release. Repeated failures from the same network warrant a
wider routing or prefix check before paying for another attempt.

## Web automation contract and verification

In Setup → Replace ServersCamp VPS, an authenticated operator selects whether
the account has room to create in parallel or must release the old slot first.
The confirmation is bound to the original IPv4. The controller owns the job
and shows the plan, current step and any required action. The browser may close.

The job persists in SQLite and serializes provider allocation. The first
replacement verifies the existing node with the controller deploy key and
the inventory SSH fingerprint. Later replacements require its saved provider
UUID to match the provider's record for the current IPv4. The provider UUID,
create attempt and candidate are recorded in SQLite. Account tokens and client
credentials are read separately from their configured sources. A repeat
request or restart reconciles the same order before another mutation. If the
credential file changes during an active order, the job pauses until the
original credential is restored, keeping retries in the original account.
Each order has a unique provider name containing `mini` and 48 bits from its
request ID. The name fits the ServersCamp limit of 24 characters. After an
explicit name validation rejection, an older 28-character attempt can receive a
new name and `Idempotency-Key` only when the provider list contains neither the
recorded name nor its 24-character truncation. The existing node's display
name and bandwidth settings are carried forward. Before sending or replaying
a create request, vpnctl reconciles the saved attempt and rechecks the quoted
price. In parallel mode it also rechecks the original VPS. If the 24-hour
retry window expires, the operator enters the exact attempt name and confirms
that no VPS exists and no pending request can create one. The form requires
an explicit choice with no default. A new paid order always needs separate
approval, including when a one-slot job holds delivery. Closing the attempt
is available only without a hold. The handler rejects an implicit submission,
a stale attempt or multiple choices after decoding form keys. It reads the
provider list again before acting.

After confirmed one-slot removal, a legacy automatic job missing the saved
VPN ports keeps the subscription hold. When no order intent exists, Admin
shows the attempt, plan and price and requires an unchecked purchase approval.
Resume cannot grant it. Approval applies to that attempt and quote only.
The worker still reconciles the provider list and verifies the account,
inventory binding, deploy key, price, stock and balance before ordering.
An existing order keeps its read-back and idempotent retry path.
A fresh verified inventory snapshot precedes destructive work. On a controller
that needs a separate recovery destination, set `VPNCTLD_SERVERSCAMP_SNAPSHOT_DIR` to an
existing absolute directory owned by the daemon account with mode `0700`.
Each replacement verifies its inventory copy in isolation and atomically
publishes `last-verified.db` in that directory. The backup scheduler continues
using `VPNCTLD_BACKUP_DIR`. The one-slot job suspends
subscription delivery before retiring the VPS. For WebSocket it also removes
the old A record and checks that the configured probe resolver has stopped
returning it before requesting deletion. The job saves the record settings
to recreate it at cutover. Cancellation before the VPS deletion intent
restores the record and delivery while the original VPS still owns its address.
If DNS suspension or a subsequent check fails before intent, preserve the
reason and queue DNS restoration for both manual and automatic jobs. Retry
restoration in the background while delivery stays held. Release the hold
only after verifying the original VPS and DNS. A stale worker cannot cancel
a deletion intent committed by another worker.
Before sending a manual one-slot DELETE, vpnctl confirms the original VPS
is running or stopped and rechecks the approved price, stock and account
balance. This check also applies when resuming a saved deletion intent. An
already deleting or absent VPS is reconciled through provider read-back.
A failed check after intent preserves the intent and the subscription hold.

Deploy with the existing server ID and settings against a pinned candidate
transport. Prove the declared transports on the configured probe route.
Commit the endpoint and pin only while the rendered inputs are still current,
in the same transaction as the stage and audit. The original ID, protocol
credentials, grants, exceptions, caller-visible labels and topology stay in
place. A failed verification leaves the job paused with the failed step
visible. Enable [automatic starts](serverscamp-autoreplacement.md) on the
same page to queue a replacement after a corroborated client-route outage.
The job records DNS intent before PATCH. Before moving back to staging, it
verifies the original address on the probe resolver if the A record still
points there. After DNS changes, it restores the old address if the original
VPS is still running there. Otherwise it withdraws the candidate's A record
and checks the probe resolver before allowing candidate cleanup. If a
temporary probe credential remains after a failure, the background job
retries removal against the pinned candidate.

Configure `VPNCTLD_SERVERSCAMP_TOKEN_FILE` with a daemon-readable account token
file. Release deployment installs the verifier at
`/opt/vpnctl/serverscamp-replacement-probe.py`. Set
`VPNCTLD_SERVERSCAMP_HELPER` to a root-owned executable when the probe route
requires a different entry point. The bundled verifier reads configuration from
`VPNCTLD_SERVERSCAMP_PROBE_CONFIG` or `/etc/vpnctl/serverscamp-probe.json`.
Use a probe running on the affected client route and configure its expected
direct public IPv4 and HTTPS address-echo service. The probe confirms routed
egress from the candidate. Treat that result as evidence for the tested route.
For WebSocket, configure the managed, DNS-only Cloudflare A record and
lego v4 for DNS-01 ACME. Staging verifies the existing hostname against the new
IPv4 before publishing that address. After DNS cutover, the probe checks
traffic using the public hostname and Caddy's automatic certificate
configuration before the old VPS is retired. The action supports root/22 nodes
with REALITY, XHTTP and WebSocket. The source can use a pinned SSH gateway.
The candidate requires a public IPv4 and direct SSH. Reject unsupported
client routes, protocols and XHTTP/WS per-user exceptions during preflight.

- The 2026-12-04 production run verified the one-slot quota failure, deletion,
  new IPv4, deploy-key login, migration of the original grant scope, the REALITY
  cap, egress on REALITY/XHTTP/WebSocket, and removal of the old inventory
  entry after an isolated restore check. The prior direct-path issue was
  observed; a subnet-wide block was not established.
- Before shipping the Web action, test spare-slot and one-slot flows,
  ambiguous create responses and restart before/after deletion and creation,
  same or unreachable IPv4, exhausted balance or stock, DNS/TLS failure,
  and unchanged user entitlement when cutover is interrupted. Verify release
  with the target client networks and subscription formats.
- Test quote drift after DNS suspension, recovery retries with a recorded
  manual error, and failed checks racing a committed deletion. Verify that
  Enter alone cannot authorize a paid retry in either slot mode and that the
  server requires the exact attempt, absence confirmation and explicit choice.
- After a legacy one-slot deletion, verify the hold survives restarts and
  generic Resume. Reject stale approvals and duplicated choices, including
  percent-encoded names. Verify that quote or identity drift prevents a POST
  even after explicit purchase approval.
