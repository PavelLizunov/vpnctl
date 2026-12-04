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

The current runbook uses the provider API and existing vpnctl Web actions.
The proposed Web action starts one persisted replacement job per node and
serializes allocation against the same provider account. It shows the plan,
slot mode, expected outage and stage before starting. Restart or repeated
submission resumes the same job and reconciles provider state before another
mutation. An unavailable candidate leaves the job paused with the failed
check visible. Monitoring may flag a candidate for operator review.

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
