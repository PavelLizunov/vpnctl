# Serverspace vStack VPS replacement

## Intent and invariants

An operator can replace an existing Serverspace VPN exit and allow future
automatic starts from the same Admin page. Keep the original VPS serving
until a new VPS in the same project and location passes direct pinned SSH
and the configured VPN probe. Keep the logical server, name, grants,
credentials, subscription tokens and billing record at cutover.

The supported profile is a Linux VPS with one
default boot volume and one public shared IPv4 interface. A saved quote
binds the original VPS, image, CPU, RAM, boot size, bandwidth, SSH key,
project credential and exact EUR monthly equivalent billed every ten
minutes. Recheck provider snapshots, backup service, restore points and
recorded profile before purchase and removal. Paid replacement requires
room for two VPS instances. A provider quota rejection leaves the original
serving.

## Interface and data contract

- Use the shared replacement job, recovery snapshot, automatic outage
  evidence, start limits and subscription cutover. Serverspace uses
  parallel replacement only. The Fleet state reflects its saved policy.
- A source can use a single pinned SSH gateway with a direct VPN client
  route. Changing only that gateway preserves enrollment. Pin the resolved
  route in the job, authenticate the source through it before purchase,
  and reject route drift. Clear the gateway atomically when switching to
  the verified direct candidate. Keep it on failure before cutover.
- Show recent traffic and client-route check results on the enabled
  replacement page. A changed client route requires explicit reapproval
  of the current quote via the enrollment action. A page read never counts
  as outage evidence. Failed reapproval preserves the previous policy.
- Record the create intent and unique attempt name before the one paid
  request. Save a returned task ID even if the server ID is absent.
  Reconcile via that task and complete inventory read-back. A candidate
  must match the name, profile and imported key before its endpoint can
  be staged. An inconclusive response keeps the saved attempt open. Admin
  can close a definitively rejected request after complete absence read-back,
  or a failed or canceled create task after that read-back and 24 hours.
  If read-back finds the exact candidate after a rejection, Admin exposes
  its identity for inspection or discard and pauses before staging.
- After cutover, verify the active candidate and exact original identity
  again. Record removal intent before the DELETE. Read any accepted task
  and require disappearance from both detail and complete inventory
  before completing the job. Ambiguous removal remains available for
  Admin reconciliation.

Provider endpoints and task envelopes follow the
[Serverspace vStack API contract](https://api.serverspace.io/docs/ru/v1/openapi.json).

## Verification

- Check approval and drift for project, price, profile and recovery data.
- Exercise both hoster spellings, pre-existing direct approval, pinned
  gateway changes, client detour rejection and direct cutover.
- Simulate task-only, lost create response, ambiguous removal and provider
  rejection. Verify the original serves until a confirmed cutover.
- Verify that cutover uses the existing inventory identity and leaves
  both subscription credentials and metered billing intact.
- Verify Admin enrollment and a healthy affected-route control in prod.
  Exercise the actual provider writes in HTTP fixtures.
