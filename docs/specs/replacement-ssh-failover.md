# VPS replacement through an SSH gateway

## Intent and invariants

- ServersCamp can verify its source host over an existing pinned SSH gateway
  when the controller cannot connect directly. This is a management route.
  Automatic starts still require a confirmed outage from the approved client
  network, an approved provider resource and quote, and the existing traffic,
  retry, and recovery checks.
- A gateway with an enabled provider policy can itself be replaced. Clients
  retain their grants and SSH dependents keep referring to the gateway's
  inventory ID. VPN client detours still block replacement of their entry.

## Interface and data contract

- ServersCamp source verification tries direct SSH, the configured gateway,
  then other inventory gateways. Accept a gateway only after a deploy-key
  login to the pinned source through the pinned gateway. Exclude self, same
  address, nested routes and invalid pins. A fallback is scoped to this check.
- An existing automatic ServersCamp policy remains valid when only its source
  SSH gateway setting changes. Endpoint, provider binding, host pin,
  approved probe route, price and replacement mode retain their checks.
  During an outage the approved provider binding can identify a previously
  verified source when SSH is unavailable on every route. An observed pin
  mismatch on the source prevents replacement.
- A candidate that replaces a gateway must prove off-host SSH forwarding to
  a pinned node and reach any dependent still accessible via direct SSH or
  the old gateway. Before one-slot deletion, the job records which dependent
  nodes can use the old gateway. The candidate must reach those dependents
  before cutover. The same snapshot supplies the dependent SSH endpoints
  for the probe and the inventory revision for cutover. The inventory method `commit_serverscamp_cutover` accepts
  `ServersCampCutover.forwarding_verified`. It returns false and makes no
  mutation if a dependent SSH node exists and proof is missing, or if a
  dependent's SSH endpoint, key or gateway changed since the revision used
  for verification. With proof and a direct candidate it swaps the endpoint
  and pin under the existing ID.
  Replacement candidates still require a working direct management route.
  Individual dependent servers can be unavailable during gateway recovery.

## Verification checklist

- [ ] Direct source, configured gateway and fallback gateway cases.
- [ ] Reject self, nested and unpinned routes. Preserve source identity checks
  when a policy's SSH gateway changes.
- [ ] Gateway cutover rejects missing forwarding proof and preserves SSH
  dependents, their endpoint resolution, and existing subscription identities.
- [ ] Existing client detour, provider and one-slot recovery guards pass.
