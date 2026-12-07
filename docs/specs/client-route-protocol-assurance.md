# VLESS assurance on the affected client route

## Intent and invariants

Run scheduled VLESS+REALITY transfer checks from the same client route as
automatic replacement’s outage probe. Each template uses a dedicated probe
identity granted to one node. The controller reports the control failure
separately from VPN transfer failure. Keep existing local assurance templates
and the automatic replacement policy compatible.

## Interface and data contract

- The bundled runner and template installer accept engine `client-route`.
  The private template contains `profile` (one VLESS+REALITY URI), `ssh_port`
  and `route_ipv4` in `config`. The existing file name binds target and
  protocol. The URI target and effective TCP port must match the request.
- Ask the configured `VPNCTLD_SERVERSCAMP_HELPER` to verify the affected
  route with `outage`, then test a single `verify` transfer on that route.
  Require an executable trusted helper, matching route, positive control and
  a valid acknowledgement. Use one combined deadline below the daemon’s
  30-second runner timeout. Produce a single bounded result with safe failure
  codes. Pass probe credentials on stdin only.
- The existing poller schedules the profile, records a verified transfer
  only on helper success, and distinguishes unknown control, target TCP
  timeout, and VPN transfer failure. Install the template for each
  opted-in node using the existing installer. Refresh its endpoint binding
  after a node’s address changes.

## Verification

- Fixture checks cover successful transfer, wrong route, incomplete control,
  failed transfer, target mismatch, and compatibility with existing engines.
- Where a dedicated identity and affected route are ready, verify a scheduled
  result after installing the template. Use Dune and Flint as the first nodes.
