# Automatic ServersCamp replacement

## Intent and invariants

An operator can enable automatic starts for an eligible node from its
replacement page. Enabling verifies the original provider VPS ID against pinned
SSH while the original is reachable. ServersCamp can verify the source through
a working SSH gateway. The policy approves the current plan,
image, credential fingerprint and price. ServersCamp offers parallel or
one-slot mode. One-slot approval covers deleting the original and the resulting
outage. [Clouding](clouding-replacement.md) and
[Serverspace](serverspace-vps-replacement.md) use parallel mode. A quota error
in parallel mode does not change the approved mode. An approved gateway can
itself be replaced under its own policy. See
[SSH gateway replacement](replacement-ssh-failover.md).

Every two minutes, a trusted helper first verifies its direct egress and then
checks SSH and every configured TCP VPN port on the original IPv4 from the
client route. Three consecutive all-timeout rounds are required. Control
failure, a port answering or refusing the connection, no configured VPN
ports, or recent recorded activity resets the evidence. Traffic in the last
six minutes is reported as active, observed zero, or missing. Missing samples
are never described as zero. The provider must still report the bound VPS
running. The worker rechecks the trigger before sending a paid order alongside
the original or issuing a one-slot delete. If the trigger clears before an
order or deletion intent, the worker cancels and restores any held DNS and
subscription delivery. One-slot deletion records its intent and sends the
request in the same worker step. After an uncertain deletion, the worker
keeps delivery held and checks for confirmed release of the slot. The job
can continue when both the provider and DNS confirm the old endpoint is gone.

## Interface and data contract

- Policy is off until enabled. Disabling stops future starts. The existing
  job page controls an already queued or running job.
- The dashboard Fleet row shows whether auto-replacement is enabled, off
  or unavailable, below the node's name. The enabled and off states link
  to the node's replacement page.
- A SQLite transaction ties the still-enabled policy to a single existing
  replacement job, a one-hour interval between automatic starts per node,
  a cap of three automatic starts per node in a rolling 24-hour window, and
  a durable warning. A persistent outage at the cap or a stopped job also
  sends an alert. Start notification reports the route, repeated SSH/VPN
  timeouts, traffic evidence and approved mode. The configured Telegram alert
  sink and Admin alerts both use that row. Automatic starts use the same job,
  publication, candidate checks and verified snapshot as manual starts.
- The probe JSON action `outage` requires `ip`, `ssh_port` and `vpn_ports`.
  It returns `control_ok`, `route_ipv4` and `all_timed_out` after a positive
  direct control. Set `"outage_probe": true` only in the affected-route helper's
  configuration and forward the action there from a custom launcher. The
  working route is bound to the policy at enrollment. A missing or changed
  response leaves the node untouched.

## Verification

- Check enabled, off and unavailable states in the Fleet row.
- Prove that idle, an unreachable verifier, TCP refusal, recent activity,
  ambiguous identity and a single failed round cannot queue a job.
- Prove job, alert, cooldown and daily cap commit together and survive restart.
  Prove a concurrent start or changed policy cannot create a second job.
- Prove a ServersCamp source with a configured SSH gateway and a direct client
  route can enable a policy, read it back and queue a job. Clouding and
  Serverspace still require direct SSH for automatic replacement.
- Confirm live Admin opt-in, affected-route control and the configured alert
  sink. Use fixtures for the destructive provider path. A live test on the
  sole serving VPS would cause an outage.
