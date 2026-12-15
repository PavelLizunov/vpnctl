# Operator VPN checks

## Intent and invariants

Show the last operator-confirmed VPN transfer result beside the automatic TCP
and UDP observations on the dashboard, server list and status tab. A port check
alone cannot confirm transfer, a failure cannot prove censorship, and a working
relay says nothing about direct IPv4. Keep client names, delivery, routes,
grants, alerts and automatic suppression unchanged.

## Interface and data

The authenticated server status form posts to /admin/servers/{id}/vpn-check.
Choose direct, partial, relay only, IPv6 direct with IPv4 unavailable, failed,
provider-confirmed stopped, or clear. The optional one-line explanation is
limited to 120 characters and is visible to the operator and audit history.
Each recorded check is one server.vpn_check event. Match the inventory endpoint
and previous revision when saving. A stale form cannot overwrite a newer check.
Show the recording time in the display timezone. After 24 hours retain the last
result with a neutral prompt to check again. Empty or invalid data never yields
a positive result. This form records observations and starts no network probes.

## Verification

Exercise all choices, stale and concurrent submissions, escaping, invalid input,
missing servers and changed endpoints. Verify the three admin surfaces, Russian
and English labels, clear and audit behavior. Confirm existing TCP/UDP evidence
remains visible. Rollback requires only the previous release, with no migration.
