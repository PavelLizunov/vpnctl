# Voluntary connection reports for VPNRouter

## Intent and invariants

Use opt-in connection outcomes as a separate operator signal. New and upgraded
clients start off. Consent belongs to the local device, outside imported
profiles. Explain the payload and destination before enabling and keep a
visible off switch. No diagnostic probes are started by the reporter.
Count reports, never infer users, censorship, availability, or replacement
decisions. Reports do not change managed routes, access, billing or alerts. Recent
aggregate outcomes may guide the order of client connectivity checks under
the [Auto hints contract](provider-auto-hints.md).

## Interface and data

The official client posts to `https://ninitux.com/api/v1/vpnrouter/quality`.
Accept application/json (optional UTF-8 charset), up to 512 bytes, no query,
cookie or authorization. Require exactly the following fields, rejecting
duplicates, unknown fields or values, and wrong types with 400. Reject wrong
media with 415 and oversize with 413. Responses are empty and never echo input.

- schema is the integer 1. node is the lowercase 64-character hex SHA-256 of
  the canonical VPN server IPv4 text in UTF-8. It identifies a public server,
  not a person. Never send names, IPs of subscribers, tokens, device IDs,
  connection credentials, individual timings, visited sites or raw errors.
- protocol is vless, grpc, ws, xhttp, hysteria2, tuic, wireguard or other.
  route is direct, relay or ipv6. result is verified (data transferred),
  failed (network failure) or unverified (connected, no proof of transfer).
- Return 204 for a valid report, including an unknown node (discard it).
  Before inventory lookup, allow 60 attempts per source per minute and at
  most 32 concurrent requests. Use a process-keyed hash for this short-lived
  limit, separate from the reports. Return 429 at overload. Count only
  known fleet nodes. Use the trusted peer address transiently for local GeoIP
  country, first-level region and ASN. The observed network can be a VPN exit.
  No raw IPs, user history, persistent identifiers or database writes.
  No external lookups. Keep bounded counters in memory for the current UTC
  day only, cleared on restart. Show overall totals from the first report.
  Suppress network breakdowns below five
  reports per group. Counts do not establish five distinct people.
- Show totals and the eligible breakdown only in the authenticated admin
  dashboard. Untrusted client reports stay separate from active route probes.
  Disable access logging for this exact public path at the reverse proxy.
  No credentials or user-linked log entries. Rollback removes this endpoint
  and discards counters. Existing clients and subscriptions stay unchanged.

## Consent and delivery

The main connection surface displays a text status in both simple and advanced
mode. Opening that control is read-only. The same settings are reachable from
Diagnostics, separate from exporting a support archive or asking the assistant.
Show the recipient, example, scope, source-address caveat and retention before
the user explicitly opts in. Avoid preselected boxes, forced prompts and
repeated requests. Switching off must cancel any pending report. Already
delivered counts cannot be attributed back to a device for withdrawal.

Only consider a user-initiated attempt with an unambiguous official
subscription route. Skip unknown sources, custom and shared free profiles,
automatic background attempts and user cancellations. Capture consent at
start and verify the same consent is still active on send. Disabling and
re-enabling during an attempt does not authorize an earlier report.
Never follow redirects, use account cookies, queue historical attempts or
retry. A blocked receiver cannot delay or fail a connection. A report that
never reaches the controller is missing evidence.

Sample body for the documentation-only server address `192.0.2.1`:

```json
{"schema":1,"node":"37fcff24bf62035b2b08020afc08b4fecd4fcffce57ab23518e3561ff0fe76b9","protocol":"vless","route":"direct","result":"verified"}
```

## Verification

Test strict input, authentication material rejection, unknown target, counting
and threshold, reset, bounded ingestion, missing GeoIP, and admin isolation.
Check consent before and during an attempt, opt-out cancellation, exact bytes,
and ordinary connection behavior with the receiver unavailable.
