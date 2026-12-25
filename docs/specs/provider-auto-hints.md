# Provider hints for verified Auto selection

## Intent and invariants

Help the official client decide which eligible route to check first. Never count unknown,
unverified or ambiguous outcomes as a failure. Keep the independent dashboards and
rate limits. No new requests, persistent records, user identifiers or per-user
decisions. No effect on grants, protocol visibility, mandatory relays, failover
of managed servers, billing, alerts or config bytes. A client must still verify
the chosen exit. Neither report consent is required to receive a hint.

## Data contract

Use the already resolved, trusted peer IP only to determine a nonzero local GeoIP
ASN. Omit hints on missing ASN, fleet/controller egress or uncertain attribution.
Group by ASN, direct IPv4 server code and protocol. Treat manual and periodic
outcomes separately. Only direct VLESS (vless), grpc, ws, xhttp, hysteria2 and
tuic qualify. Probes are limited to direct vless. For each source count verified
and failed outcomes in the current and preceding three UTC quarter-hours of this
UTC day. Require five decisive observations across at least two quarters. At
least 80% verified favors earlier checks, at least 80% failed favors later
checks. Strong opposing sources cancel. A single device may contribute several
observations. Bounded in-memory counters clear on restart or UTC day change.
Late older submissions cannot roll counters back.

On a successful authenticated VPNRouter subscription refresh with capability
auto-hints-v1, optionally add X-VPNRouter-Auto-Hints only for directly rendered
profiles. Value is v1 followed by at most 48 semicolon-prefixed entries of
the form <node>:<protocol>:+ or <node>:<protocol>:-. Node is the existing
lowercase 64-hex server address code. Do not include counts, network labels,
IP addresses or unissued endpoints. Never emit an empty hint header. Retain
private no-store and Vary. Leave old clients, links and bodies byte compatible.
Clients discard hints within five minutes, on network change or refresh. Ignore
malformed or conflicting data. Roll back by removing the header.

## Verification

Test minimum counts, conflicting sources, expiry, missing and wrong networks,
unsupported routes, newly issued addresses, deduplication, disclosure bounds,
auth, both subscription families, preserved bytes and unchanged fallback.
