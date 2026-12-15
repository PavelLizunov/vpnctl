# Optional direct IPv6 for VLESS Reality and gRPC servers

## Intent and invariants

Offer a separately selectable, operator-tested IPv6 path in the same subscription.
Keep the original entry, default selection, SSH route, primary address, deploy
revision, grants and credentials intact. This is opt-in per target. Never publish
the alternate unless its original profile is eligible in the same response.
Direct primaries obey automatic suppression. A failed primary TCP probe
preserves an eligible chain and its independently verified IPv6 path.
If a direct server is also a chain entry, only its original profile can be
referenced by another outbound.

## Interface and data contract

- Setup posts a public unicast IPv6 literal and revision to
  `/admin/servers/{id}/direct-ipv6`. Empty address removes the option.
  The optional protocol field defaults to Reality. Direct gRPC uses its own
  setting `observed.vlessgrpc.direct_ipv6`, revision and form. Preserve TLS
  hostname, ALPN, service name and domain-based primary. Do not publish a
  gRPC alternate for a chained server or in Mihomo.
  Reject stale edits. Store `observed.vless.direct_ipv6` bound to the primary
  endpoint, SSH fingerprint and optional entry. Changing the entry clears it atomically.
  Audit only actual changes and never log profile credentials.
- Emit an additional “IPv6 VLESS” profile after its original profile in sing-box, Mihomo
  and VPNRouter with detour-v1. Use “IPv6 gRPC” in app URIs and “IPv6 VLESS gRPC” in JSON. Retain every Reality parameter and per-grant UUID.
  The alternate has no dialer, outbound ID or detour. Bracket only URI hosts.
  Legacy URI-only responses retain their original bytes.

## Verification checklist

- Verify opt-in, invalid addresses, stale forms, unchanged deployment revision,
  no-op audit, direct and chained primaries, stale edits on a route change,
  denied entry, suppressed direct exit and hidden target.
- Compare full response bytes before and after removal. Check exact URI and JSON
  additions, unchanged selector default and Mihomo dialer references.
- After release, verify real traffic via both routes, including IPv4-only access.
  Clear the option on failure and refresh subscriptions.
