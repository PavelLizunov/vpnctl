# Optional direct IPv6 for a chained VLESS Reality exit

## Intent and invariants

Offer a separately selectable, operator-tested IPv6 path in the same subscription.
Keep the original entry, default selection, SSH route, primary address, deploy
revision, grants and credentials intact. This is opt-in per target. Never publish
the alternate unless the original chain is eligible in the same response.
A failed primary TCP probe does not measure this independent IPv6 path.

## Interface and data contract

- Setup posts a public unicast IPv6 literal and revision to
  `/admin/servers/{id}/direct-ipv6`. Empty address removes the option.
  Reject stale edits. Store `observed.vless.direct_ipv6` bound to the primary
  endpoint, SSH fingerprint and entry. Changing the entry clears it atomically.
  Audit only actual changes and never log profile credentials.
- Emit an additional “IPv6 VLESS” profile after its chain in sing-box, Mihomo
  and VPNRouter with detour-v1. Retain every Reality parameter and per-grant UUID.
  The alternate has no dialer, outbound ID or detour. Bracket only URI hosts.
  Clients without chain support retain their original bytes.

## Verification checklist

- Verify opt-in, invalid addresses, stale forms, unchanged deployment revision,
  no-op audit, entry removal, denied entry and hidden target.
- Compare full response bytes before and after removal. Check exact URI and JSON
  additions, unchanged selector default and Mihomo dialer references.
- After release, verify real traffic via both routes, including IPv4-only access.
  Clear the option on failure and refresh subscriptions.
