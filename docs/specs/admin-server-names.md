# Operator server identity

## Intent & invariants
- Identify the rented node by its configured hoster and address in availability,
  fleet summaries, the server quality ranking, inventory, server details,
  search, billing, traffic and server alerts. Show the current panel name as a
  secondary reference for matching client labels. Compatibility modes may keep
  an earlier client name.
- Keep stable IDs in URLs, forms and data attributes. Grants, keys, inventory
  IDs, subscription bytes and all monitoring and delivery policies stay intact.
- User access and delivery pages retain their client-oriented labels and links.

## Interface / data contract
- Blank and generic providers yield an address-only primary label. The address
  is the configured IPv4, IPv6 or DNS name. Bracket IPv6 when displaying an SSH
  port. The topology links keep naming the same peers.
- The plain-text traffic selector shows the same context and any active usage
  coefficient. It submits the technical ID and preserves it in period links.
- Setup uses the same plain-text labels in SSH jump host and client entry
  options. The forms submit the stable IDs and retain their candidate filters.
- The existing search continues to match current and preserved names, hoster,
  address and ID. The label resolver and HTML escaping remain shared.
- Operator-requested renames remain explicit audited configuration changes,
  separate from the UI behavior. They change only the existing name field;
  clients get its current value on subscription refresh.

## Verification
- HTTP checks distinguish two nodes at one hoster by address, keep their links
  stable, and preserve escaped custom labels, fallback and IPv6 formatting.
- Existing subscription compatibility tests remain byte-identical; UI rendering
  creates no mutation/audit and preserves all grants and credentials.
- Independent diff review and mandatory local/CI gates; production shows the
  intended names consistently and any display-name mutation is audited.
