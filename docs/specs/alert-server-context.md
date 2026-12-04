# Current server context on alerts

## Intent and invariants

An operator can identify the affected server after a rename. Resolve context
using the alert's stable inventory `ServerId` or the originating server's ID
for a fresh delivery. The alert payload still describes the original event.

## Interface and data

- Admin alert rows and Telegram initial, retry, and recovery messages identify
  the server by configured hoster and address. The current panel name helps
  match a client label. Show local GeoIP city or country when known, and the
  recorded amount, currency, and billing period. Telegram digest uses the same
  server context. Admin links retain the technical ID.
- Keep a recorded zero amount visible. If inventory context is unavailable,
  show the address recorded in an event or a stable reference for follow-up.
  The context excludes billing links, notes, and credentials.
- Global server search matches current and preserved legacy names, hoster,
  stable ID, and address. Results show hoster, address, and the current panel name.
- Subscription fetches without recorded traffic appear as informational in the
  admin panel, including legacy warning rows. They are excluded before the
  Telegram digest limit and from initial sends and retry processing.

## Verification

- Rename a server after opening an alert. Check its current context in the admin
  row, Telegram delivery and recovery, and compact digest.
- Check zero and absent billing, absent GeoIP, escaping, and exclusion of billing
  links and notes. Confirm current and legacy search and literal wildcards.
- Fill the digest window with legacy subscription observations and confirm
  eligible older alerts still appear.
