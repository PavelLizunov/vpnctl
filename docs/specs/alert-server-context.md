# Current server context on alerts

## Intent and invariants

An operator can identify the affected server after a rename. Resolve context
using the alert's stable inventory `ServerId` or the originating server's ID
for a fresh delivery. The alert payload still describes the original event.

## Interface and data

- Admin alert rows and Telegram initial, retry, and recovery messages show the
  current display name, technical ID, address, local GeoIP city or country when
  known, configured hoster, and recorded amount, currency, and billing period.
  Telegram digest uses the same fields on each server alert line.
- Keep a recorded zero amount visible. Omit unavailable metadata and fall back
  to the existing server-label convention when the inventory row is unavailable.
  The context excludes billing links, notes, and credentials.
- Global server search matches current and preserved legacy names, hoster,
  stable ID, and address. Results show the current display name and stable ID.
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
