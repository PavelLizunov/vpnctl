# One-link Hysteria2 device profile

## Intent and invariants

A user with applied Hysteria2 access can import one URL into sing-box 1.13+
and choose an exit manually. The existing native fragment has no TUN and
remains unchanged. No new credentials, storage, auto-selection or alternate
authorization path. Preserve the existing generic, app, stock and Mihomo bytes.

## Interface and data

- Both subscription endpoints accept an opt-in `?format=sing-box-tun`. Reuse
  stock rendering, client-version gating, token and audience policy. Include
  only direct, visible, permitted Hysteria2 grants with an observed SPKI pin,
  a successful deploy since grant and no pending user deploy. Never expose a
  disabled, suppressed, chained, unpinned or ungranted route.
- Return 200 application/json, private/no-store. Use one auto-routed strict
  dual-stack TUN, manual proxy selector, DNS through the chosen exit, the
  configured public UDP port and verified server key. No URL test or automatic
  switching. With no usable exits, return a device profile rejecting traffic
  with no server credentials, including for old sing-box clients that cannot
  validate a pin. SPKI uses the native sing-box array of base64 SHA-256 values.
  Preserve rejection of unknown format names.
- On Delivery, recommend the exact device URL and QR when a usable Hysteria2
  route exists and the ordinary artifact would have no renderable applied
  route. Keep existing recommendation and offer the device link separately
  for mixed users. Reuse recipient-scope and deployment gates. No false ready
  indication or new device link for unready or disabled accounts.
- On a repeat deployment, a fully installed Debian package held by vpnctl
  passes the same executable and version checks as an unheld package. Avoid
  repeating repository updates on memory-limited nodes when granting access.
  Repair missing, outdated or partially installed packages as before.

## Verification

- Check byte compatibility, valid and missing pins, pending grants, disabled
  access, older clients, explicit device format on both paths and QR/copy URL.
- Import the real served profile in a temporary network namespace. Verify DNS,
  HTTPS, IP and country for every new exit without modifying host routing.
