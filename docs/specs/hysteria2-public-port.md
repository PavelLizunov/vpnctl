# Hysteria2 on a forwarded UDP port

## Intent and invariants

A server with a shared public IP can receive Hysteria2 on an assigned external
UDP port. The provider forwards it to UDP 8444 on the guest. Keep the guest
listener, firewall, SSH, other protocols, identity, authorization, certificate
pinning and client compatibility rules unchanged. No database migration or
provider credentials are required.

## Interface and data

- Store the optional per-server setting as `hysteria2.public_port` in the
  existing server settings map. Empty or absent means 8444. Trim surrounding
  whitespace. Accept only ASCII decimal digits with numeric value 1–65535.
  Invalid persisted values must fail client rendering without echoing input.
- The client-facing Hysteria2 `server_port` uses that value. Existing native
  sing-box and Mihomo subscriptions must honor the forwarded port only for
  users and clients already eligible for this protocol. Preserve the existing
  lack of standalone URI and never expose an unpinned fallback.
- In the existing QUIC settings on the server protocols page, show the optional
  external UDP port only when Hysteria2 is enabled. Submit
  `hysteria2_public_port` to the existing `quic-tls-config` action. Omitted
  fields are preserved. Empty or default port restores the default. Reject
  invalid input before saving either setting. Save changes atomically through
  the existing audited settings operation. No audit on a no-op, no node
  deployment for a client-only change. The operator configures port forwarding
  separately at the provider. A subscription refresh picks up the new port.
  The automation equivalent is `vpnctl server secret ID hysteria2.public_port PORT`.
  It uses the same range, reset behavior and client-only audit action.

## Verification

- Byte-level comparison of unconfigured, configured and cleared output.
  Test boundaries, malformed values, isolation between servers and unchanged
  inbound, pins, unrelated protocols and unsupported clients.
- Exercise the localized form, invalid and repeated saves, and both
  subscription encodings. Check delivery on a real assigned port from the
  owner's network without revealing identities, addresses or credentials.
