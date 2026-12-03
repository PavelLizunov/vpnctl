# Spec: VLESS gRPC over authenticated TLS

## 1. Intent & Invariants

- What: add an opt-in native sing-box `vless+grpc` protocol for nodes with a
  public-trust TLS certificate. Users with a grant receive it through their
  existing `/sub` and VPNRouter subscriptions; no existing profile changes.
- Invariants: authenticated TLS only, using an operator-supplied PEM chain and
  key with ALPN `h2`. No REALITY, no `xtls-rprx-vision` flow, no insecure or
  self-signed trust bypass. The TCP port defaults to 8445 and is configurable;
  the gRPC service name defaults to `vpnctl` and is configurable. Users are
  the existing per-server UUIDs of enabled grants. A protocol-specific denial
  excludes that user from both the inbound and profile delivery. Existing
  subscription bytes for other protocols stay unchanged.

## 2. Interface / Data Contract

- Protocol id `vless+grpc`, registered once in `crates/kernels/src/registry.rs`
  and supported by the `sing-box` kernel.
- Per-server secrets: required `vlessgrpc.domain`, `vlessgrpc.certificate`,
  `vlessgrpc.key`; optional `vlessgrpc.listen_port` (default 8445) and
  `vlessgrpc.service_name` (default `vpnctl`).
- Protocols tab form posts `domain`, `listen_port`, `service_name`,
  `certificate`, `key` to `/admin/servers/{id}/vlessgrpc-config`. A blank PEM
  pair keeps the stored pair. A changed save writes the audited action
  `server.vlessgrpc.set` and marks the server pending deploy; identical saves
  do not audit. Enabling the protocol validates the endpoint, rejects the SSH
  port, and rejects an inventory-reserved port.
- Native sing-box render: a `vless` inbound with inline `tls`
  (`alpn: ["h2"]`) and `transport: {"type":"grpc","service_name":...}`, and a
  matching `vless` client outbound. `effective_listen_ports` owns the configured
  TCP port for deploy and firewall reconciliation.
- Standard share URI:
  `vless://<uuid>@<host>:<port>?encryption=none&security=tls&sni=<domain>&type=grpc&serviceName=<name>&alpn=h2#<user>`.
- VPNRouter publishes the same URI through the existing extra-protocol
  collector, labeled `gRPC`, without altering other profiles.

## 3. Verification Checklist (Definition of Done)

- [ ] Happy path: inbound, client JSON and share URI are pinned byte-for-byte;
      a custom port and service name propagate to all three surfaces.
- [ ] Edge/Failure case: missing or malformed PEM, non-DNS hostname, invalid
      port, invalid service name, disabled/invalid-UUID users, SSH-port and
      reserved-port conflicts are rejected; repeated identical form saves do
      not audit.
- [ ] Tests passed on the designated target: focused protocol and admin tests
      run; full CI gates run in GitHub Actions.
