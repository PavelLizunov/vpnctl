# Spec: Mihomo YAML subscription

## 1. Intent & Invariants
- What: add a Mihomo subscription for Omarchy using the existing grants, token validation, suppression, visibility, rate-limit, and access-log path.
- The subscription supplies `proxies`, `proxy-groups` and `rules`. A GUI client
  provides the local proxy/TUN settings; a bare core needs these merged into a
  local configuration with a proxy listener or enabled TUN routing. It is not
  a complete standalone core configuration.
- Hysteria2 and TUIC use pinned native subscriptions. See
  [self-signed TLS pinning](self-signed-tls-pinning.md).
- The canonical public URL `GET /api/v1/sub/{token}` defaults to Mihomo YAML without requiring query parameters, while preserving full compatibility with legacy `?format=mihomo` query parameters.
- Protocol scope includes VLESS+REALITY, permitted TLS VLESS gRPC and VLESS
  WebSocket, pinned Trojan and AnyTLS, and pinned Hysteria2 and TUIC-v5 for
  identified Mihomo 1.19.20+ clients. Each pinned proxy carries the certificate
  pin in `fingerprint`.
  XHTTP, Naive, SS-2022 and WireGuard remain omitted.
- VLESS gRPC and WebSocket are emitted from the existing sing-box client
  profile without changing REALITY. gRPC keeps the exact service name, h2
  ALPN, server name and UUID; WebSocket keeps the exact path, Host header,
  server name, UUID and uTLS client fingerprint. Both keep `tls: true` with
  certificate verification and no insecure skip. Malformed or non-TLS
  profiles are omitted, never emitted partially.
- Distinct server records are never deduplicated by address: an S5 target and its entry remain separate proxies even when both use the same IP.
- A chained target is emitted only with a usable upstream through Mihomo `dialer-proxy`; direct target fallback is forbidden. This applies equally to REALITY, gRPC and WebSocket proxies.
- A direct IPv6 alternate follows the existing direct-IPv6 contract for REALITY and direct gRPC only, preserving every field of the original proxy and its stable unique name. WebSocket alternates are not created.
- A disabled user or a user with no usable proxies receives a valid empty config with `REJECT` as the only member of the `VPN` group and `MATCH,VPN`. Empty sing-box subscriptions use `block` for both DNS and `route.final`. An unknown token keeps the existing `404`.
- No database migration or grant mutation.

## 2. Interface / Data Contract
```text
GET /sub/{token}                              # unchanged legacy sing-box/UA behavior
GET /sub/{token}?format=sing-box              # unchanged
GET /sub/{token}?format=mihomo                # internal/LAN alias (compatibility)
GET /api/v1/sub/{token}                       # canonical public URL (defaults to Mihomo YAML without query)
GET /api/v1/sub/{token}?format=mihomo         # canonical public URL (old query URL compatibility)
Content-Type: text/yaml
```

```yaml
proxies:
  - { name: Iceland VLESS, type: vless }
  - { name: S5 VLESS, type: vless, dialer-proxy: Iceland VLESS }
  - { name: Edge VLESS gRPC, type: vless, network: grpc, tls: true,
      servername: grpc.example.com, alpn: [h2], skip-cert-verify: false,
      grpc-opts: { grpc-service-name: vpnctl } }
  - { name: Edge VLESS-WS, type: vless, network: ws, tls: true,
      servername: ws.example.com, client-fingerprint: chrome,
      skip-cert-verify: false,
      ws-opts: { path: /edge, headers: { Host: ws.example.com } } }
  - { name: Iceland HY2, type: hysteria2 }
proxy-groups:
  - name: VPN
    type: select
    proxies: [Iceland VLESS, S5 VLESS, Edge VLESS gRPC, Edge VLESS-WS, Iceland HY2]
rules:
  - MATCH,VPN
```
- Admin **Delivery** shows the canonical public Mihomo URL (`https://ninitux.com/api/v1/sub/<token>`) without query parameter and its QR code.
- S5 target and entry identity is based on server ID and proxy tag, never on address uniqueness.
- Duplicate display names are disambiguated with the same server-ID suffixes as sing-box (see `migration-compatibility.md`); `name`, group membership, and `dialer-proxy` agree. Unique names keep their bytes.
- Production ingress forwards the strict `/api/v1/sub/<token>` path if its current matcher does not already do so.

## 3. Verification Checklist (Definition of Done)
- [ ] Endpoint returns `200`, exact `text/yaml`, not Base64 and not a JSON wrapper.
- [ ] Canonical public URL `https://ninitux.com/api/v1/sub/<token>` returns Mihomo YAML without query parameters.
- [ ] Compatibility verified for legacy query URLs (`?format=mihomo`).
- [ ] Same-address S5 target and entry both remain present, with the target using `dialer-proxy`.
- [ ] Response parses with an independent YAML parser and passes `mihomo -t`.
- [ ] Empty responses fail closed for disabled users and users with no usable proxies; byte-level tests pin empty and unchanged non-empty responses.
- [ ] Every permitted usable VLESS/Reality, permitted TLS VLESS gRPC and VLESS
      WebSocket, and Hysteria2 grant is present.
- [ ] gRPC keeps exact `grpc-service-name`, `alpn: [h2]`, `servername`, UUID and
      certificate verification; WebSocket keeps exact `path`, `Host`,
      `servername`, uTLS `client-fingerprint`, UUID and certificate verification.
      Hidden, denied and malformed transport profiles are omitted; XHTTP never leaks.
- [ ] gRPC and WebSocket honor `dialer-proxy`, and direct gRPC IPv6 follows the
      existing direct-IPv6 contract while REALITY output stays byte-identical.
- [ ] Pinned Trojan, AnyTLS and TUIC grants are present; all four TLS protocols
      carry their own server's certificate fingerprint. No-pin output is byte-identical.
- [ ] Hidden, denied, suppressed, and unsupported protocols are absent (no unsupported protocols claimed).
- [ ] A chained target carries `dialer-proxy`; missing or nested upstream hides the target.
- [ ] Spec-only tests and independent review leave no unresolved important findings.
- [ ] README, admin Delivery URL/QR (without query parameter), and byte-regression tests are current.
- [ ] Full Cargo/CI/Docker/gitleaks/deny gates pass.
- [ ] After merge: backup, `scripts/deploy.sh`, restart, health/version/public endpoint, and rollback are verified without exposing tokens.
- [ ] Flowpool and VM 226 remain untouched.
