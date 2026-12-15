# Spec: Client 2-hop VPN chains

## 1. Intent & Invariants
- What: add an SSH-independent `client_detour_via` policy so a target VPN outbound dials through an entry server outbound.
- `jump_via` remains exclusively an SSH ProxyJump setting.
- Both servers must be `vpn-exit` and granted to the user; production roles and grants are never changed automatically.
- Maximum one client hop; self-reference, cycles, and nested chains are rejected.
- Subscriptions with no client detour remain byte-for-byte unchanged.
- If the entry server or its usable outbound is unavailable, hidden, suppressed, or not granted, the target is omitted with no direct fallback.
- A confirmed direct TCP outage on the target preserves its explicitly
  configured chain in compatible client formats. The primary address is delivered only
  through its eligible direct entry. An explicitly configured [direct IPv6](direct-ipv6.md)
  alternate also requires the complete eligible chain. Clearing the policy while the target
  remains suppressed keeps the target out of subscriptions.
- URI-only formats that cannot represent chaining omit chained targets instead of leaking a direct route; capability-aware VPNRouter app-config is the only URI exception and carries explicit `outbound`/`detour` metadata.
- Flowpool and VM 226 are outside this feature.

## 2. Interface / Data Contract
```rust
// Inventory-only policy; Server and RenderCtx remain unchanged.
pub async fn client_detour_via(
    &self,
    server: &ServerId,
) -> Result<Option<ServerId>>;

pub async fn set_client_detour_via_as(
    &self,
    actor: &str,
    server: &ServerId,
    upstream: Option<&ServerId>,
) -> Result<()>;
```

```json
{"type":"vless","tag":"S5 VLESS ~user","detour":"Iceland VLESS ~user"}
```

- The entry is deterministic: the first usable outbound in the upstream server's
  `enabled_protocols` order that can carry the target transport. Hysteria2 and TUIC
  require a UDP-capable entry; Naive cannot carry them, while VLESS carries UDP
  (xudp) over every transport, WS and XHTTP included. If none exists, omit that target with no direct fallback. Mihomo uses the
  same selection within its supported protocols. VPNRouter detour metadata is
  limited to VLESS Reality targets and entries.
- A real mutation writes `server.client_detour.set`; a no-op writes no audit row.
- Deleting an entry server is rejected while any target references it; the error
  lists the targets. Their policies and grants remain unchanged, and the rejected
  delete writes no audit row. The operator must explicitly change the targets'
  client entry policies before deleting the entry. The web delete returns 409.
- Web exposes “Client entry / Входной сервер” on server detail.
- CLI exposes `vpnctl server set-client-detour-via <target> <upstream>` and `--clear`.

## 3. Verification Checklist (Definition of Done)
- [ ] Migration preserves/restores the relationship and rejects self/cycle/nested chains.
- [ ] `/sub` contains both outbounds and the target has the exact entry outbound tag in `detour`.
- [ ] The chained target is absent when the entry is unusable and never falls back direct.
- [ ] V2Ray, generic clients, and legacy VPNRouter app-config requests do not publish a chained target; only a VPNRouter request advertising `detour-v1` receives safe chain metadata.
- [ ] Existing `/sub` and app-config fixtures remain byte-identical without a chain.
- [ ] Web and CLI set/clear the policy with correct audit behavior.
- [ ] Deleting a referenced entry fails with all target IDs and preserves policies;
      deleting a target or an unreferenced entry remains supported.
- [ ] Independent review, `just ci`, push, and GitHub Actions CI pass.
