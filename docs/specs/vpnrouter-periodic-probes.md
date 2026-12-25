# Contract: voluntary periodic VPNRouter HTTPS probes

## 1. Intent & Invariants

- Accept voluntary periodic direct-internet reachability probes from VPNRouter
  clients and display bounded daily aggregates in the authenticated admin UI.
- Scope today is strictly **direct VLESS REALITY over IPv4** (`protocol: "vless"`,
  `route: "direct"`). Do not mix these probes with manual user reports, other
  transports (for example WebSocket, gRPC, XHTTP, Hysteria2, TUIC, WireGuard),
  or the controller's own active checks.
- Never claim distinct user counts, censorship/blocking, or whole-node
  unavailability from probe totals: another transport on the same server (for
  example WebSocket) can keep working while direct VLESS REALITY fails.
- Zero effect on automation: probes never alter routing, protocol hiding,
  subscription bodies, permissions, billing, alerts, or `inv.db` / `audit_log`.
  See [Auto hints](provider-auto-hints.md) for voluntary client check ordering.
- Zero personal or client-identifying storage: never log or persist raw client
  IPs, credentials, device IDs, subscription tokens, timings, or visited hosts.

## 2. Interface & Data Contract

### Public receiver: `POST /api/v1/vpnrouter/probes`

Public HTTPS URL: `https://ninitux.com/api/v1/vpnrouter/probes` (reached over
direct physical internet, without subscription credentials).

- **Method**: `POST` only (other methods return `405 Method Not Allowed`).
- **Headers & query**: reject any query string (`?...` or bare `?`) and any
  auth/identity header (`Cookie`, `Authorization`, `Proxy-Authorization`,
  `x-vpnctl-identity`) with `400 Bad Request`.
- **Media type**: require a single `Content-Type: application/json` header with
  optional `; charset=utf-8` (ASCII case-insensitive, optionally double-quoted;
  reject duplicate headers, duplicate charset, or extra parameters) with
  `415 Unsupported Media Type`.
- **Body limit**: at most `512` bytes; oversize bodies return
  `413 Payload Too Large`.
- **Responses**: every response from this endpoint has an empty body, never
  echoes input, never sets `Set-Cookie`, and sends `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff`.
- **Strict JSON payload**: must be a JSON object (not an array or primitive)
  with **exactly** five required fields; reject missing, duplicate, unknown, or
  wrong-typed fields and trailing data with `400 Bad Request`:
  - `schema`: integer `1`
  - `node`: 64-character lowercase ASCII hex SHA-256 of the canonical public
    IPv4 address of the VPN server in UTF-8
  - `protocol`: exact string `"vless"` only
  - `route`: exact string `"direct"` only
  - `result`: `"verified"` (data transferred), `"failed"` (probe failed), or
    `"unverified"` (connected without proof of transfer)

Sample body for documentation-only IPv4 `192.0.2.1`:

```json
{"schema":1,"node":"37fcff24bf62035b2b08020afc08b4fecd4fcffce57ab23518e3561ff0fe76b9","protocol":"vless","route":"direct","result":"verified"}
```

### Admission, privacy & bounded in-memory aggregation

- **Admission before body read / inventory lookup**:
  - At most `32` concurrent in-flight requests.
  - At most `60` requests per source per 60-second window, keyed by a
    process-random hash of the resolved peer IP in an isolated rate-limit pool
    (`vpnrouter:probes:ip`) separate from node-status and assistant endpoints.
  - Overload returns `429 Too Many Requests` with an empty body without counting
    the probe.
- **Target resolution**: resolve `node` against known fleet VPN exit nodes
  (`list_fleet_servers`, excluding `WorkloadOnly` servers) by hashing each
  server's canonical IPv4 address. Require a unique match with VLESS REALITY enabled.
  Group by server and address code so an IP replacement starts with separate
  counts. Display only the current address. Return `204 No Content` with an empty body
  for any syntactically valid payload, including unknown or non-fleet nodes
  (discard them silently so fleet IPs cannot be enumerated).
- **Source IP & local GeoIP**: resolve source IP only via the daemon's
  trusted-proxy resolver (`resolve_peer_real_ip`: trusted proxy `X-Real-IP` or
  direct socket peer; ignore `X-Forwarded-For`). Use it transiently for rate
  limiting and local GeoIP country + ASN lookup only (never city, never external
  lookups). Suppress network labels for unspecified/loopback IPs, known fleet
  server IPs, and controller egress IPs. Missing GeoIP leaves node totals
  usable.
- **Bounded UTC-daily state**: keep counters in memory for the current UTC day
  only (max `4096` groups, max `64` client networks per group, max `160` chars
  per network label), cleared on UTC midnight rollover and on daemon restart.
  Pre-midnight admissions arriving after rollover must not overwrite or pollute
  the new day. No SQLite or disk writes.
- **Network reporting threshold**: per-node totals appear from the first valid
  probe; per-network breakdown rows appear **only** once a client network reaches
  at least `5` probes in that group. Reports can come from one device.
  A missing ASN suppresses the network breakdown even with a known country.
- **Coarse freshness** (never exact per-probe timestamps): track only the latest
  aggregate arrival per group/network and render coarse age bands:
  - `fresh`: `< 15m` (`Fresh (< 15m)` / `Свежие (< 15 мин)`)
  - `recent`: `15–60m` (`Recent (15–60m)` / `Недавние (15–60 мин)`)
  - `stale`: `>= 1h` (`At least 1h ago` / `Час назад или раньше`)

### Protected admin dashboard UI

- Shown only inside the authenticated admin dashboard (`/admin/`,
  `/admin/overview`) as a dedicated section `<section id="vpnrouter-probes">`,
  separate from `#fleet-current-path` and controller checks. Unauthenticated
  requests when admin auth is configured return `401 Unauthorized` without
  exposing `vpnrouter-probes`.
- Empty state explains that no voluntary periodic probes for direct VLESS
  REALITY (IPv4) were received today and links to `#fleet-current-path` (web
  action, no shell/CLI instructions) in EN and RU.
- Each node row `<tr data-probe-node="<id>" data-hoster="<hoster>" data-protocol="vless" data-route="direct" data-verified="<n>" data-failed="<n>" data-unverified="<n>" data-freshness="fresh|recent|stale">` displays:
  - HTML-escaped server display name linking to
    `/admin/servers/{id}/status#current-path-availability`
  - Hosting provider (`server.hoster` when configured, otherwise `Not set` /
    `Не указан`)
  - Profile (`Direct VLESS REALITY (IPv4)` / `Прямой VLESS REALITY (IPv4)`)
  - Counts: Verified, Failed, Unverified
  - Coarse freshness label
- Eligible client networks (`>= 5` probes) render in a sub-row
  `<tr data-probe-networks-for="<id>">` with
  `<li data-probe-network="<label>" data-verified="<n>" data-failed="<n>" data-unverified="<n>" data-freshness="fresh|recent|stale">`
  (no `<details>` element).
- Copy explicitly notes that counts reflect periodic direct VLESS REALITY (IPv4)
  probes only — not distinct people, blocks, or whole-node availability (other
  transports such as WebSocket may still work) — and do not affect automation.

### Reverse proxy & rollback

- The public reverse proxy (`docs/specs/deployment.md`) disables access logging
  and request capture for the exact path `/api/v1/vpnrouter/probes` and enforces
  a `512`-byte body limit before proxying to `vpnctld`.
- Rollback disables only `/api/v1/vpnrouter/probes` and discards volatile memory
  counters; existing routes, subscriptions, permissions, and hiding policies
  remain untouched.

## 3. Verification Checklist

- [ ] Strict JSON validation: accepts exact 5-field direct VLESS payload for
      `verified`, `failed`, `unverified`; rejects non-`vless` protocols,
      non-`direct` routes, wrong `schema`, invalid `node`, missing/extra/
      duplicate fields, arrays, trailing bytes, wrong types with empty `400`.
- [ ] Header/query/body gates: rejects query strings and auth/cookie/identity
      headers with empty `400`, wrong/duplicate/extra-param `Content-Type` with
      empty `415`, bodies `> 512` bytes with empty `413`; all responses have
      empty body, no `Set-Cookie`, `Cache-Control: no-store`,
      `X-Content-Type-Options: nosniff`.
- [ ] Unknown and `WorkloadOnly` nodes return empty `204` and are never counted.
- [ ] Admission limits: 60/min per source and 32 max in-flight return empty
      `429` before inventory lookup without counting; pool isolated from
      node-status and assistant limits.
- [ ] UTC-daily reset, pre-midnight race safety, cardinality bounds, `>= 5`
      network threshold, coarse freshness bands (`fresh`/`recent`/`stale`),
      fleet/control egress IP exclusion, and missing-GeoIP resilience.
- [ ] Authenticated admin dashboard renders server, hosting provider, profile,
      counts, freshness, eligible networks, HTML escaping, EN/RU copy without
      user-count/blocking/whole-node claims, zero DB/audit writes, and `401`
      protection when Basic Auth is configured.
