# Suflyor setup assistant

## 1. Intent and invariants

- Suflyor's first-run wizard and call-profile editor use the owner's vpnctl
  subscription/device access. The user never sees or supplies an OpenCode
  credential, endpoint or model.
- vpnctld authenticates every request against the current inventory account;
  the owner's OpenCode credential stays on the server.
- The online assistant only chooses among actions, memory profiles and a
  profile draft supplied by the client. It never downloads models, changes
  configuration, runs commands or accepts URL/command fields.
- A model that is not explicitly advertised as a zero-price chat model is
  never selected. A failed catalog is a service failure, not a reason to try a
  paid model.

## 2. Interface

`POST /api/v1/assistant/suflyor` accepts `Authorization: Bearer <credential>`
and `X-Vpnctl-Identity: device|subscription`, using the [NINA identity
contract](nina-assistant.md). Resolve both forms against the same current user
on every request. Unknown or missing credentials are 401; disabled accounts are
403. The body cap is 2048 bytes and responses carry `Cache-Control: no-store`.

Use dedicated quota buckets: six requests per account and 120 per source IP in
60 seconds. Invalid requests, catalog discovery failures and unconfigured
providers do not consume an account unit. A request that reaches a provider
model does.

Requests use schema `1`, locale `en` or `ru`, and a `task` discriminator.
Reject unknown fields and unknown tasks.

### Setup task

```json
{
  "schema": 1,
  "locale": "en",
  "task": "setup",
  "ram_gib": 32,
  "vram_gib": 8,
  "choices": ["use_installed", "strata_sq10"]
}
```

`ram_gib` and `vram_gib` are integers from 0 to 4096 inclusive; 0 means
unknown. `choices` is an ordered array of 1 through 4 unique values from
`use_installed`, `strata_sq10`, `strata_sq15` and `connect_server`. Reply with:

```json
{"schema":1,"result":{"choice":"strata_sq10"}}
```

The returned choice must be one the client offered. The client rechecks
hardware and disk eligibility before applying anything.

### Profile task

```json
{
  "schema": 1,
  "locale": "ru",
  "task": "profile",
  "description": "Interview answers about distributed systems."
}
```

`description` is 1 through 768 UTF-8 bytes after trimming. Reply with:

```json
{"schema":1,"result":{"name":"...","context":"..."}}
```

`name` is nonempty and at most 96 UTF-8 bytes; `context` is at most 1536
UTF-8 bytes. Trim both before applying the limits and return the trimmed
values. Normalize CRLF and lone CR to LF. Reject control characters, the bidi
embedding/override/isolate controls and any occurrence of the account's
presented or sibling credential in input or output. Other format characters
such as ZWNJ and ZWJ remain ordinary text. The client keeps the previous saved
profile until the user applies the draft.

## 3. Free catalog and provider

The gateway is an OpenAI-compatible Chat Completions endpoint ending in
`/chat/completions`. Discovery reads the sibling `/models` URL and validates
the OpenCode Zen shape:

- `data` must be an array.
- A candidate must have `type` equal to `"chat"`.
- `cost.text.input.price` and `cost.text.output.price` must both be present
  numbers equal to zero. A missing price or a nonzero price fails closed.
- Only IDs in the owner's allowlist are eligible, in this order:
  `deepseek-v4.1-flash-free`, then `hy4-flash-free`.
- The configured `VPNCTLD_SUFLYOR_GATEWAY_MODEL` is tried first only when it
  is one of those available free IDs. A paid or unknown configured model is
  ignored and logged; it never becomes eligible.

A successful discovery is cached for 60 seconds. An empty successful result is
also cached, so a broken catalog cannot cause an upstream request storm. An
invalid response or failed discovery is not cached. No compatible free model is
503.

Both discovery and completion send `User-Agent: Suflyor-Assistant/1.0`.
OpenCode Zen returns the catalog for that identified client and commonly
returns 403 without an identifying User-Agent.

Provider requests set `temperature: 0`, `max_tokens: 2048`, `stream: false`
and no tools. DeepSeek free receives `thinking: {"type":"disabled"}`; Hy4 free
receives `reasoning_effort: "none"`. Both keep reasoning off for fast setup
answers.

Try the eligible models in preference order. A transport failure, auth failure,
any other non-200 response or an unusable 200 response (bad JSON, missing
content, invalid structured output) moves to the next eligible model. A
response that reflects an account credential is a hard 502, without retrying
the sibling model. A 429 from discovery or completion is returned as 429
immediately with the upstream `Retry-After` when it parses (1 second to 24
hours), otherwise 60 seconds; the sibling model is not tried against the same
exhausted free pool.
If every eligible model fails, return the last failure, normally 502.

## 4. Deployment

Set these in `/etc/vpnctl/vpnctld.env`:

```sh
VPNCTLD_SUFLYOR_GATEWAY_URL=https://opencode.ai/zen/v1/chat/completions
VPNCTLD_SUFLYOR_GATEWAY_MODEL=deepseek-v4.1-flash-free
VPNCTLD_SUFLYOR_GATEWAY_KEY_FILE=/etc/vpnctl/suflyor-opencode.key
```

The URL must be HTTPS (HTTP is accepted only for loopback) with no query,
fragment or embedded user info, and must end exactly in `/chat/completions` so
discovery can derive `/models`. The model and key must be printable ASCII.
The key file is read by vpnctld at startup. Because the unit runs as
`User=user`, install the file as `root:user 0640` and never commit it.

The production endpoint is `https://ninitux.com/api/v1/assistant/suflyor`
(the configured public base). Ingress must route exactly that POST path to
vpnctld, preserve `Authorization` and `X-Vpnctl-Identity`, keep the 2048-byte
body limit, and authoritatively overwrite `X-Real-IP`. A Caddy block equivalent
to the existing proxy is:

```caddyfile
handle /api/v1/assistant/suflyor {
    reverse_proxy 127.0.0.1:18402 {
        header_up -X-Real-IP
        header_up X-Real-IP {http.request.remote.host}
        header_up X-Forwarded-Proto {scheme}
    }
}
```

Include the proxy address in `VPNCTLD_TRUSTED_PROXIES` (for example
`127.0.0.1/32`). Do not raise the daemon's body limit and do not cache the
route.

## 5. Verification

- Both identity forms, disabled accounts, missing/unknown credentials and
  per-source throttling.
- The shared six-per-account quota, invalid requests not consuming it, and a
  NINA or VPNRouter request not consuming Suflyor's bucket.
- Real Zen catalog entries: free chat selection, paid/non-chat/unpriced
  rejection, empty catalog, `/models` provider failure and 60-second caching.
- Preferred and fallback free models, configured-model preference, paid
  configuration ignored, malformed first response falling back, both models
  unusable, and discovery/completion 429 without fallback. Preserve a real
  provider-wide `Retry-After` such as 16542 seconds, not a truncated value.
- Profile trimming, UTF-8 limits, CRLF normalization, control/bidi rejection,
  and sibling/presented credentials in input and output.
- The exact production ingress path with a real subscription and a real
  OpenCode Zen key; confirm no credential appears in client responses or
  vpnctld logs.
