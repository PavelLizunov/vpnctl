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
- Each valid request uses the owner's OpenCode Go subscription for one
  DeepSeek Flash completion, as in VPNRouter. There is no model catalog or fallback.

## 2. Interface

`POST /api/v1/assistant/suflyor` accepts `Authorization: Bearer <credential>`
and `X-Vpnctl-Identity: device|subscription`, using the [NINA identity
contract](nina-assistant.md). Resolve both forms against the same current user
on every request. Unknown or missing credentials are 401; disabled accounts are
403. The body cap is 2048 bytes and responses carry `Cache-Control: no-store`.

Use dedicated quota buckets: six requests per account and 120 per source IP in
60 seconds. Invalid requests and unconfigured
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

## 3. Provider

All three tasks use the Go Chat Completions endpoint and model specified below.
Use VPNRouter's request convention: a fresh `x-opencode-session` per request,
`User-Agent: Suflyor-Assistant/1.0` and `thinking: {"type":"disabled"}`.
Send one system and one user message, temperature zero, up to 2048 output
tokens and streaming off. Verify the returned model and typed result.

A provider 429 is returned immediately with its numeric `Retry-After` clamped
to 1 second through 24 hours, defaulting to 60 seconds. Other upstream errors,
a mismatched model and unusable output return 502. Neither errors nor throttling
trigger another paid or free request.

## 4. Deployment

Set these in `/etc/vpnctl/vpnctld.env`:

```sh
VPNCTLD_SUFLYOR_GATEWAY_URL=https://opencode.ai/inference/go/openai/v1/chat/completions
VPNCTLD_SUFLYOR_GATEWAY_MODEL=deepseek-v4.1-flash
VPNCTLD_SUFLYOR_GATEWAY_KEY_FILE=/etc/vpnctl/nina-opencode-go.key
```

Configure the exact Go URL and model above and reuse the VPNRouter key file.
Missing settings, a legacy Zen URL or a different model keep the assistant
unavailable (503) until the operator selects Go explicitly.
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
- Verify the exact Go endpoint, model, fresh session, response model and one
  completion per accepted request. Exercise 429 with a long retry interval,
  malformed output and provider failure.
- Profile trimming, UTF-8 limits, CRLF normalization, control/bidi rejection,
  and sibling/presented credentials in input and output.
- The exact production ingress path with a real subscription and a real
  OpenCode Go key; confirm no credential appears in client responses or
  vpnctld logs.

## Setup plan

A Windows client can send task `plan`, schema 2, locale, optional goal (empty string for defaults) and one through 32 hardware-filtered candidates within the 2048-byte request limit. With no eligible candidates the client requests a connection locally and skips Go. Each candidate carries its source, a public label and download size in MiB. Paths, endpoints, devices, transcripts and keys stay on the client. The Go completion returns up to four unique candidate indexes in priority order, a screenshot-disable flag and a requested answer style (keep, short or detailed). The handler rejects out-of-range indexes and unsolicited changes on an empty goal. Clients execute and verify locally. Previous task and response formats remain supported.
