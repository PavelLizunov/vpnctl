# Suflyor scoped subscription services (v1)

## Intent and invariants

Add optional non-streaming answers, transcription, and synthesis. No defaults,
inferred entitlements, upstream discovery, fallback, or changes to the VPN and
legacy P100 data routes. Only the explicitly supplied request is sent to a
provider. Tokens, account metadata, raw provider errors, and payloads are not
logged or persisted. Operators must verify service capacity and provider data
handling before enabling any alias.

## Configuration and wire

`VPNCTLD_SUFLYOR_SERVICES_JSON` is an owner-managed JSON array (unset or `[]`
disables). Every object specifies `operation` (`answers`, `stt`, `tts`), `id`,
`name`, `endpoint` (full HTTPS URL ending with `/chat/completions`,
`/audio/transcriptions`, or `/audio/speech` for the matching operation),
`model` (upstream model ID), `key_file`
(path to a private bearer file), and an explicit audience: a nonempty `accounts`
array of inventory user IDs, or `active_boosty: true` with no account IDs for
answer aliases included with an active Boosty subscription. The Boosty audience
requires a linked, enabled, non-lapsed account and positive paid eligibility
from the last successful sync for the current Boosty source configuration.
Changes to its blog, dashboard credentials, or enabled switch invalidate prior
evidence; an in-flight sync cannot republish it after those settings change.
Sync results older than
two poll intervals (using a minimum interval of five minutes and a maximum
evidence age of 24 hours) are ignored. Without sync evidence, the bundle is
not advertised or granted. The P100 legacy entitlement is unchanged.
`stt` and `tts` require a public `processor` label; only `tts` requires
`voice`. IDs are public aliases, not upstream selections; `p100` is reserved.
Aliases are unique per operation. Invalid, incomplete or unknown config
disables the entire supplemental gateway. Configuration is loaded on restart;
restrict the environment and key file to the operator/daemon. Do not copy
credentials into aliases. The URLs must be trusted provider endpoint URLs.

### Boosty Flash answers: thinking disabled

Suflyor requests `"thinking":"disabled"` for the scoped `deepseek` and `hy`
answers. To honor it, configure `deepseek` with `deepseek-v4.1-flash` and `hy`
with `hy4-flash` at the fixed OpenCode Go Chat Completions endpoint
`https://opencode.ai/inference/go/openai/v1/chat/completions` with an OpenCode
Go key file provisioned on the server. An explicit off request to any other
route fails before calling the provider. The previously probed Ninitux route
did not honor this setting. These settings apply only to the scoped Suflyor
adapter, not the shared gateway, keys, or models used by other clients.

Example service entries (replace the key file placeholder before deploying):

```json
[
  {
    "operation": "answers", "id": "deepseek", "name": "DeepSeek Flash",
    "endpoint": "https://opencode.ai/inference/go/openai/v1/chat/completions",
    "model": "deepseek-v4.1-flash", "key_file": "<OPEN_CODE_GO_KEY_FILE>",
    "active_boosty": true
  },
  {
    "operation": "answers", "id": "hy", "name": "HY4 Flash",
    "endpoint": "https://opencode.ai/inference/go/openai/v1/chat/completions",
    "model": "hy4-flash", "key_file": "<OPEN_CODE_GO_KEY_FILE>",
    "active_boosty": true
  }
]
```

Only an explicit off request adds the Suflyor user agent, a fresh
`x-opencode-session` and `thinking: {"type":"disabled"}`. Account-only answers
cannot opt into these controls. Both verified models returned normal answers, zero
reasoning tokens, and no reasoning content. The server rejects a different
model, missing or nonzero `usage.completion_tokens_details.reasoning_tokens`,
or nonempty reasoning content on these requests, without retrying or changing
models. Without the flag, answers keep the previous request headers, body and
provider-default thinking. Other answer, STT and TTS protocols are unchanged. P100 uses
its separately verified [Qwen controls](suflyor-p100.md#openai-compatible-inference).

Roll out the scoped adapter and configure its two aliases before shipping the
new Suflyor client. Old adapters reject the new field; the client never retries
without it. Old clients omit it and remain compatible with the new adapter.

All routes are POSTs below `/api/v1/suflyor/subscription`. `capabilities`
adds only configured aliases explicitly allowed for the current account,
independently of P100 configuration. `connect` uses the same NINA/P100 account
gate and takes `{ "version": 1, "operation": "…", "id": "…" }`. Its reply
echoes those fields and adds `access_token` and `expires_at` (Unix seconds).
Successful `stt` and `tts` connects also echo the exact public `processor` label
from the alias selected for the grant. Clients must compare it with the label
shown for consent before uploading audio or text. `answers` omits `processor`.
The 90-second opaque grant lives only in daemon memory and is limited to one
account, alias and operation. The data routes authenticate the scoped bearer,
not the VPN bearer, and revalidate current account, identity, lapse and scope
expiry before upstream work and again before releasing a successful output. If the
scope is no longer authorized, the daemon discards the output; it cannot undo
data already sent to the provider. Rotation of either VPN credential invalidates
an old scope. Restart clears every scope. Legacy `p100` uses its existing paths only.

`answers` takes `{ "version": 1, "prompt": "…" }` plus an optional `thinking`
mode (`"default"` or `"disabled"`; omitted means `"default"`). `stt` takes canonical mono
16 kHz PCM16 `audio/wav` (maximum 60 seconds). Both return
`{ "version": 1, "text": "…" }`. `tts` takes `{ "version": 1, "text": "…" }`
and returns `audio/wav` (canonical mono PCM16, 8–48 kHz, up to 90 seconds).
An upstream returning a different WAV format is rejected, not transcoded.
Requests and responses are bounded; HTTPS upstream calls do not follow
redirects or forward client credentials/headers. Ingress must forward the four
exact new paths without caching and preserve the existing trusted source-IP
handling. No ingress configuration is changed here.

Per-account quotas are separate for each operation and for connect versus data:
60 per minute for STT and 12 each for answers and TTS, in each phase. Service-wide
caps are 96 per account and 120 per source IP per minute, separately for connect
and data. Authenticated connect attempts count toward the gross connect cap
even when the operation bucket denies them. The daemon accepts at most four
concurrent data requests and holds at most 1,024 live scopes. Provide affinity
if running multiple daemon instances. No input or output is written to disk.

## Verification

- Assert catalogue filtering and default-off behavior with or without P100.
- Assert speech connects echo their configured processor and answers omit it.
- Exercise each route and upstream request shape against synthetic HTTP fakes.
- Verify both Flash routes honor an explicit off request and leave old requests
  alone, use separate session IDs, reject an incompatible route, and reject an
  unverified or reasoning-enabled reply. Check nonempty answers and zero
  reasoning tokens against both live model routes before rollout.
- Assert wrong-scope, invalid bodies, lapse, disable, and identity revocation
  deny before upstream; provider failures never echo data or headers.
- Revoke an account while a fake upstream is paused and deny its output.
- Exhaust STT's connect and data quotas without exhausting answers or TTS.
