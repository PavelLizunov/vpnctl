# Spec: Suflyor P100 shared inference gateway

## 1. Intent & Invariants

- What: Suflyor clients use the owner's Tesla P100 through vpnctld without
  holding a backend URL or key. Clients pin the public base
  `https://ninitux.com/api/v1/suflyor/p100/v1`; the daemon owns the upstream
  endpoint, model and key.
- Status/connect use the guided-setup subscription/device identity. Inference
  uses only the stable `p100_v1_…` token issued by connect.
- Access is never pre-approved through Telegram. An active subscription with a
  free slot gets a token immediately, even when `request_state` is `none`.
  A full worker returns 409 and suggests a voluntary Telegram request. `pending`
  and `denied` are informational and never preempt active work.
- Entitlement is the current inventory account resolved by
  `authorized_account`: an existing, enabled user with a personally or
  administratively issued VPNRouter subscription (`sub_token`) or device
  (`vpn_router_device_id`) is eligible, with or without a Boosty link. A
  Boosty-linked account with `boosty_lapsed_since` set is blocked. Admin-issued
  subscriptions are fully supported; this is not a Boosty-payment-only check.
- The server re-checks the current account on every inference request. A
  disabled account or a Boosty-linked account with `boosty_lapsed_since` set is
  refused. This covers `lapsed_pending` users who remain VPN-enabled during the
  Boosty grace period.
- Capacity is real: `/health` (`status`, `model`, `loaded`), `/slots`
  (`is_processing`) and the OpenAI `/v1/models` model must agree. Missing
  signals are reported as `unknown` or `offline`, never optimistically as
  `available`.
- Up to four shared P100 streams, bounded by the active worker’s slot count.
  Admission is atomic and held until the non-stream
  response finishes, the SSE stream ends, or the client disconnects. There is
  no preemption and no queue jump for an approved request.
- Upstream traffic uses only server-side settings. Client bodies are rebuilt
  from a model-parameter allowlist; URL, backend, endpoint and key fields are
  rejected.

## 2. Interface / Data Contract

### Status and connect

Both are `POST`, exactly `{}` (`application/json`, 4 KiB body cap), with
`Authorization: Bearer <credential>` and
`X-Vpnctl-Identity: subscription|device` using the
[NINA identity contract](nina-assistant.md). Unknown credentials are 401;
disabled accounts are 403 `subscription_disabled`; a lapsed linked Boosty
subscription is 403 `subscription_lapsed`.

`POST /api/v1/suflyor/p100/status` returns 200:

```json
{"state":"available","model":"Qwen3.8-Flash-Next-UD-IQ2_XS","request_state":"none"}
```

`state` is `available`, `busy`, `offline` or `unknown`. `model` is the observed
model (or the configured model when offline). `request_state` is
`none|pending|approved|denied` from the Telegram module.

`POST /api/v1/suflyor/p100/connect`:

- `available` → 200 `{"model":"…","access_token":"p100_v1_…"}`.
- No idle upstream slot or no remaining gateway capacity → 409
  `p100_busy` with `Retry-After: 5`.
- `offline`/`unknown` or a missing/invalid upstream configuration → 503
  `p100_offline` / `p100_unknown`.
- A valid subscription that has not connected before gets a token on the first
  available check. Repeated connect returns the same token. Connect never
  requires a particular `request_state`: no request, pending or denied all
  succeed when the subscription is active and a slot is free. `request_state`
  is displayed by status only.

The token is 51 bytes: `p100_v1_` plus a 43-character URL-safe random suffix.
It is stored in `p100_tokens` (migration `0080`), one row per user, with both
the plaintext value and its SHA-256 lookup hash. It survives client and daemon
restarts. It is removed only with the user (or explicitly in a future admin
action); a lapsed subscription leaves the row in place so renewal restores the
same token.

### OpenAI-compatible inference

Base path: `/api/v1/suflyor/p100/v1`.

- `GET /models` returns `{"object":"list","data":[{"id":<model>,"object":"model",…}]}`.
  In router mode with `VPNCTLD_P100_MODEL_ALIAS` set to a value distinct from
  the active model, the list includes the active model first followed by the
  configured alias.
- `POST /chat/completions` accepts a normal chat-completions object and sends
  exactly one upstream request.

Authentication is `Authorization: Bearer p100_v1_…` only. No
`X-Vpnctl-Identity` is needed or accepted for inference. A subscription/device
token is rejected (401), and the P100 token is not accepted by any other daemon
route. A disabled account or an observed Boosty lapse is 403
(`subscription_disabled` / `subscription_expired`) on every request.

The body is capped at 256 KiB. Allowed top-level model parameters are
`audio`, `frequency_penalty`, `logit_bias`, `logprobs`, `metadata`,
`modalities`, `parallel_tool_calls`, `prediction`, `presence_penalty`,
`reasoning_effort`, `response_format`, `seed`, `service_tier`, `stop`,
`stream_options`, `temperature`, `tool_choice`, `tools`, `top_logprobs`,
`top_p`, `verbosity` and `web_search_options`. `messages` must be a non-empty
array and `stream` must be a boolean. In pinned mode, the request's `model`
must match the configured model when present. In active and router modes, any
valid client-supplied `model` (including the configured server alias or a
previously cached model name) is transparently remapped to the active model
rather than failing with 400/404. Both `max_tokens` and `max_completion_tokens` are
accepted, normalized to one `max_tokens` value (the smaller if both are
present), reject zero/non-integers, and are clamped to 4096; if neither is
present the default is 2048. `n` is accepted only as an integer and forced to
1; it is omitted when the client does not send it. The upstream body never
contains `max_completion_tokens`.

For the verified `Qwen3.8-Flash-Next-UD-IQ2_XS` profile (and its
`qwen3.8-flash-next-iq2_xs` alias), the server always sends
`chat_template_kwargs.enable_thinking=false` and `reasoning_budget_tokens=0`,
regardless of the client body, so a short probe cannot spend the budget on
hidden reasoning. No other model receives these fields without a fresh live
verification.

These top-level fields are rejected, never forwarded:
`url`, `base_url`, `api_base`, `api_key`, `api-key`, `key`, `endpoint`,
`backend`, `authorization`, `headers`, `host`, `proxy`.

`stream: false` returns the upstream JSON with `model` normalized to the
configured model. `stream: true` requires the upstream to answer
`text/event-stream` and forwards raw SSE chunks with
`Content-Type: text/event-stream; charset=utf-8`, `Cache-Control: no-store` and
`X-Accel-Buffering: no`. The admission permit lives in the forwarding task and
is released when the upstream ends, errors, or the client drops the body.

Upstream waits are bounded: response headers 30 seconds, a non-stream body 120
seconds, and an SSE gap 60 seconds. A timeout releases its own admission
permit, ends the body, and is never retried as another inference. A timed-out
SSE stream receives one terminal `upstream_timeout` SSE data event before the
body closes.

Errors use the OpenAI envelope
`{"error":{"message":…,"type":…,"param":null,"code":…}}`. 429 carries
`Retry-After`; 401 carries `WWW-Authenticate: Bearer`; 504 is
`upstream_timeout`.

### Capacity

| Signal | Result |
|---|---|
| Upstream URL/model not configured | `offline` |
| `/health` transport error, non-200, `status != "ok"`, `loaded: false` | `offline` |
| `/health` invalid JSON or no `status` | `unknown` |
| Health model missing and `/v1/models` empty/invalid | `unknown` |
| Health model differs from `VPNCTLD_P100_MODEL` | `offline` |
| `/slots` transport error, non-200, empty array, missing/non-bool `is_processing` | `unknown` |
| All slots processing or gateway at its limit | `busy` |
| At least one idle slot and remaining gateway capacity | `available` |

The gateway admits up to four requests across all subscribers. A worker
reporting fewer slots lowers that limit. Status and connect do not reserve
capacity. Each chat probes again and atomically claims one place. Concurrent
claims against the same snapshot share its idle count. A stream already
reflected in the worker’s count must not be charged twice. Other clients can
still take a slot between the probe and dispatch. Strata schedules the actual
slots and can queue a racing request. No request preempts a running stream.

### Telegram composition

The bot owns `POST /api/v1/suflyor/p100/request` and
`POST /api/v1/suflyor/p100/telegram/webhook` plus migration `0081`. The gateway
merges `p100_telegram::router()` and calls:

```rust
pub(crate) async fn request_state(
    state: &crate::app::AppState,
    account_id: &str,
) -> anyhow::Result<String> // "none" | "pending" | "approved" | "denied"
```

Status treats a storage error or an unexpected string as `none`. The bot never
gates a free-slot connect; it only reports the voluntary request state. The
production gateway rejects a webhook request with no
`X-Telegram-Bot-Api-Secret-Token` header as 401 before loading bot settings;
the bot still verifies the secret value. Each
approval cycle is a separate row; `request_state` and status read the newest
cycle, and a final cycle never blocks a later request. An owner decision checks
`expires_at` atomically and turns an expired pending request into denied, so an
old button cannot approve it. The approval notice only says the owner agreed
and Suflyor will connect when P100 is free; it never preempts a running stream.
Outbox delivery is serialized per request by a lease and is retried on webhook
503/restart. A dedicated bot token may come from
`VPNCTLD_SUFLYOR_P100_TELEGRAM_TOKEN_FILE` and the webhook secret from
`VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET_FILE`; both file forms are fail-closed and
take priority over the global notification token / env secret. See
[suflyor-p100-telegram.md](suflyor-p100-telegram.md).

### Configuration

Set these in `/etc/vpnctl/vpnctld.env`:

```sh
# Base URL of the Strata/llama.cpp server. No path; http(s) only.
VPNCTLD_P100_LLAMA_URL=http://p100.example.ts.net:8090
# Exact model id served by the P100 and returned to clients.
VPNCTLD_P100_MODEL=Qwen3.8-Flash-Next-UD-IQ2_XS
# Optional. File containing one bearer token for the upstream. Trimmed,
# printable ASCII, 1..512 bytes. Never commit or log it.
VPNCTLD_P100_LLAMA_KEY_FILE=/etc/vpnctl/p100-llama.key
```

If none of the three is set, P100 stays offline. An incomplete configuration or
an unreadable key file disables the gateway with a warning that names only the
env variable. Probe timeout is 2 seconds; upstream connect timeout is 5 seconds.
The server always calls `/health`, `/slots`, `/v1/models` and
`/v1/chat/completions`; it never calls `/v1/slots` (that route returns 404 on
the live P100).

### Follow the running model

To share a switchable P100 through Suflyor, configure the direct HTTP addresses
of its model workers as a space-separated list. Leave `VPNCTLD_P100_LLAMA_URL`
and `VPNCTLD_P100_MODEL` unset in this mode. Setting both modes disables routing.

```sh
VPNCTLD_P100_ACTIVE_LLAMA_URLS="http://127.0.0.1:18090 http://127.0.0.1:18091"
```

- Probe the workers directly. A status request must never start or replace a
  model. Use direct worker listeners behind a private connection.
- Status, connect and `/v1/models` report the uniquely identified loaded
  model. Use a valid `/health` model ID or a single distinct `/v1/models` ID.
  Multiple active workers or ambiguous identification produce `unknown`.
  When every worker is offline or unloaded, status reports `offline`. The
  model listing can report the selected model while its slot state is unknown.
- Use the same shared four-stream limit. Before sending a chat, check availability
  again and dispatch to the selected worker. Replace a valid cached model ID in
  the client body with the live model in this mode. Keep the existing account
  authorization, token and pinned-mode behavior.
- Verify a switch between two test workers, including status, connect, model
  listing and chat with an existing token. Verify that two healthy workers or
  zero loaded workers do not receive a chat request.

### Router mode (`llama-swap`)

To decouple `vpnctld` and its private SSH tunnel from per-worker ports
(`18090`, `18091`, `18094`, …), point the gateway at the stable router
entrypoint (for example `llama-swap` on `:8080` forwarded to a local loopback
port):

```sh
VPNCTLD_P100_ROUTER_URL=http://127.0.0.1:18080
# Optional stable server alias configured on the router (e.g. aliases: [ninitux-ai]).
VPNCTLD_P100_MODEL_ALIAS=ninitux-ai
```

Leave `VPNCTLD_P100_LLAMA_URL`, `VPNCTLD_P100_MODEL` and
`VPNCTLD_P100_ACTIVE_LLAMA_URLS` unset in this mode; mixing modes disables
routing. `VPNCTLD_P100_MODEL_ALIAS` requires `VPNCTLD_P100_ROUTER_URL` and must
satisfy the model-ID rules; `VPNCTLD_P100_LLAMA_KEY_FILE` remains optional.

- Read-only discovery: probe `GET /running` (and `GET /v1/models` when an alias
  is configured) first. Never call `/upstream/<model>/…` when no model is
  `ready` in `/running`, so status checks never start or swap a model.
- Model selection:
  - When `VPNCTLD_P100_MODEL_ALIAS` matches a unique canonical model in
    `/v1/models` (via `meta.llamaswap.aliases` or exact `id`), require that
    model to be `ready` in `/running`; otherwise report `offline`.
  - When the router has no entry matching the alias (or no alias is set), fall
    back to the single `ready` model in `/running`. Zero ready models report
    `offline`; multiple ambiguous ready models report `unknown`.
  - Reject unsafe model segments (`.`, `..`, `?`, `#`, `%`, `\`, empty
    segments) as `unknown` before constructing `/upstream/<model>/…`.
- Capacity and dispatch: probe `/upstream/<model>/health` and
  `/upstream/<model>/slots` on the router for the selected ready model using
  the same health/slot/four-stream rules as direct worker mode. `/status` and
  `/connect` report the real active model ID; `/v1/models` returns the active
  model ID (plus the configured alias when distinct); `/v1/chat/completions`
  accepts the active model ID, the alias, any valid legacy cached model ID, or
  an omitted `model` and forwards the live active model ID to
  `/v1/chat/completions` on the router.

Public ingress must route the `/api/v1/suflyor/p100/` prefix to vpnctld,
preserve `Authorization`, `X-Vpnctl-Identity` and the trusted `X-Real-IP`, keep
the body limits above, disable buffering for SSE, and not cache any response.
No existing ingress rule or key is changed by this spec.

### Limits

| Bucket | Capacity |
|---|---|
| `p100:meta:ip` (status/connect) | 120/min per source |
| `p100:status:user` | 120/min per account |
| `p100:connect:user` | 12/min per account |
| `p100:inference:ip` (models/chat) | 240/min per source |
| `p100:inference:token` (chat) | 60/min per token |
| `p100:models:token` (models) | 120/min per token |

The P100 namespaces use their own rate-limit pool and do not consume the Suflyor
assistant, NINA or VPNRouter buckets.

## 3. Verification Checklist

- [ ] Status/connect accept both identity forms, reject unknown/disabled/lapsed
      credentials, and enforce the 4 KiB `{}` contract.
- [ ] An active admin-issued subscription or device is eligible without any
      Boosty link; a Boosty-linked `boosty_lapsed_since` account is blocked even
      while still VPN-enabled.
- [ ] Active subscription + idle slot connects immediately with
      `request_state: none`; no approval row is required.
- [ ] Exhausted upstream or gateway capacity returns 409; an approved/pending request
      never displaces the running stream.
- [ ] Four streams can run together. A fifth gets 409. Cancelling one allows
      one replacement. Three busy upstream slots leave one opening on a four-slot worker.
- [ ] A stable token survives a client restart, is accepted by `/v1/models` and
      `/v1/chat/completions`, and is rejected on every non-P100 route.
- [ ] A disabled or `boosty_lapsed_since` account is refused on the next
      inference request even while the token row remains.
- [ ] Capacity maps transport/health/slot/model failures to honest
      `offline`/`unknown`, never `available`.
- [ ] Non-stream completion returns valid JSON with the configured model;
      `stream: true` produces real SSE chunks, and dropping the client body
      releases the admission permit.
- [ ] Chat bodies with a URL/API-key/backend field are rejected; arbitrary
      unknown fields are not forwarded; output tokens are capped.
- [ ] Both `max_tokens` and `max_completion_tokens` normalize to one capped
      `max_tokens`; `n` is forced to one; the verified Qwen3.8 Flash profile
      always receives `enable_thinking=false` and `reasoning_budget_tokens=0`;
      other models receive neither field.
- [ ] Response-header, non-stream body and SSE idle waits time out with 504 or a
      terminal `upstream_timeout` SSE event, release the admission permit and
      never retry inference.
- [ ] The production router still serves public paths, merges P100 after the
      8 KiB/15 s legacy layers but inside both corp isolations, returns 401 for
      status/connect without credentials and for the webhook without its secret.
- [ ] Telegram `request_state` is returned in status and never gates connect;
      `/request` and webhook remain owned by the bot module.
- [ ] Router mode (`VPNCTLD_P100_ROUTER_URL` + optional `VPNCTLD_P100_MODEL_ALIAS`)
      discovers the active model via `/running` + `/v1/models`, never probes
      `/upstream/<model>/…` when no model is `ready`, reports the real active
      model in status/connect, lists the active model and alias in `/v1/models`,
      transparently remaps legacy client model names and the alias on
      `/v1/chat/completions`, and survives a live model switch on the router.
- [ ] No live Telegram message or production ingress change is part of this
      work.

### Test seams

- `crate::handlers::p100::P100::for_tests(base: &str, model: &str) -> Arc<P100>`
  builds a gateway against a loopback mock upstream. Assign it to
  `state.p100`.
- `P100::router_for_tests(base: &str, alias: Option<&str>) -> Arc<P100>`
  builds a router-mode gateway against a loopback mock `llama-swap` router.
- `P100::for_tests_with_timeouts(base, model, headers, nonstream, sse_idle)`
  provides the controlled timeout seam used by the short timeout tests.
- `P100::hold_admission_for_tests() -> Admission` occupies one local slot
  without touching the mock; `P100::active_streams_for_tests() -> usize`
  counts active reservations including SSE streams until cancellation or end.
- `crate::handlers::p100::router(state)` returns the full P100 router (including
  the merged Telegram router).
- Inventory seeding: `add_user`, `issue_p100_token`, `p100_token_for_user`,
  `p100_subscription_active`, `link_boosty_subscriber`,
  `observe_boosty_lapse`, `set_user_disabled`.
- Request-state seeding uses the bot's inventory methods
  (`suflyor_p100_create_request`, `suflyor_p100_decide`) or a direct
  `suflyor_p100_requests` row; `request_state` is read-only for this gateway.
