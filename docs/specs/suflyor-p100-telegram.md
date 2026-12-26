# Spec: Suflyor P100 Telegram approval

## 1. Intent & Invariants

- What: Suflyor clients ask the owner for access to P100 compute. The app
  authenticates with its existing NINA subscription/device credential; a real
  Telegram bot delivers the request to the owner and returns the decision.
- One pending request per account. It survives daemon restarts. While pending, a
  repeated app request returns the same request and the same deep link.
- A finished cycle (`approved`, `denied` or expired) never blocks the next
  capacity request. The next explicit `POST /request` opens a fresh cycle with
  a new request id and a new opaque link. An old Telegram button or
  `/start` link can affect only its original request. After that cycle is
  removed, it resolves as unknown.
- The deep-link `start` value is random server-side data. It is never the
  subscription token, VPNRouter device id or a personally identifying URL.
  Only the first private Telegram chat can bind it; a second chat is refused.
- A queued Telegram message is committed in the same SQLite transaction as the
  state change. Telegram updates are idempotent by `update_id`. A failed
  delivery makes the webhook return 503 so Telegram retries, and the durable
  outbox resumes without duplicating earlier messages. One request-level lease
  serializes concurrent flushes and each row also gets a short lease, so two
  handlers cannot send the same row before `sent_at` is committed. A crashed
  sender is recoverable when the 60-second lease expires.
- An owner decision is atomic with the pending link deadline: acting after
  `expires_at` persists `denied`/expired and never approves. Old approve/deny
  buttons resolve only against their own request id and cannot decide a newer
  cycle.
- The approval notice says the owner agreed and Suflyor will connect when P100
  becomes free. Approval is informational and never preempts a live stream.
  Denials and expiries name the request id and apply only to that cycle.
- The owner decision is authorized by the configured numeric Telegram user id,
  not by chat title, username or message content.
- P100 compute is a separate gateway. It never requires a prior Telegram
  request: an active subscription with a free slot connects immediately. The
  request state is informational; only exhausted capacity returns 409 and suggests a
  voluntary request. Active work is never preempted for an approved request.

## 2. Interface / Data Contract

### App endpoint

`POST /api/v1/suflyor/p100/request` accepts exactly `{}` (2048-byte body cap)
and the same `Authorization: Bearer <credential>` +
`X-Vpnctl-Identity: subscription|device` contract as
[NINA](nina-assistant.md). Resolve the credential against the current
inventory on every request. Unknown credentials return 401; disabled accounts
return 403 `subscription_disabled`; a linked Boosty subscription with
`boosty_lapsed_since` set returns 403 `subscription_expired`. The endpoint shares the P100 guided-setup IP bucket and
uses its own six-per-account-per-minute bucket.

Success is HTTP 200:

```json
{"request_state":"pending","telegram_url":"https://t.me/<bot>?start=<opaque>"}
```

A pending call returns the same active request and link. A call after a final
(`approved`/`denied`) or expired cycle creates a new pending request with a new
id and link. When that call closes an expired cycle — including one already
persisted as `denied` with `expired_at` by a status read — it queues an expiry notice to the old
cycle's bound chat (if any). Clients poll the status route for the current
state and treat `POST /request` as the explicit "ask for another cycle" action.
Older cycles remain addressable by id until [opt-in history cleanup](history-retention.md)
retires them. The last retired decision on an account keeps the status
visible after its messages, Telegram identifiers and original link are gone.
An outstanding subscriber expiry notice still blocks retirement of that
account's latest cycle. This endpoint returns only the current request. The
response schema keeps `request_state` and nullable `telegram_url` for forward
compatibility; a successful request is `pending` with a link. Final states are
read from the gateway status route, which reads the latest cycle. Responses
carry `Cache-Control: no-store`. Unknown JSON fields return 400.

A pending request whose link deadline
(`VPNCTLD_SUFLYOR_P100_REQUEST_TTL_SECS`, default 7 days, clamped to 1 hour..30
days) has passed is persisted as `denied` with a null link. The next explicit
`POST /request` then starts a new cycle.

The sibling gateway calls:

```rust
p100_telegram::request_state(&state, &account_id).await
    -> anyhow::Result<String> // "none" | "pending" | "approved" | "denied"
```

`none` means no request row. `request_state` follows the latest cycle; expired
pending latest becomes `denied` before the string is returned. A database error
is returned as `Err` and the status route renders `none`. The daemon passes
`p100_telegram::router()` to `axum::Router<AppState>`; the route module is
merged into the public router by the sibling gateway change.

### Telegram webhook

`POST /api/v1/suflyor/p100/telegram/webhook` is a Telegram webhook, not an app
endpoint. It requires exactly one
`X-Telegram-Bot-Api-Secret-Token` header equal to
`VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET` (constant-time compare). A mismatch is
401. The body cap is 8 KiB. Only `message` and `callback_query` updates are
handled; every other update is recorded and acknowledged.

- `/start <opaque>` in a private chat where `chat.id == from.id` binds the
  request once and queues the owner notification plus subscriber
  acknowledgement. A link already bound to another chat queues one refusal to
  the new chat and never changes the binding. An expired, final or unknown link
  never binds a new cycle. The owner message carries the account id, request
  id, inline Approve/Deny buttons and `/approve <uuid>` / `/deny <uuid>`
  fallbacks.
- `/approve <uuid>` and `/deny <uuid>` are accepted only when `from.id` equals
  the numeric owner id. Inline callbacks are authorized the same way. A
  decision is accepted only while that exact request id is pending and its
  `expires_at` is still in the future; an expired pending request is persisted
  as denied/expired and cannot be approved. Repeating a decision on an already
  expired cycle returns the final state and may enqueue the idempotent expiry
  notice, never an approval. Repeated attempts return the final state and
  cannot flip it or decide a newer cycle. The subscriber's bound chat receives
  one confirmation naming the request id.
- Both Bot API methods require an HTTP 2xx response and JSON `ok: true`.
  `sendMessage` must return a `result` object with a positive integer
  `message_id`. If `chat` is present, its numeric `id` must match the
  intended recipient. A missing or invalid receipt leaves the outbox row
  unsent and returns HTTP 503 to the webhook caller. `answerCallbackQuery`
  succeeds only with the Boolean `result: true`. A failed answer also returns
  503. Replaying the same callback retries the answer without repeating the
  decision or resending confirmed messages.
- `update_id` is recorded in `suflyor_p100_telegram_updates`. After cleanup
  `suflyor_p100_replay` retains the exact processed IDs as bits, with no
  request associations. Replaying the
  same update flushes unsent outbox rows and returns without changing state or
  enqueueing duplicates. `suflyor_p100_telegram_outbox` is unique by
  `(request_id, kind)`; `sent_at`, `attempts`, `last_error` and `lease_until`
  make failures observable. Delivery is at least once. If Telegram accepts a
  message but its receipt is lost or invalid, or the sender crashes before
  `sent_at` commits, a retry can repeat that one message.
  The request-level lease is held for the whole flush; a second concurrent
  handler waits up to five seconds, then returns 503. Each row also has a
  60-second lease. When a flush observes an empty queue, a concurrent
  `/start` that appends a notice takes responsibility for flushing it.
  That append alone must not cause a 503. A pending notice held by an
  interrupted sender still requires a retry.
  If a sender crashes, its leases expire and the next delayed
  Telegram retry resumes; a stale release cannot clear a successor's lease.

### Configuration

By default the bot token and notification language come from the existing
`/admin/settings/notifications` values; the global notification bot and its
database rows are otherwise untouched. A dedicated bot can instead use a
server-side token file:

```sh
# Optional. If set, only this file is used; it must exist and validate.
VPNCTLD_SUFLYOR_P100_TELEGRAM_TOKEN_FILE=/etc/vpnctl/suflyor-p100-bot.token
# Required unless the legacy global token is used.
VPNCTLD_SUFLYOR_P100_TELEGRAM_OWNER_ID=123456789
# Required. Bot username without '@', for the https://t.me/<bot>?start= link.
VPNCTLD_SUFLYOR_P100_TELEGRAM_BOT_USERNAME=suflyor_access_bot
# Required unless VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET_FILE is set.
VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET=<webhook-secret>
```

`VPNCTLD_SUFLYOR_P100_TELEGRAM_TOKEN_FILE` takes priority over the global
inventory token. When it is present, the file is the only token source: a
missing, unreadable, oversized, empty or malformed file keeps the bot
unavailable (HTTP 503) and never falls back to the global notification bot.
The file is trimmed of surrounding whitespace and must contain one valid
Telegram bot token (`<digits>:<token>`). This path is what lets the separate
P100 bot run without any global inventory Telegram token; explicit owner id,
bot username and webhook secret are then sufficient. The global notification
language is reused when the global config row exists; otherwise locale is
`en`.

`VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET_FILE` takes priority over
`VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET` with the same fail-closed rule: if the
file variable is present, its file is the only webhook-secret source.
A missing or invalid secret file keeps the bot at 503 and never falls back to
the env secret. Valid values are 1..256 bytes of `[A-Za-z0-9_-]`.

If `OWNER_ID` is unset, a purely numeric positive
`notification_settings.telegram_chat_id` is reused as the owner id when the
global config exists. The bot stays unavailable (HTTP 503) until the selected
token source, owner id, username and selected webhook-secret source are valid.
No global notification settings or delivery state are written by this module.
Install token and secret files as `root:user 0640` (or `0600`) and never put
live values in the repository, shell history or logs. Neither file path nor
contents are logged; failure messages name only the environment variable.

Telegram API egress must be explicit. `VPNCTLD_SUFLYOR_P100_TELEGRAM_PROXY`
takes an `http://` or `https://` HTTP CONNECT proxy URL and is passed to
reqwest as `Proxy::all`. When it is unset, the existing
`VPNCTLD_HTTPS_PROXY` setting is used. The notification page's SSH-based
`proxy_via_server_id` egress dropdown is not used by this bot; set one of the
HTTP proxy variables instead. Ambient `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`
values are ignored so an unrelated host-wide proxy cannot silently receive the
Bot API URL. An invalid configured proxy disables the bot instead of silently
falling back to a direct connection. Delivery logs and outbox `last_error`
use fixed failure categories, the HTTP status when available and a numeric
Telegram `error_code` in the range 100–599 when supplied. They never include
request or response content, Telegram descriptions, identifiers supplied by
the caller, credentials or URLs.

`VPNCTLD_SUFLYOR_P100_TELEGRAM_API_BASE` is optional and exists for a loopback
mock Telegram server during stand verification. It must be
`https://api.telegram.org` or an `http://127.0.0.1:...` / `[::1]` base.

Register the webhook once, outside the daemon, with placeholders replaced from
the env file (never put a live token in shell history):

```sh
curl -sS "https://api.telegram.org/bot${BOT_TOKEN}/setWebhook" \
  --data-urlencode "url=https://<public-host>/api/v1/suflyor/p100/telegram/webhook" \
  --data-urlencode "secret_token=${WEBHOOK_SECRET}" \
  --data-urlencode 'allowed_updates=["message","callback_query"]'
```

The public ingress must route exactly that POST path to vpnctld, forward the
secret header, keep HTTPS and the 8 KiB body limit, not cache it, and not add
app authentication. The app endpoint is routed like the existing Suflyor
assistant and keeps `Authorization`, `X-Vpnctl-Identity` and the trusted
`X-Real-IP` handling. See [deployment.md](deployment.md).

## 3. Verification Checklist

- [ ] The separate token file works with no global inventory Telegram config
      when owner id, bot username and webhook secret are explicit; a missing,
      empty or invalid token file returns 503 and never falls back to the global
      bot.
- [ ] The webhook secret file has priority over the env secret; a missing or
      invalid secret file returns 503 and never falls back to env.
- [ ] Global notification settings and delivery rows are unchanged by the P100
      bot configuration.
- [ ] Both identity forms succeed; unknown, malformed, disabled and lapsed
      Boosty accounts receive 401/403 without creating a row or Telegram call.
- [ ] The first request creates one pending row; a repeated request returns the
      same `request_state` and the exact same `telegram_url`; restart preserves
      both.
- [ ] An approved, denied or expired cycle does not block the next explicit
      request: it creates a new pending row and a new link; the old link cannot
      bind it and an old approve/deny button cannot decide it. `status` reads
      the newest cycle.
- [ ] `{}` works, unknown fields and bodies above 2048 bytes are rejected.
- [ ] A pending row past its deadline becomes denied; the next request opens a
      fresh cycle.
- [ ] A private `/start` binds the first chat, sends exactly one owner request
      and one subscriber acknowledgement; a second chat is refused and the
      original binding is unchanged; replaying the same `update_id` sends no
      duplicate.
- [ ] Only the numeric owner id can approve/deny by command or callback; a
      non-owner is refused; approve then deny cannot change an approved row.
- [ ] An approve after `expires_at` becomes denied/expired in the same
      transaction; the old button cannot approve it.
- [ ] The subscriber gets exactly one decision confirmation naming the request
      id; approval says "connect when P100 is free" and never claims an active
      stream was displaced. Denial/expiry names only that cycle.
- [ ] A rejected send, missing or malformed message id, or mismatched chat
      leaves the same outbox row pending and returns 503. A valid receipt on
      replay marks it sent and clears the error. Further replays send nothing.
- [ ] A missing, false or non-Boolean callback result returns 503. A retry
      with `result: true` succeeds with the original decision and outbox intact.
- [ ] Two concurrent flushes for one request (barrier) produce one send per
      outbox row, not a duplicate before `sent_at`; the loser waits or gets 503.
      A crashed lease recovers after expiry and a restart resumes pending rows.
- [ ] Logs and stored errors keep the HTTP status and valid API code while
      excluding sensitive markers in descriptions, tokens and URLs.
- [ ] `VPNCTLD_SUFLYOR_P100_TELEGRAM_PROXY`/`VPNCTLD_HTTPS_PROXY` reaches a
      loopback HTTP CONNECT mock and an invalid proxy leaves the bot at 503.
- [ ] Run on an immutable stand SHA: `cargo fmt --all -- --check`,
      `cargo check --workspace --all-targets`, the inventory and daemon tests,
      then repeat the webhook contract against a loopback mock. No real bot
      registration or live message is part of this task.

### Test seam

- Production: `p100_telegram::router() -> axum::Router<AppState>` reads
  inventory/env per request. The sibling P100 router merges it.
- Tests: `#[cfg(test)] p100_telegram::router_with_runtime(P100Runtime)` returns
  the same routes with injected settings. Mount it with `.with_state(state)`.
- `P100Runtime::for_tests(token, owner_id, username, webhook_secret, api_base)`
  is a `#[cfg(test)]` constructor. Its `proxy`, `locale` and `ttl` fields are
  `pub(crate)` and may be set after construction. Point `api_base` at
  `http://127.0.0.1:<port>` for a mock Telegram Bot API; no live network is
  needed. `P100Runtime` Debug redacts the token, secret, API base and proxy.
- Webhook secret env: `VPNCTLD_SUFLYOR_P100_TELEGRAM_SECRET`. Owner env:
  `VPNCTLD_SUFLYOR_P100_TELEGRAM_OWNER_ID`. Bot username env:
  `VPNCTLD_SUFLYOR_P100_TELEGRAM_BOT_USERNAME`. Proxy env:
  `VPNCTLD_SUFLYOR_P100_TELEGRAM_PROXY` (fallback `VPNCTLD_HTTPS_PROXY`).
  The token itself is seeded through
  `SqliteInventory::set_telegram_config(Some(<token>), Some(<chat-id>), None)`
  or left out when using `router_with_runtime`.
- `p100_telegram::request_state(&state, &account_id).await ->
  anyhow::Result<String>` is the gateway seam; seed the row with
  `suflyor_p100_create_request` or `suflyor_p100_decide` instead of overriding
  the result.
- Inventory creation: `suflyor_p100_create_request(account_id, request_id,
  start_token, now, expires_at, SuflyorP100CreateNotices { expired_text })`
  returns `SuflyorP100CreateOutcome { request, expired_request_id }`. The
  caller should flush `expired_request_id` to deliver the old expiry notice.
- Inventory decision: `suflyor_p100_decide(update_id, request_id, approve,
  decided_by, now, SuflyorP100DecisionNotices { decided, expired })` returns
  `Updated`, `Expired`, `AlreadyFinal` or `Duplicate`.
- Outbox leases: `suflyor_p100_acquire_outbox_lease`,
  `suflyor_p100_release_outbox_lease`, `suflyor_p100_claim_outbox` and
  `suflyor_p100_has_pending_outbox`. A barrier test can hold the first row
  lease and prove the second claim returns `None`; the HTTP-level test should
  see one `sendMessage` for that row.
- Subscriber ownership is created by posting a private `/start <token>`
  update with matching `chat.id` and `from.id`; the owner id comes from the
  runtime/env, never from the update. The latest request is readable through
  `suflyor_p100_request`, the full cycle history through
  `suflyor_p100_request_history`, and an individual cycle through
  `suflyor_p100_request_by_token` / `suflyor_p100_request_by_id`.
- Idempotency/retry assertions: `suflyor_p100_update_processed(update_id)`
  proves the update row; `suflyor_p100_outbox(request_id)` exposes `sent_at`,
  `attempts`, `last_error` and `lease_until`; `suflyor_p100_pending_outbox` is
  the retry view. Replaying the same update must not add outbox rows or change
  the request; after a mock send failure the webhook returns 503, leaves one
  pending row, and a replay after recovery marks it sent once.
