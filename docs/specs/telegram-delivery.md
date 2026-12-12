# Telegram delivery

## Intent & invariants

Telegram credentials must not introduce curl configuration directives, including
when an invalid value already exists in inventory. Delivery keeps request contents
out of process arguments and diagnostics. Digest delivery must retain all rendered
text while respecting Telegram's per-message limit.
Changing delivery settings and recording that change in the audit log are one
operation. A repeated save must leave the settings and audit log untouched.

## Interface / data contract

### Notification settings

- Notifications renders separate Save and Disable forms for
  `POST /admin/settings/telegram`. Each carries hidden `intent` and `revision`
  fields. Pressing Enter in Save can only save. Offer Disable whenever a
  token, chat or route is stored, including a missing server.
- `intent=save` requires `revision`, `telegram_bot_token` and `telegram_chat_id`.
  Both credential fields must be present even when empty. A blank token
  always retains the saved token, including when the chat is blank. A supplied
  token replaces it. A blank chat clears only the chat. The optional
  `proxy_via_server_id` keeps the current route when omitted and selects direct
  delivery when empty. A nonempty server id must be valid and present in
  inventory. Trim only credential and route values.
- `intent=disable` takes only `revision` alongside the intent. Clear token,
  chat and route together without requesting the secret again.
- Direct POSTs without either hidden field retain the original contract.
  Require both credential fields and allow the optional route as for Save,
  but two explicitly empty credentials disable Telegram and clear the route.
- Decode names before checking duplicates. Reject missing, duplicate, unknown
  or invalid fields, including an unpaired intent or revision, with a localized
  400. Match intent exactly and require canonical unpadded base64url for the
  32-byte revision. Never return submitted data or internal error details.
- Compute the revision from the rendered settings using HMAC-SHA256 with the
  admin session secret and the domain prefix `vpnctl.admin.telegram.settings.v1\0`
  (final NUL byte). In order, encode token, chat and route as byte 0 for
  absent or byte 1 followed by an unsigned 64-bit big-endian UTF-8 byte length
  and the bytes for present. Exclude language and timestamps. Both forms for
  the same settings carry the same revision.
- Verify the revision against the current settings before resolving submitted
  values. Pass that same snapshot to the transactional comparison below.
  A stale Save or Disable, a concurrent delivery change or a missing selected
  server gives a localized 409 without writes. Signing and database errors
  hide the forms on GET and give a safe 500 on POST. Success redirects to
  `/admin/settings/notifications#telegram-notifications`. The page masks the
  token, distinguishes incomplete settings and keeps a missing route visibly
  selected until the operator chooses a replacement or disables Telegram.
- `POST /admin/settings/notification-language` accepts only a single
  `language=ru` or `language=en`. Invalid forms return a localized 400.
  Success redirects to `/admin/settings/notifications`. Language is independent
  of Telegram credentials and route availability.

The public inventory method accepts the final, validated field values.

```rust
pub async fn set_admin_telegram_config(
    &self, expected: &TelegramConfig, token: Option<&str>, chat_id: Option<&str>,
    proxy_via_server_id: Option<&str>,
) -> Result<bool>
```

- In `BEGIN IMMEDIATE`, compare only the stored token, chat and route with
  `expected`, preserving the current language. Return `Ok(false)` for a stale
  triple or an absent selected server, even on an otherwise identical save.
  A matching save returns `Ok(true)`, including a no-op and an explicit
  `None, None, None` reset. Two competing changes with the same expectation
  can only have one winner. Keep the existing low-level `set_telegram_config`
  semantics unchanged.
- A real change writes exactly one settings update and one audit row with
  actor `admin`, action `settings.telegram.set`, null target and only
  `{"token_set":bool,"chat_id_set":bool,"proxy_via_server_id":string}`.
  Use `""` for direct delivery. Never include the token or chat identifier.
- `set_notification_language(&self, lang: Option<&str>) -> Result<()>` changes
  only the language and timestamp under the same transaction rules. Its audit
  has actor `admin`, action `settings.notification.language`, null target and
  exactly `{"language":lang}`, including JSON null when cleared.
- Both operations skip all writes, including `updated_at` and audit, on a
  no-op. A missing singleton row (`id=1`) or a failed or ignored update or
  audit insert returns an error and rolls back the transaction.

### Delivery

- Both the settings POST and transport constructor accept bot tokens only in the
  form `<digits>:<ASCII letters, digits, underscores or hyphens>`, with nonempty
  components and a minimum total length of 20 characters. The settings form trims
  surrounding whitespace before validation; retained tokens are also validated.
- Chat IDs must be numeric (optionally prefixed with `-`) or an `@`-prefixed
  channel name containing ASCII letters, digits and underscores. Both boundaries
  apply the same validation. Credentials are never included in validation errors.
- Both transports supply the URL and JSON request through curl's stdin
  configuration. Local curl receives its configured HTTP proxy there too. Curl
  configuration values escape backslashes, quotes, CR and LF. The SSH relay's
  command line contains only fixed options.
- Diagnostics expose fixed failure categories and numeric curl, HTTP or Telegram
  API codes when available. Debug output indicates the configured delivery modes.
  Upstream bodies, curl and SSH stderr, and request data stay out of diagnostics.
- The response body is capped at 64 KiB on both transports, before UTF-8 and JSON
  decoding. Success requires the complete response, a 2xx HTTP status and
  `ok: true`. Sending requires a positive integer `message_id` representable
  as an `i64`. Editing accepts an edited Message with the same ID or the
  Telegram boolean success value `true`.
- Digests are sent sequentially as HTML messages of at most 4096 UTF-16 units
  after entity parsing (a conservative character bound). Tags are closed and
  reopened at boundaries; entities and Unicode characters are never split.
  A digest that already fits retains its exact rendered bytes.
- `POST /admin/settings/digest-now` redirects and writes `settings.digest.send`
  only after every message succeeds. Unavailable transport returns 400; delivery
  failure returns 502. A failed later message may leave earlier messages delivered.
  The scheduler logs delivery errors and skips unavailable transport.

## Verification checklist

- [ ] Exercise explicit clearing, partial settings, retained routes and tokens,
      encoded duplicate names, unknown fields and both interface languages.
- [ ] In two tabs, change only the token and reject both stale actions. A
      language change leaves both forms valid. Saving a route without a chat
      retains the token. Only the separate Disable form removes it in the UI.
- [ ] Check concurrent saves, missing servers, no-op timestamps, exact audit
      payloads and rollback on ignored or aborted settings and audit writes.
- [ ] A missing route stays selected without enabling delivery. The form
      remains usable on a narrow screen, including long server labels.
- [ ] Reject quote, CR, LF, backslash and malformed credential inputs at both boundaries.
- [ ] Rejected settings submissions do not mutate configuration or write audit rows.
- [ ] Local and remote curl configuration cannot gain injected directives.
- [ ] Fake credentials and message text stay out of arguments and diagnostics,
      including when curl, SSH or the Telegram API emits them in an error.
- [ ] Exercise the exact byte cap, oversized multibyte and malformed replies,
      missing or unusable send IDs, and both documented edit success results.
- [ ] Short digest bytes are unchanged; long digests retain all text and balanced HTML.
- [ ] Cover the exact size boundary, entities, nested tags and non-BMP characters.
- [ ] Exercise success, curl failure and Telegram API failure on a later message;
      failed or unavailable delivery must not redirect or write a success audit.
