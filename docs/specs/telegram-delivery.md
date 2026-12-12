# Telegram delivery

## Intent & invariants

Telegram credentials must not introduce curl configuration directives, including
when an invalid value already exists in inventory. Delivery keeps request contents
out of process arguments and diagnostics. Digest delivery must retain all rendered
text while respecting Telegram's per-message limit.

## Interface / data contract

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
