# Spec: Public base URL for user-facing links

## 1. Intent & Invariants

- The address users' apps reach vpnctld at is operator configuration, not code.
  No owner domain is compiled into the daemon.
- The app config URL (`<base>/api/v1/app/config/<device_id>`, also the QR
  payload) and the Mihomo subscription URL (`<base>/api/v1/sub/<token>`) are
  built on the configured base; without one, on `http://<request Host>`.
- Delivery Flow A's recommended Hiddify / sing-box URL and QR use
  `<base>/sub/<token>`, with the same base selection as
  the chain subscription. The legacy Overview fallback URL stays unchanged.
- Response bodies of `/sub`, `/api/v1/sub` and `/api/v1/app/config` do not
  change (byte contract); only admin pages and their QR codes change.
- Existing installs keep the URLs they showed before: migration 0059 sets
  `https://ninitux.com` only where users already exist; fresh installs get none.
- Every effective change writes one `settings.public_url.set` audit row in the
  same transaction as the update; saving the same value writes none.

## 2. Interface / Data Contract

```text
display_settings.public_base_url TEXT NULL            (migration 0059)
SqliteInventory::get_public_base_url() -> Result<Option<String>>   empty string reads as None
SqliteInventory::set_public_base_url(Option<&str>) -> Result<()>   None clears (no audit)
SqliteInventory::update_public_base_url_audited(actor, Option<&str>) -> Result<bool>
  false and no audit row when unchanged; true plus one audit row otherwise
POST /admin/settings/public-url   exactly one form field public_base_url=<value>
  public_base_url=              -> clear, 303 to /admin/settings/system#public-address
  http(s)://host[:port][/path]  -> normalise, remove trailing slashes, same 303
Settings -> System shows the field (#public-address).
```

Decode the form field name and value once. Missing or bare names, duplicates
(including encoded aliases), unknown fields and invalid form encoding fail
with HTTP 400. An explicitly submitted value is trimmed before normalisation.
An empty value clears the setting. An empty request never clears it.
Require an explicit HTTP or HTTPS scheme, `://` and a nonempty authority.
Reject user information, backslashes, embedded control characters, queries
and fragments. Both the trimmed input and the canonical URL after URL
serialisation and removal of trailing slashes must fit in 512 bytes.
Percent-encoding a non-ASCII path can expand it. Every accepted URL must
normalise to the same value when saved again. Validation errors give localised
guidance in English or Russian without repeating submitted data.

The audited write reads the singleton under a write transaction. An unchanged
value skips both writes. An effective change updates exactly one row and
records one `settings.public_url.set` event with target `display` and the
existing `from` and `to` payload. A missing singleton, a failed statement or
an ignored update or audit insert aborts the transaction and returns an opaque
HTTP 500, including when attempting to clear a missing row.

## 3. Verification Checklist

- [ ] Configured base appears in the overview QR URL and Mihomo URL; fresh install
      shows no owner domain (`admin_smoke` user_detail tests).
- [ ] Flow A itself contains the exact public HTTPS sing-box URL when accessed
      through a LAN Host; only an unset public base falls back to that Host.
- [ ] POST validates, normalises, audits once per change (`settings_integrations`).
- [ ] Malformed requests preserve the stored address and never echo input.
      Failed or ignored writes leave the address and audit history intact.
- [ ] Migration seeds only installs that already have users (`spec_public_base_url`).
