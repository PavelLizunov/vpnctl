# Spec: Multi-Currency Exchange, Dynamic Pricing & Financial Math

## 1. Intent & Invariants

- **What:** Database schema, domain models, and financial calculation
  architecture for multi-currency server billing — converting fleet costs to
  any operator-chosen display currency with configurable markup/fee
  coefficients, accurate historical spend tracking, and forward-looking burn
  rate projections.
- **Invariants:**
  - No hardcoded currencies or exchange rates — any ISO 4217 code accepted.
  - All monetary values stored as integer hundredths (amount × 100) for every
    currency, regardless of its ISO 4217 exponent, to eliminate floating-point
    precision loss.
  - Exchange rates stored as integer micros (6 implicit decimal places);
    markup coefficients as integer basis points (4 implicit decimal places).
  - `i128` intermediate arithmetic prevents overflow for large amounts.
  - Historical "Total Spend" is immutable — payment snapshots record the
    converted value at payment time, never re-converted when rates change.
  - Same-currency conversions never apply markup (identity conversion).
  - Each settings change writes exactly one `audit_log` row in the same
    transaction. An unchanged submission writes nothing.
  - Zero impact on VPN node operation (pure management-plane, Class A).

## 2. Interface / Data Contract

### 2.1 Database Schema (migration `0058_currency_exchange.sql`)

**`currency_rates`** — exchange rate pairs:
| Column | Type | Notes |
|---|---|---|
| `base_currency` | TEXT PK | ISO 4217 (e.g. `'USD'`) |
| `target_currency` | TEXT PK | ISO 4217 (e.g. `'RUB'`) |
| `rate_micros` | INTEGER | Rate × 10⁶ (e.g. 89.5 → `89_500_000`), CHECK > 0 |
| `source` | TEXT | `'manual'`, `'ecb'`, `'cbr'`, etc. |
| `fetched_at` | TEXT | ISO-8601 UTC |

**`currency_settings`** — operator preferences (singleton, id=1):
| Column | Type | Default | Notes |
|---|---|---|---|
| `display_currency` | TEXT | `'EUR'` | Target for fleet summaries |
| `default_markup_bps` | INTEGER | `10700` | 1.07 = 7% fee, × 10⁴ |
| `markup_overrides_json` | TEXT | NULL | `{"RUB": 10700, "TRY": 11500}` |
| `rate_overrides_json` | TEXT | NULL | `{"USD/RUB": 89123456}` — precedence over rates table |
| `auto_refresh` | INTEGER | `0` | 0/1 daemon periodic fetch |

**`server_payments`** — immutable payment history:
| Column | Type | Notes |
|---|---|---|
| `id` | INTEGER PK | Auto-increment |
| `server_id` | TEXT FK | → `servers(id)` ON DELETE CASCADE |
| `paid_at` | TEXT | ISO-8601 UTC, defaults to now |
| `amount_minor` | INTEGER | Source amount × 100 for every currency |
| `currency` | TEXT | Source ISO 4217 |
| `cycle` | TEXT | `monthly`/`quarterly`/`semi-annual`/`annual` |
| `converted_minor` | INTEGER | Snapshot of display-currency amount × 100 at payment time |
| `display_currency` | TEXT | Target ISO 4217 at time of payment |
| `rate_micros_used` | INTEGER | Audit: rate applied |
| `markup_bps_used` | INTEGER | Audit: markup applied |
| `notes` | TEXT | Optional |

### 2.2 Financial Precision

**Storage format:**
- Monetary amounts: integer hundredths for every currency, including JPY and
  KRW: 100 JPY is stored as `10000`, just as 100 EUR is stored as `10000`.
  The `_minor` and `_cents` field suffixes both use this fixed scale.
  There is no `minor_units` column or per-currency exponent handling.
  The opening comment in migration `0058_currency_exchange.sql` incorrectly
  describes direct unit storage for JPY/KRW and a `minor_units` column in
  `currency_settings`; its actual schema and implementation use the fixed
  hundredths scale documented here. The migration is left unchanged.
- Exchange rates: `rate_micros` = rate × 1 000 000 (6 decimal precision).
- Markup coefficients: `markup_bps` = coefficient × 10 000 (basis-point
  precision). 1.07 → `10700`. 1.00 (no markup) → `10000`.

**Positive decimal amounts**

`vpnctl_inventory::positive_decimal_units(value: &str, decimal_places: u8) -> Option<i64>`
converts a strictly positive, finite decimal to integer units. Trim outer
whitespace and accept one optional leading `+`. The mantissa contains ASCII
digits and at most one `.`. Either side may be empty if at least one digit is
present. An optional `e` or `E` exponent may begin with `+` or `-` and must
contain one or more ASCII digits representing an `i64`.

Scale by `10^decimal_places` and round once to the nearest unit with ties up.
A positive value below half a unit returns `Some(0)`. Zero, negative or
malformed input, an exponent outside `i64`, and a rounded result above
`i64::MAX` return `None`. Work is linear in the input length and independent
of the exponent's magnitude, with constant auxiliary space.

Boosty prices and payments use two decimal places. A positive sub-kopeck
price can still identify a payer. Exchange-rate providers use six decimal
places after enforcing JSON number syntax and skip rates rounded to zero.

**Calendar billing input**

The optional `amount` field accepts a nonnegative decimal with at most two
fractional digits. A missing or blank field and explicit zero all mean free
billing. Trim surrounding whitespace and accept a dot or comma as the decimal
separator. At least one ASCII digit is required for nonblank input. For
example, `.5`, `0,50` and `00.50` all store 50 hundredths, and `12.` stores 1200.

Convert the digits exactly to integer hundredths, up to `92233720368547758.07`
(`i64::MAX` hundredths). Reject malformed values, excess precision (even
trailing zeros) and overflow with HTTP 400 before changing the billing record
or recording any initial payments. Metered billing retains its separate
six-decimal precision.

**Conversion formula:**
```
target_minor = source_minor × rate_micros × markup_bps
               ÷ (RATE_SCALE × MARKUP_SCALE)

where RATE_SCALE  = 1_000_000
      MARKUP_SCALE = 10_000
```

Currency conversion uses checked `i128` operations. The implemented rule in
`convert_minor` is `(wide + divisor / 2) / divisor`, using Rust integer division
(truncation toward zero). For nonnegative monetary amounts this is rounding to
nearest with ties up (half-up). `monthly_equivalent` applies the same rule
with 1, 3, 6 or 12 months as the divisor. Widen the amount to `i128` before
adding half the divisor so the formula holds across the full `i64` range.

For inverse rates, divide `1_000_000 × 1_000_000` by the reverse rate in
micros. For rates with a shared base, divide `target_micros × 1_000_000` by
`source_micros`. Use positive inputs and round each ratio once, half-up, with
`i128` intermediates. A derived rate that rounds to zero or exceeds
`i64::MAX` is unavailable. Rate lookup and nonzero conversions return `None`
in that case. An explicit override still takes precedence. A nonpositive
override makes the rate unavailable.

**Edge cases:**
| Case | Behaviour |
|---|---|
| source == target | Identity: returns input unchanged, markup NOT applied |
| amount = 0 | Returns 0, no rate lookup needed |
| missing rate | Returns `None` — caller surfaces as "unconvertible" |
| rate ≤ 0 or markup ≤ 0 | Returns `None` (defensive rejection) |
| intermediate or result overflow | Returns `None`; never wraps the converted amount |

### 2.3 Spend vs Burn Rate

| Metric | Source | Mutability |
|---|---|---|
| **Total Spend** | `converted_minor` of snapshots matching the selected display currency; a payment made in that currency counts its own `amount_minor` | Immutable; never shifts with rate changes |
| **Monthly Burn** | Each server's `billing.amount_cents` normalised to monthly, converted at current rates + markup | Recalculated live from current rates |
| **Annual Burn** | `monthly_burn × 12` | Derived |

A payment made in the selected display currency counts at its paid amount
(no conversion is involved, so legacy rows without a snapshot stay exact).
Other payments without a non-null snapshot for that currency are excluded from
Total Spend (`ServerPayment::historical_spend_in` is the one rule). The web UI
marks the subtotal incomplete and lists the affected servers. Switching the
display currency selects its stored snapshots; it never converts older payments
at current rates. Both summary paths count all recorded payments independently
of snapshot availability.

The inventory APIs `server_spend_and_count`, `server_total_spend` and
`get_fleet_billing_summary` return monetary totals in `i64` hundredths.
Per-server spend, fleet spend, monthly burn and annual burn must each fit
that range. A total of `i64::MAX` is valid. If a required total overflows,
return `SqliteInventoryError::Invalid` with a fixed description of the
affected total. Never clamp, wrap or return a partial summary. Annual burn
uses the rounded monthly total multiplied by 12.

### 2.4 Rust Domain Models (`crates/inventory/src/sqlite/models.rs`)

```rust
CurrencyRate        // One exchange rate pair
CurrencySettings    // Operator preferences (display currency, markup, overrides)
CurrencySettingsInput  // Patch-semantics update payload
ServerPayment       // Immutable payment record with conversion snapshot
ServerPaymentInput  // New payment input
ConversionResult    // Result of convert_amount()
FleetBillingSummary // Fleet-wide totals + per-server breakdown
ServerBillingSummaryItem  // Per-server line in summary
```

### 2.5 Inventory API (`SqliteInventory` methods)

**Currency rates:**
- `upsert_currency_rate(&self, rate: &CurrencyRate) → Result<()>`
- `list_currency_rates(&self) → Result<Vec<CurrencyRate>>`
- `get_rate(&self, base, target) → Result<Option<CurrencyRate>>` — checks overrides first

**Settings:**
- `get_currency_settings(&self) → Result<CurrencySettings>`
- `set_currency_settings(&self, input: &CurrencySettingsInput) → Result<CurrencySettings>` — patch semantics, audit-logged

**Conversion engine:**
- `convert_amount(&self, amount_minor, source_currency, target_currency) → Result<Option<ConversionResult>>`

**Payment history:**
- `record_server_payment(&self, sid, input: &ServerPaymentInput) → Result<ServerPayment>` — snapshots conversion, audit-logged
- `list_server_payments(&self, sid) → Result<Vec<ServerPayment>>`
- `server_total_spend(&self, sid, display_currency) → Result<i64>`

**Fleet summary:**
- `get_fleet_billing_summary(&self) → Result<FleetBillingSummary>`

**Pure functions (no DB):**
- `positive_decimal_units(value: &str, decimal_places: u8) → Option<i64>`
- `convert_minor(source_minor, rate_micros, markup_bps) → Option<i64>`
- `monthly_equivalent(amount_minor, cycle: BillingCycle) → i64`

### 2.6 Billing settings and controls

`POST /admin/servers/billing/settings` applies a partial update. Each submitted
field, including the optional `return_to`, may occur once after URL decoding.
Reject unknown fields, duplicates and invalid settings with a localized 400
before writing anything. Omitted settings keep their stored values. A valid
submission, including a no-op, redirects to the safe return target with 303.

- `display_currency` accepts three ASCII letters, trimmed and uppercased.
  The dropdown must select the saved code even outside the suggested list.
- `markup_coeff` edits the global default. Trim surrounding whitespace and
  accept ASCII digits with one optional dot or comma and at most four
  fractional digits. At least one digit is required. Reject signs, exponents,
  non-finite numbers, excess precision and values outside `0.0001` through
  `922337203685477.5807`. Parse and render integer basis points exactly,
  including values below 1 or above 2. An override for the display currency
  takes precedence for conversion into it. Show that coefficient separately
  without substituting it into the global input.
- `auto_refresh` accepts `1`, `true`, `on` or `0`, `false`, `off`. Show the
  saved choice explicitly in English and Russian. Explain the 12-hour schedule.
  Saving does not trigger a fetch. The manual refresh button remains separate.

Inside the write transaction, compare the merged settings, including both
override maps by content. A no-op preserves `updated_at` and adds no audit
row. A change must update the singleton once and insert one
`currency.settings.set` audit row. On failure, including an ignored write,
roll back and return a localized 500 without exposing database details.
Use the same decoder for both override columns on reads and writes. SQL
`NULL` means no map. Each non-null value must decode as a JSON object with
integer values in the `i64` range. An empty object `{}` is valid. Empty text,
JSON `null` and malformed maps are errors. Fail settings reads, dependent
conversions and settings updates without substituting defaults or changing
the stored values, timestamp or audit history. Keep stored content and raw
database and parser errors out of diagnostics.

**Other billing controls**
- **Inline rate override:** per-pair text input → populates `rate_overrides_json`.
- **One-click refresh:** button calls `exchange_rate_poller::refresh_exchange_rates`,
  which stores each fetched pair with `upsert_currency_rate`.
- **Fee breakdown:** every converted amount shows source amount, rate, markup,
  and final amount.
- **Payment history:** per-server table of immutable payment records with
  original + converted amounts.
- **Incomplete Total Spend:** use the existing warning style when payments lack
  snapshots for the selected display currency; mark fleet and per-server spend
  subtotals incomplete without adding live estimates to historical totals.
- **Missing rates:** monthly and annual fleet totals are marked incomplete,
  with a warning listing the missing source currencies. Profit and cost
  coverage remain unavailable until every configured cost can be converted.

### 2.7 Implemented exchange-rate refresh

The running [exchange-rate poller](../../daemon/src/exchange_rate_poller.rs) is
spawned during daemon startup. When `auto_refresh = 1`, it first refreshes after
30 seconds and then every 12 hours. Manual and scheduled refreshes use the
same ingestion rules.

- Try Frankfurter first, then open.er-api.com if the first fetch fails or has
  no usable rates. Each request has a five-second deadline including the body.
  Both requests together leave five seconds of the admin router's 15-second
  budget for local work.
- Require a successful HTTP response and at most 64 KiB of JSON, including
  streamed bodies. Validate the whole document before writing any rows.
  Frankfurter must return a list of objects with base `EUR`. The fallback
  must return an object with `result = success`, `base_code = EUR` and a
  rates object. Require three ASCII letters per currency code, normalize
  quotes to uppercase and reject duplicate usable quotes.
- Require JSON numbers for rates. A string, null, boolean, array or object
  in a rate field invalidates the whole document. Read the original decimal
  digits and optional exponent, then round once to the nearest millionth
  with ties up. For example, `1.0000025` becomes `1_000_003` micros and
  `5e-7` becomes one micro. Bound work by the document size and the 19
  digits of an `i64` regardless of exponent magnitude.
- Skip EUR identity pairs and numeric values that fall outside
  `1..=i64::MAX` micros after rounding. A number such as `1e400` must
  leave usable sibling quotes intact. Keep cached rows for missing or skipped pairs.
  If neither provider supplies a usable document, leave all cached rows and
  timestamps unchanged. Manual rate overrides retain precedence.
- Count a pair as saved only when its insert or update affects exactly one
  row. An ignored write counts as a failure and leaves any previous quote
  and timestamp intact. Continue with the other pairs. Return the number
  saved on partial success and an error if none were saved.
- `POST /admin/servers/billing/refresh-rates` redirects to the validated return
  target (303) only after at least one pair was saved. Otherwise return 503
  with localized guidance about saved rates and how to retry. Diagnostics
  may identify the provider and failure category but must omit URLs, response
  content and raw errors.

The superseded pre-implementation proposal is in git history
(`git show f7745e8:docs/specs/exchange-rate-ingestion.md`).

## 3. Verification Checklist (Definition of Done)

- [x] Migration `0058_currency_exchange.sql` creates all three tables, FKs
      cascade on server delete, singleton row seeded.
- [x] `convert_minor()` pure function handles identity, zero, large amounts,
      and rejects invalid rates — 10 unit tests pass.
- [x] All monetary arithmetic uses integer hundredths with `i128`
      intermediates — no floating-point anywhere in the conversion path.
- [x] Same-currency conversions return identity (no markup applied).
- [x] `CurrencySettings` supports patch-semantics update with audit logging.
- [x] Rate overrides in settings take precedence over `currency_rates` table.
- [x] `FleetBillingSummary` separates historical Total Spend (immutable
      snapshots) from forward-looking Monthly/Annual Burn (live conversion).
- [x] `cargo check -p vpnctl-inventory` passes clean.
- [x] `cargo test -p vpnctl-inventory --lib "servers::currency"` — 10/10 pass.
- [ ] Verify exact settings round trips, override precedence, both refresh
      choices and locales, invalid and duplicate fields, no-op submissions
      and rollback on ignored or failed settings and audit writes.
- [ ] Check both override columns with SQL `NULL`, `{}`, empty text and
      damaged JSON. Check ignored rate inserts and updates with zero and
      partial success and unchanged timestamps for failed pairs.
- [x] Daemon periodic rate fetch (when `auto_refresh = 1`, as specified in §2.7).
- [ ] Loopback tests cover fallback, invalid and oversized documents, rate
      bounds, cache preservation and sanitized failures. Handler tests verify
      safe redirects and localized 503 responses without contacting providers.
