# Metered server rental

## Intent & invariants

Track usage-priced VPS rentals that contribute a monthly estimate to the fleet
budget. Metered billing has no due date, renewal action, reminder, or recorded
payment. Fixed-term rental and payment history keep their existing behavior.

## Interface & data contract

- Migration 0086 creates `server_metered_billing`, keyed by server ID with
  cascading deletion. Amounts are exact signed 64-bit millionths of one currency
  unit. Currency is three uppercase ASCII letters.
- `SqliteInventory::{get,set}_server_metered_billing` read and save the record.
  A positive monthly estimate is required. `Hourly` also requires a positive
  hourly rate. `TenMinutes` uses a provider-supplied monthly equivalent and
  requires the hourly rate to be absent.
- Both setters reject a conflicting billing mode in the same write transaction.
  A metered save requires an existing server and writes
  `server.billing.metered.set` only when the values change.
- `SqliteInventory::clear_server_billing(sid, expected_metered)` removes only
  the expected mode in a write transaction and preserves all recorded payments.
  It returns `true` on removal and audits `server.billing.clear` against the
  server ID with `mode` set to `calendar` or `metered`. A missing server,
  missing configuration, or mode mismatch returns `false` without an audit.
- Billing & Rental and server Setup offer a metered option and show the exact
  estimate and any hourly rate. To change modes, clear the current
  configuration using `billing_mode=clear-calendar` or `clear-metered` on the
  existing billing form route, then configure the desired mode. Monthly budget
  and FX use the existing cent amounts, rounding half up before aggregation and
  currency conversion.

## Verification checklist

- [ ] Persistence, validation, cascade, and audit idempotency pass inventory
  tests. A rejected mode change leaves billing and payment history intact.
- [ ] Both Admin surfaces accept exact decimal inputs and show metered terms
  without calendar controls. Estimates appear in the fleet budget, including
  when converted to the display currency.
- [ ] Both Admin surfaces show the clear control only when configured. Clearing
  enables either mode to be configured and preserves payment history. Repeating
  a clear or sending a stale mode leaves inventory and audit unchanged.
- [ ] Upgrade and snapshot/restore preserve the inventory schema and records.
