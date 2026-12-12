# Spec: durable Boosty sessions and trustworthy automatic provisioning

## 1. Intent & invariants

- Keep automatic provisioning for eligible paid subscribers. Never infer a
  subscriber's identity from a display name or remove existing VPN identities.
- Reuse the access token returned by OAuth until HTTP 401. Save access and
  refresh tokens together before requesting the roster, including dry runs;
  failed/cancelled roster requests must not lose the session. HTTP 403 must
  not rotate tokens: it means access to the selected blog is forbidden.
- Quick Connect imports an existing browser session, not an independent OAuth
  grant. External session revocation still requires reconnection in the admin
  UI; caching tokens cannot recover a revoked refresh credential.
- Quick Connect requires a nonempty blog, access token, refresh token and
  device ID from one import. An incomplete import fails before saving anything.
- Reject incomplete, mispositioned or duplicate subscriber pages before any
  reconciliation mutations. A changing total aborts the pass for a later retry.
  Response `offset` may identify the current start or the next position (the
  requested start plus actual returned rows); other positions are rejected.
- Recheck subscriber links in the auto-create transaction. If any link already
  exists, do not create or report another user. Intentional manual links from
  multiple VPN users to one subscriber remain supported.

## 2. Interface / data contract

`SqliteInventory::save_boosty_session(&self, expected: &BoostySettings,
access_token: &str, refresh_token: &str) -> Result<bool>`:

- Compare stored blog, access token, refresh token and device ID against
  `expected`; a mismatch returns `false` without changing or auditing anything.
- With matching credentials, atomically persist both nonempty new tokens and
  one `boosty.session.refreshed` audit row without credential values. Return
  `true`; an identical pair returns `true` without an audit row.
- Empty/whitespace-only new tokens return an error. Database/audit failures
  roll back both tokens. The bridge aborts when this save fails or returns false.

`add_boosty_user` keeps its signature and returns `AlreadyExists` when the
subscriber is already linked, before inserting anything. Successful creation
and its `boosty.provision` audit row commit together with all initial grants.
Only a committed creation appears in `SyncReport::provisioned`.

## 3. Verification checklist

- [ ] Two sync passes reuse the refreshed access token with one OAuth request;
  a later 401 renews again; roster failure/cancellation still preserves tokens.
- [ ] Session saves cover success, stale credentials, identical pairs, invalid
  new tokens and audit-trigger rollback; audit payloads contain no credentials.
- [ ] HTTP 403 never requests OAuth or changes stored credentials.
- [ ] Incomplete Quick Connect returns a web error without settings changes.
- [ ] Short/empty intermediate pages, wrong offsets, changing totals and
  duplicate subscriber IDs abort without user, lapse or report mutations.
- [ ] A complete paginated roster still creates eligible users automatically;
  an existing manual link prevents creation; retries do not report creation.

## 4. Scheduler

The daemon reads Boosty settings at the next scheduled sync or after 30 seconds,
whichever comes first. While disabled or after a settings read failure, it waits
30 seconds before checking again. A failed read skips the scheduled sync until
the settings can be read.

The first sync waits one configured interval from the first enabled observation
at startup or after a disabled observation. Subsequent intervals start when the
previous scheduled sync and any deployment finish. Saving a different interval
recalculates the next run from the same starting point. A shorter interval that
has already elapsed makes the next run due as soon as the change is detected.
The scheduler uses a 60-second minimum and treats a stored zero as the one-hour
default. The settings check stays bounded even for very large stored values.
The sync page shows the effective interval without rounding away seconds.
In both languages it explains that the idle scheduler picks up a changed
interval within 30 seconds. Each subscriber link selector identifies the
VPN account to choose and the subscriber it will be linked to.

A scheduled sync acknowledges an open `boosty.sync.failed` alert only after a
report with no action errors. Successful changes in a partial report still
deploy. Manual sync and Quick Connect use the same recovery rule. Failure logs
and alerts use safe categories and direct the operator to
`/admin/boosty?view=sync`. Never include provider bodies, request URLs,
credentials or arbitrary error text.
Settings reads, report persistence and alert acknowledgement also log only
the failed operation. Partial reports store safe action categories. The CLI
shows the error count and the sync page without printing arbitrary report
errors or claiming that a partial run completed cleanly.

- [ ] Pure clock fixtures cover the deferred first run, shortening and
  lengthening an interval, disabling and re-enabling, and the next run after a
  long sync. Legacy and extreme interval values keep settings checks bounded.
- [ ] A partial report keeps an existing failure alert open and attempts
  deployment for successful changes. A clean report clears the alert.
- [ ] English and Russian pages show an interval of 90 seconds exactly,
  describe the idle refresh delay and label each account selector.
- [ ] Provider, authentication and configuration errors containing fixture
  secrets leave no secret in the failure summary, scheduled log or alert.
- [ ] Inventory failure sentinels stay out of logs, CLI output and the
  persisted partial report. Successful changes in that report still deploy.

## 5. Lapse observations, reconciliation and manual confirmation

The bridge uses `observe_boosty_lapse_for` to record or clear a lapse for a
specific user and subscriber. It drops the decision if the user disappeared or
the link changed. An observation retains the earliest timestamp in the current
lapse. Actual changes commit with a `boosty.lapse.observed` or
`boosty.lapse.cleared` audit row whose payload contains only `lapsed_since`.
The legacy `observe_boosty_lapse` uses the same write path.

An unchanged lapse returns the stored value without writing. Once the locked
read establishes that a change is required, the update must affect exactly
one account. An ignored or otherwise unexpected row count rolls back the
transaction and returns `SqliteInventoryError::Invalid` with a fixed message.
The bridge stops that pass before making any access decisions.

If a roster has zero VPN-eligible subscribers, an absent subscriber's link is
protected from lapse writes and disables. An explicitly observed ineligible
subscriber still follows the configured grace rules. Dry runs leave lapses,
users, grants and the stored report unchanged.

`SqliteInventory::apply_boosty_subscription_state(&self, user: &UserId,
subscriber_id: i64, observed_lapse: Option<i64>) -> Result<bool>` applies only
the observation used to make the decision. After evaluating grace, the bridge
passes `Some(since)` to disable an enabled account whose stored lapse still
equals that timestamp. It passes `None` to enable a disabled account only while
the stored lapse is NULL. Both paths require the same user and subscriber in
the conditional update. A missing user, changed link, changed lapse or already
desired state returns `Ok(false)` without audit, report flip or deployment.
The existing `set_boosty_user_disabled` retains its link and status checks for
compatibility, independent of the lapse.

A committed flip returns `Ok(true)` and writes one `boosty-bridge` audit targeting
the user with action `boosty.enable` or `boosty.disable` and payload
`{"reason":"subscription reconcile"}`. Reconciliation, lapse observation or
clearing, and manual confirmation each require exactly one inserted audit row
for an actual change. A failed or ignored audit insert rolls the change back
and returns an error. The operations preserve links, grants and credentials.

The enable-only report records each pending manual disable in both
`lapsed_pending` and `lapse_decisions`. Each `lapse_decisions` entry maps the user
ID to the exact pair of subscriber ID and stored lapse timestamp. Older reports
deserialize with an empty map and cannot authorize a manual disable.

`SqliteInventory::confirm_boosty_lapse(&self, user: &UserId, subscriber_id: i64,
since: i64, expected_report: &str, expected_synced_at: &str) -> Result<bool>`
requires a JSON object matching the bridge's full `SyncReport` schema, including
the types of known fields unrelated to the decision. Both pending entries must
match. The web snapshot binds the user, raw report and `last_sync_at`. The
transaction checks those exact report bytes and timestamp against the current
row alongside the enabled user, subscriber and lapse. Saving identical bytes
with a different timestamp invalidates the decision.

A successful transaction flips the disabled flag and writes one `admin`
`boosty.disable` audit with `{"reason":"operator-confirmed lapse"}`. A stale or
absent decision returns `false` without writing. A database or audit error rolls
back the transaction. The report is never logged, and account IDs and grants are
preserved. Once started, confirmation and deployment scheduling survive HTTP
cancellation. Only a committed change queues deployment.

- [ ] An anomalous zero-eligible roster leaves an absent subscriber's lapse
  unchanged, including an unset lapse. A present expired subscriber follows
  the grace rules.
- [ ] Only pending manual disables carry decision pairs. A legacy, stale or
  malformed report, a changed link or lapse, and a repeat confirmation cannot
  disable a user. Audit failures roll back both observation and confirmation.
- [ ] A timestamp change between the web read and the write rejects identical
  report bytes. Mistyped subscription and non-decision fields fail closed.
- [ ] Recovery or a fresh lapse between the grace decision and the update
  prevents a stale disable. A new lapse prevents an outdated enable. A still
  current decision flips once and produces the exact reconcile audit.
- [ ] SQLite triggers that abort or silently ignore audit inserts roll back
  changed observations, cleared lapses, manual confirmations and both
  reconcile directions.
- [ ] Ignoring the account update itself fails both a new lapse observation
  and recovery. The prior lapse and audit log remain unchanged.
- [ ] Cancelling the request after commit still schedules one deployment.
  A stale or failed confirmation schedules none.
