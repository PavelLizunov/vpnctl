# Boosty delivery and user management

## Intent and invariants

An operator can open the VPN account from a Boosty delivery, identify it by the subscriber's name, and triage users by age or activity. Public subscriptions and credentials keep their existing contract.

An older admin form must never replace a subscriber or remove a newer link.
One Boosty subscriber can still cover several VPN accounts. Changing a link
clears the lapse only on that account and preserves every other user field and
all grants. Linking never creates an account or grants server access.

## Interface and data

- The Boosty queue links to the confirmed vpnctl user on the admin origin. Older jobs can use their confirmed creation record. An intent alone does not produce a link.
- The user overview has an admin-only plain-text note. Existing users start empty. A new Boosty user gets the subscriber name and tier in the initial note when available. Later provisioning attempts preserve operator edits.
- `POST /admin/users` accepts an optional `admin_note`. `POST /admin/users/{id}/note` requires `admin_note` and redirects to the overview on success. Empty input clears the note. Notes are trimmed, line endings are normalized, and values above 2,000 Unicode characters or containing NUL are rejected. An unknown user returns 404. A changed note writes one `user.note.set` audit row without the text. Saving the same value writes none.
- The user list shows creation time and last observed activity in Moscow time. Activity uses the same signals as the overview. Date headers sort in either direction, preserve search, and show users without recorded activity last.

### Subscriber links

`SqliteInventory::set_boosty_admin_link(&self, user: &UserId, expected: Option<i64>,
desired: Option<i64>) -> Result<bool>` checks the current link and writes the
change in one transaction. Only these two transitions can return `Ok(true)`.

| Expected | Desired | Required current state |
|---|---|---|
| `None` | `Some(id)` | Existing unlinked user and a positive subscriber ID |
| `Some(id)` | `None` | Existing user linked to exactly that ID, including legacy zero or negative IDs |

Only removal can use a nonpositive subscriber ID. It must match the stored
value exactly. A missing account, changed link, repeat, nonpositive new ID,
two missing IDs or two supplied IDs return `Ok(false)` without writes or audits.
The legacy `link_boosty_subscriber` and `unlink_boosty_subscriber` keep their
signatures and no-op behavior. CLI linking can explicitly replace a link.

Each actual change clears `boosty_lapsed_since` and inserts exactly one audit
row targeting the user in the same transaction. The actor is `admin` for the
conditional web operation and `cli` for the legacy operations. A link or
relink records `boosty.link` with only `{"subscriber_id": id}`. An unlink
records `boosty.unlink` with a NULL payload. Database and audit errors roll
back the entire transaction and return `Err`.

`POST /admin/boosty/link` accepts the selected `user` and `subscriber_id` and
requires an unlinked account. Roster-backed forms retain the current blog and
paid subscriber checks. `POST /admin/boosty/unlink/{user}` requires the hidden
`subscriber_id` shown when rendering that link. Missing or malformed values,
nonpositive IDs for new links and unmatched nonpositive IDs for removal
return 400. A stale or repeated request with a positive ID returns 409.
Both errors give localized guidance to reload and verify the account.
Neither route retries unconditionally.

## Verification

- Open a confirmed legacy Boosty job and a new job that has not finished deploying. Verify the links and that an intent alone has no link.
- Save, reload and clear a note. Verify escaped markup, rejection of invalid input, and audit behavior. Confirm no note appears in subscription responses.
- Sort both date columns in both directions with and without search. Verify stable order for tied dates and users with no activity.
- Submit stale link and unlink forms after a different subscriber has been linked. Verify the newer link, lapse and grants survive with no new audit.
- Remove exact zero and negative legacy IDs from the web UI. Reject repeated or mismatched removals and new links with these IDs without changing the account or adding an audit.
- Verify localized failures for malformed forms and repeated requests. Link two accounts to one subscriber and unlink one without affecting the other.
- Verify exactly one audit for each web and CLI change, none on retries, and rollback when writing the audit fails.
