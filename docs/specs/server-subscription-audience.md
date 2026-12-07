# Server subscription audience

## Intent and invariants

An operator can restrict an existing node’s subscription profiles to one
granted account. Derive visibility from the explicit setting and the existing
grant and protocol policy. The setting controls delivery. Node deployment and
underlying grants keep their existing behavior. Existing nodes default to the
current grant-based audience.

## Interface and data contract

- Setup lets the operator select a granted, enabled user or restore delivery to
  all granted users. Show the saved selection. If the selected account was
  deleted, show an empty restricted audience.
- `get_server_subscription_audience(&ServerId) -> Result<ServerSubscriptionAudience>`
  returns `AllGranted` or `Restricted(Option<UserId>)`. A missing server is an
  error. `set_server_subscription_audience(&ServerId, Option<&UserId>) -> Result<()>`
  saves an eligible selection or clears the restriction. Validate and update
  inside one write transaction. Audit actual changes only.
- A removed grant leaves the restriction in place and prevents delivery.
  Deleting the selected account keeps an empty restriction until the operator
  selects another account or explicitly clears it. Backup and restore preserve
  the setting, including an empty restriction.
- Token subscriptions, application configs, and CLI subscription output use the
  same restricted candidates. Standard format, visibility, and grant checks
  still apply to the selected account.

## Verification

- Default, selected, rejected, and cleared audience. Idempotent writes and audit
  rollback. Removing a grant or deleting the selected account fails closed.
- Admin saves and displays the selection. An eligible account receives the
  node’s existing profile. Other accounts receive their remaining profiles.
