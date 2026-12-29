# Pause maintenance for a retired server

## Intent and invariants

An operator may stop checks and updates for a server the provider has removed.
Keep its record, grants, identity, hidden protocols and history. Hiding links
alone never pauses maintenance. Never infer retirement from a provider name,
a failure, or an expired bill. Preserve existing routes and all live schedules.

## Interface and data

On the server page offer an explicit pause for a VPN server with all protocols
hidden, a pinned SSH route, no dependent SSH or client routes, no Mobile
entrance or configured TURN relay, no notification proxy use and no
active replacement or automatic replacement policy. Reject a stale action if
the target, gateway or maintenance state changed. Verify both endpoints again
inside the write transaction. Pause and resume under the node operation lock. Only an
explicit resume may test a paused server's saved SSH route. Require a fresh
authenticated connection with its pinned key before resuming. Keep protocols
hidden. Explain that checks already in progress may finish and the remote server
will retain its previous configuration until it is updated.

A skipped deployment cannot signal success. After resume, require a successful
deployment of current inputs before any protocol can be published. Check the
deployed revision again on first publication. Clear any previous confirmation
before each attempt so partial writes cannot reuse an old success. Until then new protocols start
hidden, including the first protocol on a previously empty server. Retain the
last pause and resume events across history cleanup along with the last
successful deployment. Failed, skipped and stale attempts leave changes pending.

Persist reserved per-server markers without a migration. Keep it out of
deployment inputs and protocol settings. Record each actual change in the same
transaction as its audit event. Do not change access or visibility on resume.
List paused servers in the panel and inventory. Omit them from scheduled
maintenance, automatic selection and fleet operations. Reject stale direct
update requests and attempts to make hidden protocols visible while paused.

## Verification

Use disposable inventories to compare a paused server and a hidden active peer.
Reject visible or dependent targets. Check the audit, grants, restart persistence,
a changed gateway, failed authentication, verified resume and blocked direct
actions. Verify public links are unchanged, even while deployment is pending. In production
confirm the provider's status separately, review the affected records, verify
the active fleet and observe a full polling interval before reporting success.
