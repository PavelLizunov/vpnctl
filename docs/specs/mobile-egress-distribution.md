# Mobile egress distribution

## Intent and invariants

The Mobile ingress monitor publishes a small public JSON status on the ingress
node. The daemon reads it only through the existing bounded SSH command
(`head -c 65537`, 64 KiB limit) and shows the result only in the live dashboard
hop column. This change adds internal parsing and rendering for the monitor's
balanced format. It adds no public API and no new operator action. The [monitor and coordinator](../../scripts/mobile/README.md)
are separately deployed operational components. The [selection contract](mobile-selection.md)
governs per-account ownership. Aggregates cannot prove that a given account has
distinct exits across entrances.

The cached report holds only public display names and aggregate counts. Route
tags, protocol types, account identifiers, keys and subscription data are never
stored in the cache or rendered. Existing cache freshness rules stay in force:
the observation must be no more than 120 seconds old, must not be from the
future, and must match the server address. The dashboard additionally hides a
report older than the Mobile server's last inventory change and ignores exits
whose inventory changed after the report.

## Data contract

Old reports stay valid and keep their current rendering:

```json
{"checked_at":1700000000,"active":"route-tag","routes":[
  {"tag":"route-tag","name":"Exit One","type":"vless","passed":true}
]}
```

A balanced report uses `active: "balanced"` (a reserved value for old route
tags) and every route carries an integer `assigned >= 0`:

```json
{"checked_at":1700000000,"active":"balanced","routes":[
  {"tag":"route-a","name":"Exit One","type":"vless","passed":true,"assigned":12,"connected":4},
  {"tag":"route-b","name":"Exit One","type":"trojan","passed":true,"assigned":3,"connected":1},
  {"tag":"route-c","name":"Exit Two","type":"vless","passed":false,"assigned":0,"connected":0}
]}
```

- `assigned` is the number of accounts assigned to that protocol route.
- `connected` is optional per report: either every route has an integer
  `0 <= connected <= assigned`, or the field is absent from every route. Absent
  means the live estimate is unavailable, not zero.
- A failed route (`passed: false`) must have `assigned: 0`.
- Tags are unique across routes in balanced mode. Tag, name and type must be
  non-empty. The route list must be non-empty.
- Balanced reports cannot omit `assigned`; old reports cannot carry `assigned`
  or `connected`. Null, negative, fractional and overflowing values are
  malformed. Blocked/malformed/oversized reports store no evidence.
- Passed routes with positive `assigned` are summed by physical exit name
  regardless of how many protocols share that name. Checked sums reject
  overflow. Routes with zero assignments contribute no distribution entry.
  A report with no passing route is blocked. A passing report with no assignments has no assigned exits. A successful check remains
  evidence for the route, including standby paths with no profiles.

## Rendering

The balanced Mobile ingress hop cell lists only exits confirmed as one unique
non-Mobile fleet server whose last change is not newer than the report. Each
confirmed entry shows the exit name, provider, assigned profile count and the count
of assigned accounts with an open connection (`unknown` when the report omitted `connected`; a real zero is
shown as `0`). Assignments to unknown, duplicate, stale or ingress names are not
shown as valid exits. Only their total is reported as unconfirmed. A report
with no positive assignments says that no profiles are assigned instead of
showing an exit success. English and Russian labels are provided. Old-format
reports keep the existing active/passed rendering.

## Verification

- Old report parsing and rendering stay unchanged, including duplicate exit
  names across protocols.
- Balanced parsing aggregates two protocols on one exit, preserves an absent
  `connected` as unknown, shows a real `connected: 0`, and rejects duplicate
  tags, mixed `connected` presence, `connected > assigned`, failed routes with
  assigned profiles, missing `assigned`, null/negative counts, old fields in
  balanced mode, new fields in old mode and empty balanced routes.
- Freshness, non-future time, address matching, blocking, malformed input,
  private-data absence and the 64 KiB limit are covered by regression tests.
- Renderer checks confirmed/unconfirmed/stale/duplicate names, all-zero
  reports, unknown versus zero connections, providers, and both locales.
