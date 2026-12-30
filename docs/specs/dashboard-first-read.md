# Service startup and first complete dashboard

## Intent and invariants

Reduce the wait for a complete operator overview on small and large fleets.
Keep existing HTTP status codes, locale, ordering, per-server observations,
latest-deployment and freshness rules, fallback behavior and SQLite migrations.
Do not use a process-wide rendered page cache. No production or deployed state.

## Interface and data

Exercise the real daemon and its existing health and admin routes on loopback.
Use generated inventory, history and a deterministic local telemetry source.
Poll observations separately from health. Incomplete first responses do not
qualify. No new public endpoint or schema is needed.

## Verification

Alternate the base with each change. Check all rows, totals, fresh sources,
data changes, activity and live pages, older databases and graceful shutdown.
Record latency to health and to the last required byte, CPU, memory, idle work
and installed size. Check the combined result with one change removed at a time.

## Reproduce on the prepared Linux guest

From the parent of the VPNRouter, vpnctl and suflyor checkouts, run
`./VPNRouter/tools/performance-rounds/rounds next --upstream --rounds 10`.
The runner in VPNRouter keeps each change, revision, input, order and paired
result. Use the same command after an interruption. Keep its results directory
when upgrading so the search can skip previously rejected changes.

Use 3 and 80 active nodes, with 12 and 400 user counters respectively.
Check health, the first complete response and the last committed counter
separately. Start a new process with cold guest caches, then start again
with warm caches. Swap which build runs first on each successive pair.
The SSH fixture replays real response formats locally. It excludes network
latency and interactive login. Read every row and re-read after a change.
Missing telemetry must never count as a fresh zero.

## Decision on 8ca25afb

Ten changes were screened with six pairs per fleet size. Values below are
median within-pair changes in time to the complete page, normalized per
size and start type. Negative is faster. The pilot is excluded.

| Change | Time | Decision |
| --- | ---: | --- |
| Read only the latest protocol checks | −3.1% | CPU increased by 15.4% |
| Read live snapshots after history | −11.0% | Advance to confirmation |
| Overlap reports | −1.2% | Inconclusive |
| Derive daily and weekly quality from one window | −4.6% | Try together |
| Batch one NIC history window | −2.6% | Try together |
| Overlap initial reads | −0.4% | Inconclusive |
| Reuse one server reader | −3.7% | Inconclusive |
| Serialize attribution writers | +14.8% | Repeated reads and increased CPU |
| Seek latest protocol checks | −15.1% | Inconclusive |
| Parallelize service paths | +16.3% | Slower, CPU increased by 43.9% |

Four combinations were compared directly with late snapshots. Adding both
window changes gave another 5.0% in screening. Removing one change at a time
did not establish an independent benefit for every part. Neither smaller
combination justified the extra code.

In ten new pairs per size, late snapshots increased median coverage of the
first warm page from 56.5 to 78 of 80. Some operators still needed a second
read. The time estimate was −12.08%, with a 90% or wider sign interval of
−33.13% to +7.45%. A separate six-pair check through database completion
gave −0.95% (−2.84% to +4.02%). Leave production behavior unchanged.
