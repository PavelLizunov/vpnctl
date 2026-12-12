# Users by server

## Intent and invariants

Use the Users table to compare activity on an individual VPN server. A server
selection includes accounts with a grant to that server, including disabled
accounts. The date added, last activity, and number of assigned servers remain
account-level fields.

## Interface and data

- `/admin/users?server=<id>` shows and sorts by the selected server's weighted
  24-hour recorded user traffic. Traffic links open the same server and window
  in the user's Traffic tab. Weight per-server byte totals by their usage
  coefficients and use compensated summation before rounding the combined
  total down. Ten servers contributing one byte each at 1.1 charge 11 bytes.
  Overview divides each unrounded charge by that same unrounded sum before
  converting the ratio to a percentage. Two equal charges each account for
  50 percent, including two half-byte contributions.
- The rolling byte window excludes the cutoff instant and future samples.
  The drilldown and both rolling rankings use raw samples for the partial
  cutoff day. If a user and server have a future tick today or a future-dated
  rollup for today, use only that pair's valid raw samples for today. Clean
  daily history can still supply retained bytes and connection peaks.
- A missing byte sample displays a dash and sorts after measured totals
  in either direction. A recorded zero displays `0 B` and opens the drilldown.
  Flow-only records provide evidence of activity without supplying byte data.
  In the Traffic chart, a gap indicates no byte sample and a dot marks a
  recorded zero. A day with both a recorded zero and a flow peak retains
  both after raw cleanup. A legacy peak alone cannot establish a recorded
  zero. The all-history chart scales to retained history.
- Current presence counts user-attributed flows from fresh primary sing-box
  Clash snapshots in the server selection. Connection peaks show the highest
  recorded user flow count on an individual server within the traffic window.
  Last recorded activity includes subscription requests and VPN observations
  across the account.
- Activity's sharing verdict queries the selected account with
  `sharing_signals_for_user`. The distinct-client, travel, concurrency, and
  daily-network inputs filter by exact account ID before grouping or ranking.
  For the same window and travel threshold the result matches the fleet
  query's entry for that account. All four queries use one UTC instant.
  A travel hop requires a change of country between consecutive eligible
  requests strictly less than the threshold apart. Compare elapsed integer
  milliseconds in timestamp and row ID order. A gap equal to the threshold
  is excluded even at fractional hours such as 1.1 hours (3,960,000 ms).
  Fractional-millisecond thresholds remain strict. No observations yield
  `None`. A database error renders as unavailable.
- Activity's subscription counts, last request, and origins use the last
  30 days. The verdict combines the rolling 30-day subscription window with
  daily VPN observations from the UTC cutoff date through today, inclusive.
  The VPN source IP table shows up to 20 addresses in that date range.
  User-Agent clusters use 24 hours. These aggregates exclude future requests,
  future observation dates and future observation timestamps.
- The paged subscription log covers all retained requests. A nonempty page
  establishes a minimum total of its offset plus its row count, even if a
  concurrent count reads fewer rows. Retry an empty page once if the count
  indicates rows on that page. An empty page beyond the end keeps the
  actual count. A failed page or count read renders as unavailable.
- With no server selected, show the fleet-wide metrics. Keep the server, ID
  search, and sort in the URL so the view can be shared and restored.
- With JavaScript, changing the server applies it immediately. Search, sort,
  reset, and history update the results in place. Keep the current table
  while a request is pending or failed. Ignore results of superseded requests.
  The form and links still support ordinary navigation without JavaScript.

## Verification

- Compare traffic totals, sort order, connections, and drill-down links for
  two servers with different traffic and the same assigned users.
- Exercise missing, recorded zero, flow-only and future data, fractional
  coefficients and shares, mixed records after purge, long-retained history,
  and last activity outside 30 days.
- Check matching raw and daily samples with a future tick, retained history
  on another server, and recorded zeroes. Compare all four sharing inputs
  between the fleet and account reads. Exercise future-only observations,
  travel at and around the threshold, stale page counts and failed reads.
- Exercise server changes, search, sort, reset, back, and rapid changes in the
  browser. Confirm the document and any draft in the create-user form survive.
