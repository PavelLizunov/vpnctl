# Spec: admin UI tab loading and state

## 1. Intent & invariants

- Keep shared navigation, status, and links available across the dashboard and
  server detail tabs. Read history when its tab renders it.
- Preserve the scopes, cutoffs, fallback values, and row order of existing
  telemetry. Subscription artifacts and stored inventory retain their contracts.
- Preserve browser back and forward navigation for user filters, including
  when an asynchronous request fails.

## 2. Interface / data contract

- On dashboard routes, Overview reads quality and alerts, Activity reads uptime
  and selected-window traffic, and Sharing reads account-sharing signals.
  Overview also includes the existing sharing summary. The fleet table always
  uses the 24-hour traffic window. The quality reader returns the ordered
  samples for the active measurement epoch in one SQLite result per window.
- The dashboard summary, fleet table and quality ranking share one grouped
  count of stored user grants, including grants for paused accounts. Mark a
  server as unused for 24 hours only when it has zero grants, complete NIC
  coverage with zero observed bytes, and no observed live flows.
- On server detail routes, full traffic history is read for Activity and
  resource and quality history for Status. Setup continues to report the
  latest available service observation. Missing observations are shown as unknown.
- The Activity audit link passes the server ID as the Audit target filter.
- The existing focus, color and small-screen layout contracts apply to the
  shared navigation, server actions, billing controls and Boosty help dialog.

## 3. Verification checklist

- Check each tab with empty and populated telemetry. Compare the displayed
  totals, coverage states and cross-page links with the previous revision.
- Distinguish zero grants and zero measured bytes from missing or partial
  traffic history. A grant, nonzero traffic or observed live flow suppresses
  the unused marker.
- Check representative admin routes at narrow and desktop widths in both
  languages. Verify keyboard navigation, dialog dismissal and filter history.
- Record median and p95 response time before and after on identical synthetic
  inventory. Compare body sizes and review any route that slows down.
