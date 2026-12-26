# Telegram monitoring triage

## Intent and invariants

Keep every incident in the panel. Treat an isolated TCP or SSH failure from the
controller as evidence about that path. Do not infer a VPN outage, change trust,
acknowledge alerts on the operator's behalf or send operational data to an LLM.

## Interface and data

- Apply the same delivery policy before the retry limit and when claiming an
  alert. Keep the daily digest and manual summary independent of push eligibility.
- Put TCP path warnings and recoveries, quality warnings and external TCP connect
  failures in the panel. Group open items in the digest by server with SSH
  warnings and recent traffic evidence. Missing telemetry is inconclusive.
- Check SSH warnings against a pinned secondary-vantage SSH probe (up to 2 healthy
  direct servers other than the target and its current jump hop) before alerting,
  without changing trust or adopting keys. If a secondary vantage reaches the
  target, record `secondary_vantage.reachable = true` in the alert payload and
  keep the incident in the panel and daily digest without paging Telegram.
- Check remaining SSH warnings against VPN bytes in the last 15 minutes and a
  12-hour per-server flap-dampening cooldown from the last delivered
  `server.unreachable` Telegram alert. While traffic is visible or within the
  12-hour cooldown, defer delivery. Reassess on the normal retry sweep while
  eligible. Edit a delivered warning on recovery without sending a standalone
  recovery for a quiet event.
- Close a quality warning only after three healthy samples. If the database
  refuses the close or its audit, roll back both and retry on the next
  healthy sample. For a previously delivered warning, `close_quality_alert`
  marks an edit due in the same transaction and returns the original ID.
  Retry that edit on healthy samples for 24 hours, even after a restart.
  `complete_quality_edit` clears only the matching receipt. Skip manual
  acknowledgements, superseded incidents and warnings without a message.
  A failed edit must never become a new quality notification.
- Service and resource recoveries first edit the delivered opening message.
  If editing fails, try a silent fallback up to three times, 30 seconds
  apart. For quiet events, retry only the edit. For ordinary recoveries,
  record the returned ID and use the existing 24-hour retry window after an
  interrupted or failed delivery round. Skip superseded recoveries when
  selecting or claiming queued retries. Delivery can repeat if the process
  dies after Telegram accepts a request and before the local commit.
- Verify an apparent key mismatch once more with a strictly pinned connection.
  Never adopt a key. Notify on the first unresolved mismatch, deduplicate the
  same delivered evidence per server for 24 hours, and notify on new evidence.
- Critical alerts, errors, service failures, non-TCP protocol failures and
  other security events keep their delivery rules. No schema or route change.

## Verification

Exercise direct claims, retries, restart, recovery without an opening message,
digest grouping, missing samples, changed identity and the 24-hour boundary.
Check authenticated access and aggregate traffic on affected nodes. Restore
the previous controller release to roll back.
