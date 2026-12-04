# Subscription refresh observations

## Intent and invariants

A successful subscription fetch can be an automatic background refresh. The
admin panel records when per-user VPN stats show no bytes since a fetch.
Each user has at most one open observation for this condition.

## Data contract

- Choose the newest eligible HTTP 200 fetch between 45 minutes and six hours
  ago, inclusive. Keep the existing external client IP and VPN-egress filters.
- Require positive per-user upload or download bytes within the last seven days
  and strictly before the anchor. Require zero recorded positive bytes at or
  after the anchor.
  Leave the observation open across fresh background fetches while it still
  qualifies. Resolve it when traffic resumes or the anchor ages out.
- Show new observations as informational in the panel. Localized text describes
  the fetch used for the check and recorded traffic. The payload retains the
  anchor timestamps and fetch age.
- Exclude this family from Telegram sends, the digest, and delivery retries.
  Filter before the digest and retry limits. Clear any legacy next-attempt time
  and preserve delivery history.

## Verification

- [ ] A fresh GET leaves an existing observation open. Positive bytes at or
  after the anchor resolve it. Check the grace and lookback boundaries.
- [ ] Legacy observations consume no retry slots and remain in the panel.
  Other alerts, including acknowledged path recovery, can still catch up.
- [ ] English and Russian display the producer's fetch age and legacy ages.
