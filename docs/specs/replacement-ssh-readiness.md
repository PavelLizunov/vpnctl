# SSH readiness after a VPS replacement

## Intent and invariants

A provider can report a new VPS as running before SSH is ready. Allow the existing
worker to finish setup without a manual resume. Keep the order, provider VPS ID,
address, access grants, DNS protections and delivery hold unchanged. Never
replace a saved host key or retry a provider identity mismatch as a boot delay.

## State and behaviour

When a new candidate enters staging, allow two minutes for its first SSH host
key to become available. Persist the deadline so restarting the controller
cannot extend it. Each attempt uses the normal worker tick and rechecks the
candidate with the provider. A missing first key may wait until the next tick.
A verified key continues through normal staging. A persistent failure pauses
with the existing operator action. Older saved jobs without a deadline retain
their prior behaviour. No new order is made by a retry.

## Verification

- Check a late first key, success, expiry and a saved job read back after restart.
- Check old jobs, an already pinned candidate and non-retryable failures.
- Confirm ordinary replacement safeguards, including the hourly cooldown and
  rolling limit of three automatic starts per node in 24 hours, still apply.
