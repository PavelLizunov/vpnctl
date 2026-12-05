# Provider balances

## Intent & invariants

The authenticated `/admin/servers/billing` page shows provider credit and funding
urgency in English and Russian. The panel uses read-only public APIs. Each
provider can fail independently of the fleet billing schedule and other accounts.
Links open the provider portals for payment and account details.

## Interface & data

- **ServersCamp** reads `GET https://platform.serverscamp.com/api/v1/vps/summary`
  with the existing `VPNCTLD_SERVERSCAMP_TOKEN_FILE` bearer token. Display
  `paid_balance_eur` and the provider's `runway_days`. An explicit null runway
  is valid at zero hourly spend. Estimate days until the balance reaches one
  month of the current ServersCamp VPS fleet cost as
  `max(balance - monthly_eur, 0) / (hourly_eur × 24)` when hourly spend is positive.
  Mark positive balances for top-up soon at seven days or less on either measure.
- **Serverspace** uses `VPNCTLD_SERVERSPACE_TOKEN_FILE` and
  `VPNCTLD_SERVERSPACE_PROJECT_ID` as a pair. Both are optional for installations
  without a Serverspace account. Require a positive numeric project ID and an
  absolute, daemon-readable regular token file with owner-only access or read
  access for the daemon's dedicated group. Send `X-API-KEY` to
  `GET https://api.serverspace.io/api/v1/project` and display the balance only
  when the response ID matches and its currency is a three-letter uppercase code.
  Read `/api/v1/project/consumption/daily` in parallel for seven completed dates
  ending two days before the current UTC date. Use the average daily cost only
  for a final period that matches every requested date and the project currency,
  with finite, nonnegative totals and positive average spend. The estimated
  runway is balance divided by that average, with the same seven-day warning.
  The project balance remains available when consumption cannot give an estimate.
- Zero or negative balances call for immediate top-up. Missing configuration,
  failed reads, and invalid data have their own text. Clouding's public API
  does not expose credit, so its row links to the portal for the balance.
- Use concurrent HTTPS reads with a short deadline and bounded response size.
  Credential paths, tokens, upstream error strings and response bodies stay
  out of provider error messages.

## Verification

- Exercise zero spend, zero balance, the inclusive seven-day threshold, and
  malformed summaries. Confirm the ServersCamp reserve displays zero once reached.
- Reject a mismatched project, bad currency, incomplete consumption period, and
  nonfinal or invalid totals. Confirm consumption failure leaves balance visible.
- Verify both locales render provider-specific states and the Clouding portal link.
