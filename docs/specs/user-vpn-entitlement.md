# VPN access by subscription plan

## Intent and invariants

Keep AI identity, device links and VPN eligibility independent. AI-only accounts stay
enabled for the AI cabinet and cannot receive a server grant. Existing accounts
default to VPN eligibility until explicitly classified from the subscription
source. Never infer a plan from an account name, editable note or payment amount.
Changing eligibility never changes the AI service, keys or device ID.

## Interface and data contract

- Account creation accepts access_plan=vpn (legacy default), vpn_ai or ai,
  stored with the user in the creation transaction. AI ignores grant_all.
  Boosty supplies its resolved plan. Reject other values.
- The overview and POST /admin/users/{id}/access-plan change this setting
  explicitly. Reject switching to AI while grants remain. Revoke them and
  verify deployment first. Switching back does not grant any servers.
- All grant writers must refuse AI-only users. The server bulk action excludes
  these and disabled users before readiness checks and reports skips separately.
  Plan changes are audited only when effective. No subscription format changes.

## Verification

Check old and new accounts, both VPN plans, misleading notes, invalid input,
manual and bulk grants, repeat submissions, downgrade ordering and preservation
of credentials. Verify existing AI identities against Boosty, remove only their
unintended grants, verify both affected nodes and reconcile after deployment.
