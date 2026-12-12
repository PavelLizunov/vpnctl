# Order a first VPS in vpnctl

## Intent and invariants

An operator selects and approves a Clouding or Serverspace vStack VPS in
Admin. vpnctl persists the order before spending, carries it through SSH
bootstrap after a restart, and opens the resulting server's Setup page.
The new server is registered with zero grants and hidden protocols. After
setup, the operator reviews current protocol visibility and access and
chooses when to publish after checking the client route.

## Interface and data

- Add **Order a VPS** to the server list. Start with supported Debian
  images, one boot volume, public IPv4 and the provider's supported
  controller SSH public key. Surface unavailable locations, missing
  permissions or credentials, and known insufficient funds before
  approval. Show the provider billing interval and quote.
- Bind the confirmation to the current provider account or credential,
  exact normalized request, quote, SSH key fingerprint, and unique order
  nonce. The quote expires 10 minutes after it is issued, including for
  an approved order still waiting to send. The Serverspace API project ID
  must match configuration. The existing protected credential files and
  encrypted backup are the source of provider and private key data. Store
  fingerprints and exact order metadata in inventory.
- Store an audited order under an independent UUID before a logical
  server exists. Repeated approvals of the same nonce return that order.
  Allow one active paid first order per provider account. Clouding identifies
  accounts by credential, so an active order blocks new Clouding orders
  across credential rotation. Before creating a VPS, record
  a unique attempt name and the intent to submit. Only the CAS winner sends
  the POST, with transport retries disabled. If it has yet to invoke the
  POST and too little of the send window remains, it closes the intent as
  a preflight failure. After interruption, read back the provider task and
  resource or reconcile by a unique name and matching profile. Incomplete or
  ambiguous reads leave the order open for reconciliation. For an order
  still needing reconciliation 24 hours after the send window ends, the
  operator checks the provider console and enters the exact saved attempt
  name. vpnctl first tries a fresh read of the original account and resumes
  the same VPS or records verified absence when possible. A new Serverspace
  credential can read the order after the API verifies the saved project ID.
  If reads stay
  inconclusive, the operator can attest that they verified in the original
  account or with provider support that no VPS exists and no pending create
  can still produce it. Evidence of a VPS, a live or successful create, or
  conflicting provider data blocks operator closure. If a paid response
  names a VPS already bound to a different order, preserve the action ID
  and require reconciliation while retaining the original binding. The terminal
  record and audit distinguish operator closure from verified absence and keep
  the attempt metadata. Any later order needs a fresh quote and approval.
- Show progress and failures in Admin. Verify the exact resource, public
  IPv4 and pinned deploy-key login before registering the inventory
  server. **Retry SSH** checks the saved resource again and restarts login
  checks when it matches. Reuse the normal protocol secret and deploy
  pipeline. Keep registration and the saved order link consistent across
  retries. Recovery uses the saved server ID, provider IPv4, host key and
  verified SSH route. If inventory configuration drifts, Admin links to
  the recorded server’s Setup when available. Resuming preserves operator
  changes to visibility and grants.

## Verification

Cover duplicate approval, unavailable location or quota, quote and account
drift, failures before and after submitting, and quote or send-window
expiry during the durable intent save. Cover the 24-hour exact-name check,
operator attestation, credential rotation, positive evidence vetoes,
exactly-once closure, duplicate binding, failed SSH, **Retry SSH** and
resumed deployment with inventory drift. Verify zero grants at registration,
existing subscription outputs, and the exact provider result and live node
status in Admin. Exercise Clouding and Serverspace with authenticated provider reads
and separately authorized live orders after the exact release passes CI.
