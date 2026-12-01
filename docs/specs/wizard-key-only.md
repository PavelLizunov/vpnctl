# Add-server wizard: SSH keys without a password

## Intent & Invariants

- Onboard hosts that disable SSH password authentication without changing sshd or uploading a private key through the UI.
- Preserve host-key pinning, the non-root passwordless sudo check, and verification with the daemon's own deploy identity before writing inventory.

## Interface / Data Contract

- In `/admin/servers/new`, a nonempty `root_password` selects the existing password flow. An empty or omitted value selects key authentication; the selected SSH user and port apply to both modes.
- Key mode tries the daemon's deploy identity first. For local SSH, if authentication is rejected and `VPNCTLD_REFERENCE_SSH_KEY` names a configured key file, retry against the host key pinned from the first connection. An HA SSH executor uses its own deploy identity and cannot use a local reference key.
- If the deploy key already works, don't modify `authorized_keys`. Otherwise, use the successful initial credential to append the deploy public key after pinning the host and checking sudo; leave existing keys alone. Always reconnect with the pinned host and deploy identity before registration.
- If no usable key is authorized, direct the operator to the deploy public key in Settings and the hosting provider's console. Never enable password authentication as a fallback.

## Verification Checklist

- [ ] Blank password reaches step 2 and the page labels it as key login.
- [ ] Key-only login with non-root and a custom port never calls `sshpass` or rewrites an already-authorized key.
- [ ] A configured reference key installs the deploy key and the deploy key is verified before registration.
- [ ] Rejected keys stop before registration; password-mode and host-pin checks still pass.
