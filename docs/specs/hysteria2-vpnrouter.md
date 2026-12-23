# Verified Hysteria2 in VPNRouter app-config

## Intent and invariants

An authorized VPNRouter subscriber can select direct Hysteria2 exits in the
existing list. No new registration, client-side key generation, grant changes,
or generic share links. Preserve all prior bytes for clients without support.

## Interface and data

The HTTPS client advertises `hy2-spki-v1` in `X-VPNRouter-Capabilities`.
Only a recognized VPNRouter with that exact token may receive additional
Hysteria2 URIs at the end of app-config. Use the existing visibility,
suppression and user restrictions. Omit detoured routes, missing authentication
and invalid or missing TLS observations. Keep both observed hashes distinct.

Use the client-facing port (default 8444), bracket IPv6, escape credentials
and the existing callsign-based label. The required `spkiSHA256` query field
encodes the observed DER SubjectPublicKeyInfo SHA-256 digest in 64 lowercase
hexadecimal digits. Include Salamander settings together when configured.
Never send `insecure=1` or substitute the leaf digest. The client decodes
the pin into the single base64 value in `certificate_public_key_sha256`.

## Verification

- Compare decoded payload bytes with and without the capability. Check the
  user agent, permissions, TLS observations, public ports and label escaping.
- Use the same synthetic URI in the client import and outbound tests.
- Run the released core with a matching key, a mismatched key and a matching
  key again on an isolated guest. Confirm transfer, TLS refusal, then transfer.
- Roll back by removing capability-specific emission. Refresh subscriptions.
