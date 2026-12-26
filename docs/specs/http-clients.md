# Outbound HTTP clients

## Intent and invariants

Use one reqwest version across the workspace. The static CLI and daemon
must work on a minimal Linux system. Preserve the trust anchors of existing
clients, including when the host provides no system certificate bundle.

## Interface and data

- `vpnctl_http::client_builder()` returns a fallible reqwest builder with
  the same Rustls ring provider, bundled WebPKI roots, hostname checks and
  HTTP/1.1 negotiation as the previous reqwest 0.12 callers.
- Each caller continues to control endpoints, HTTPS-only mode, proxies,
  redirects, retry limits, authentication, response sizes and timeouts.
- The Boosty bridge and its SDK already use reqwest 0.13. They keep
  their platform trust store. Install `ca-certificates` for that integration.
- Keep Rustls and disable reqwest default features, including system proxy
  discovery. Never bypass certificate or hostname validation.

## Verification

- Verify one reqwest in Cargo.lock and no native-tls or openssl-sys.
- With an empty system trust store, verify loopback HTTP and rejection of
  cleartext for HTTPS-only clients. On loopback, observe the HTTP/1.1 ALPN
  offer and the rejection of a matching but untrusted server certificate.
  Run the existing provider, proxy, Telegram,
  P100 and CLI tests and the static Linux build.
