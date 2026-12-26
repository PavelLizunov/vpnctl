//! HTTP defaults shared by the controller and the CLI.
use reqwest::{Client, ClientBuilder};
use rustls::{ClientConfig, RootCertStore};

/// Keep the bundled WebPKI roots and HTTP/1.1 used before reqwest 0.13.
/// Its platform verifier otherwise requires a host CA bundle even to build
/// a plain HTTP client for a loopback-only endpoint.
pub fn client_builder() -> Result<ClientBuilder, rustls::Error> {
    let mut tls =
        ClientConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()?
            .with_root_certificates(RootCertStore::from_iter(
                webpki_roots::TLS_SERVER_ROOTS.iter().cloned(),
            ))
            .with_no_client_auth();
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(Client::builder().tls_backend_preconfigured(tls))
}
