#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[tokio::test]
async fn loopback_http_https_only_and_isolated_ca_creation() {
    const CHILD: &str = "VPNCTL_HTTP_EMPTY_CA_TEST";
    if std::env::var_os(CHILD).is_some() {
        let _ = vpnctl_http::client_builder()
            .expect("bundled WebPKI roots must load without OS CA files")
            .build()
            .expect("client must build");
        return;
    }
    let empty_file = tempfile::NamedTempFile::new().unwrap();
    let empty_dir = tempfile::tempdir().unwrap();
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "loopback_http_https_only_and_isolated_ca_creation",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env("SSL_CERT_FILE", empty_file.path())
        .env("SSL_CERT_DIR", empty_dir.path())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "isolated CA creation failed: {stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 1024];
        assert!(s.read(&mut buf).await.unwrap() > 0);
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
    });

    let https_only = vpnctl_http::client_builder()
        .unwrap()
        .https_only(true)
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    assert!(
        https_only
            .get(format!("http://{addr}/"))
            .send()
            .await
            .unwrap_err()
            .is_builder(),
        "https_only client must reject plain HTTP"
    );

    let client = vpnctl_http::client_builder()
        .unwrap()
        .https_only(false)
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let resp = client.get(format!("http://{addr}/")).send().await.unwrap();
    assert!(resp.status().is_success());
    assert_eq!(resp.text().await.unwrap(), "ok");
    server.await.unwrap();
}

#[tokio::test]
async fn refuses_untrusted_tls_before_sending_http() {
    use rustls::{AlertDescription, Error, ServerConfig, pki_types::PrivatePkcs8KeyDer};

    let identity = rcgen::generate_simple_self_signed(vec!["127.0.0.1".into()]).unwrap();
    let key = PrivatePkcs8KeyDer::from(identity.signing_key.serialize_der());
    let mut config =
        ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![identity.cert.der().clone()], key.into())
            .unwrap();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let hello =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await
                .unwrap();
        assert!(
            hello
                .client_hello()
                .alpn()
                .unwrap()
                .eq([b"http/1.1".as_slice()])
        );
        let error = hello
            .into_stream(config.into())
            .await
            .expect_err("client trusted an untrusted server");
        assert!(
            matches!(
                error.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                Some(Error::AlertReceived(AlertDescription::UnknownCA))
            ),
            "expected a certificate rejection, got {error:?}"
        );
    });

    let client = vpnctl_http::client_builder()
        .unwrap()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .unwrap();
    let error = client
        .get(format!("https://{addr}/"))
        .send()
        .await
        .unwrap_err();
    assert!(error.is_connect());
    tokio::time::timeout(std::time::Duration::from_secs(10), server)
        .await
        .unwrap()
        .unwrap();
}
