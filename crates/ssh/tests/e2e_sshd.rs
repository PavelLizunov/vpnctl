#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tempfile::TempDir;
use vpnctl_core::SshTransport;
use vpnctl_ssh::RusshTransportBuilder;

#[path = "support/sshd.rs"]
mod sshd;
use sshd::{Sshd, TEST_USER, fresh_keypair};

#[tokio::test]
#[ignore = "requires Docker daemon; run with --ignored"]
async fn ssh_transport_full_roundtrip_against_real_sshd() {
    let tmp = TempDir::new().expect("tmpdir");
    let (priv_path, pub_str) = fresh_keypair(&tmp, "id_ed25519");

    let container = Sshd::start(TEST_USER, &pub_str, None, true);
    let host_port = container.port;

    let transport = RusshTransportBuilder::new("127.0.0.1", TEST_USER, priv_path)
        .port(host_port)
        .timeout(Duration::from_secs(30))
        .connect()
        .await
        .expect("connect");

    let uname = transport.exec("uname -s").await.expect("uname");
    assert_eq!(uname.trim(), "Linux", "uname output: {uname:?}");

    let err = transport.exec("ls /this-file-does-not-exist").await;
    assert!(err.is_err(), "expected non-zero exit, got {err:?}");

    let path = "/tmp/vpnctl-e2e-roundtrip.bin";
    let payload: Vec<u8> = (0u8..=255).cycle().take(4096).collect();
    transport.upload(path, &payload).await.expect("upload");
    let got = transport.read_file(path).await.expect("read");
    assert_eq!(got.len(), payload.len(), "size mismatch");
    assert_eq!(got, payload, "byte-by-byte mismatch");

    let fp = transport.observed_host_fingerprint().await;
    assert!(
        fp.as_deref().is_some_and(|s| s.starts_with("SHA256:")),
        "expected SHA256:..., got {fp:?}"
    );

    let _ = transport.exec(&format!("rm -f {path}")).await;
}
