#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use tempfile::TempDir;
use vpnctl_core::SshTransport;
use vpnctld::ssh_subprocess::SubprocessSshTransport;

#[path = "../../crates/ssh/tests/support/sshd.rs"]
mod sshd;
use sshd::{Sshd, TEST_USER, fresh_keypair};

#[tokio::test]
#[ignore = "requires Docker daemon; run with --ignored"]
async fn subprocess_ssh_root_roundtrip() {
    let tmp = TempDir::new().expect("tmpdir");
    let (priv_path, pub_str) = fresh_keypair(&tmp, "id_root");
    let known_hosts_path = tmp.path().join("known_hosts");

    let container = Sshd::start("root", &pub_str, None, false);
    let host_port = container.port;

    let transport = SubprocessSshTransport::new("127.0.0.1", "root", priv_path)
        .port(host_port)
        .known_hosts(known_hosts_path.clone())
        .timeout(Duration::from_secs(30));

    let uname = transport.exec("uname -s").await.expect("uname");
    assert_eq!(uname.trim(), "Linux", "uname output: {uname:?}");

    // Check the actual login identity without privileged command wrapping.
    let id_out = transport.exec_unprivileged("id -u").await.expect("id -u");
    assert_eq!(
        id_out.trim(),
        "0",
        "root login must have UID 0 without sudo"
    );

    let (other, _) = fresh_keypair(&tmp, "unauthorized");
    let denied = SubprocessSshTransport::new("127.0.0.1", "root", other)
        .port(host_port)
        .known_hosts(known_hosts_path)
        .timeout(Duration::from_secs(30))
        .exec_unprivileged("id -u")
        .await
        .expect_err("an unregistered root key must be rejected");
    assert!(
        denied.to_string().contains("publickey"),
        "expected key authentication failure: {denied}"
    );

    let whoami_out = transport.exec("whoami").await.expect("whoami");
    assert_eq!(whoami_out.trim(), "root", "whoami must be root");

    let err = transport.exec("ls /non-existent-file-path-12345").await;
    assert!(err.is_err(), "expected non-zero exit error, got {err:?}");

    let remote_path = "/tmp/vpnctl-root-e2e-payload.bin";
    let payload: Vec<u8> = (0u8..=255).cycle().take(8192).collect();

    transport
        .upload(remote_path, &payload)
        .await
        .expect("upload payload");
    let read_back = transport
        .read_file(remote_path)
        .await
        .expect("read_file payload");
    assert_eq!(read_back.len(), payload.len(), "size mismatch");
    assert_eq!(read_back, payload, "content mismatch");

    let _ = transport.exec(&format!("rm -f {remote_path}")).await;
}

#[tokio::test]
#[ignore = "requires Docker daemon; run with --ignored"]
async fn subprocess_ssh_non_root_passwordless_sudo_roundtrip() {
    let tmp = TempDir::new().expect("tmpdir");
    let (priv_path, pub_str) = fresh_keypair(&tmp, "id_user");
    let known_hosts_path = tmp.path().join("known_hosts");

    let container = Sshd::start(TEST_USER, &pub_str, None, true);
    let host_port = container.port;

    let transport = SubprocessSshTransport::new("127.0.0.1", TEST_USER, priv_path)
        .port(host_port)
        .known_hosts(known_hosts_path)
        .timeout(Duration::from_secs(30));

    let id_out = transport.exec("id -u").await.expect("sudo id -u");
    assert_eq!(id_out.trim(), "0", "privileged id -u must return root (0)");

    let whoami_out = transport.exec("whoami").await.expect("sudo whoami");
    assert_eq!(
        whoami_out.trim(),
        "root",
        "privileged whoami must return root"
    );

    let unpriv_user = transport
        .exec_unprivileged("whoami")
        .await
        .expect("unprivileged whoami");
    assert_eq!(
        unpriv_user.trim(),
        TEST_USER,
        "exec_unprivileged must return {TEST_USER}"
    );

    let remote_path = "/etc/vpnctl-sudo-e2e-payload.bin";
    let payload: Vec<u8> = (0u8..=255).rev().cycle().take(4096).collect();

    transport
        .upload(remote_path, &payload)
        .await
        .expect("upload to /etc via sudo");

    let read_back = transport
        .read_file(remote_path)
        .await
        .expect("read_file from /etc via sudo");
    assert_eq!(read_back.len(), payload.len(), "size mismatch");
    assert_eq!(read_back, payload, "content mismatch");

    let err = transport.exec("cat /non-existent-path-sudo-test").await;
    assert!(err.is_err(), "expected error on non-zero exit under sudo");

    let _ = transport.exec(&format!("rm -f {remote_path}")).await;
}

#[tokio::test]
#[ignore = "requires Docker daemon; run with --ignored"]
async fn subprocess_ssh_strict_host_key_verification() {
    let tmp = TempDir::new().expect("tmpdir");
    let (priv_path, pub_str) = fresh_keypair(&tmp, "id_shk");
    let known_hosts_path = tmp.path().join("known_hosts");

    let container = Sshd::start(TEST_USER, &pub_str, None, true);
    let host_port = container.port;

    assert!(
        !known_hosts_path.exists(),
        "known_hosts should not exist initially"
    );

    let transport = SubprocessSshTransport::new("127.0.0.1", TEST_USER, priv_path.clone())
        .port(host_port)
        .known_hosts(known_hosts_path.clone())
        .timeout(Duration::from_secs(30));

    let uname = transport
        .exec("uname -s")
        .await
        .expect("first connect with accept-new must succeed");
    assert_eq!(uname.trim(), "Linux");
    assert!(
        known_hosts_path.exists(),
        "known_hosts must be populated after first connect"
    );

    // `ssh-keygen -F` also finds hashed entries (HashKnownHosts is on by
    // default in Debian/Ubuntu ssh_config).
    let lookup = std::process::Command::new("ssh-keygen")
        .arg("-F")
        .arg(format!("[127.0.0.1]:{host_port}"))
        .arg("-f")
        .arg(&known_hosts_path)
        .output()
        .expect("ssh-keygen -F invocation");
    assert!(
        lookup.status.success() && !lookup.stdout.is_empty(),
        "known_hosts must pin the host and port"
    );

    let uname2 = transport
        .exec("uname -s")
        .await
        .expect("subsequent connect with matching known_hosts must succeed");
    assert_eq!(uname2.trim(), "Linux");

    // A syntactically valid but different host key: ssh ignores malformed
    // lines, so a made-up base64 string would not test the mismatch at all.
    let (_, other_pub) = fresh_keypair(&tmp, "id_other_host");
    let other_key = other_pub
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let bogus_entry = format!("[127.0.0.1]:{host_port} {other_key}\n");
    std::fs::write(&known_hosts_path, bogus_entry).expect("write bogus known_hosts");

    let mismatch_err = transport.exec("uname -s").await;
    assert!(
        mismatch_err.is_err(),
        "mismatched host key in known_hosts must fail connection"
    );
    let err_str = format!("{mismatch_err:?}");
    assert!(
        err_str.contains("exit=") || err_str.contains("Host key verification failed"),
        "error should indicate host verification failure: {err_str}"
    );
}
