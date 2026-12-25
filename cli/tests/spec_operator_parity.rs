#![cfg(unix)]
#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use std::ffi::OsStr;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

struct TempDir(PathBuf);

impl TempDir {
    fn new(test_name: &str) -> Self {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock must be after the Unix epoch")
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("vpnctl-{test_name}-{}-{nonce}", std::process::id()));
        fs::create_dir(&path).expect("create isolated test directory");
        Self(path)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn command<I, S>(temp: &TempDir, args: I) -> Command
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let db = temp.path().join("inventory.db");
    let mut command = Command::new(env!("CARGO_BIN_EXE_vpnctl"));
    command
        .args(args)
        .current_dir(temp.path())
        .env("VPNCTL_DB", &db)
        .env("VPNCTL_DB_PATH", &db)
        .env("VPNCTL_INVENTORY_DB", &db);
    command
}

fn text(output: &Output) -> String {
    format!(
        "stdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

async fn setup_granted_server(
    temp: &TempDir,
    protocols: &[&str],
) -> vpnctl_inventory::SqliteInventory {
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    let inv = vpnctl_inventory::SqliteInventory::open(&temp.path().join("inventory.db"))
        .await
        .unwrap();
    inv.add_server(&Server {
        id: ServerId("node".into()),
        address: "203.0.113.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: protocols
            .iter()
            .map(|id| ProtocolId((*id).into()))
            .collect(),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    inv.add_user(&User {
        id: UserId("alice".into()),
        uuid: "uuid-alice".into(),
        tuic_password: Some("test-password".into()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("node".into()))
        .await
        .unwrap();
    inv
}

#[tokio::test]
async fn successful_subscription_output_stays_byte_equal() {
    let temp = TempDir::new("sub-bytes");
    let _inv = setup_granted_server(&temp, &["trojan"]).await;
    let link = "trojan://test-password@203.0.113.10:8643?sni=203.0.113.10&allowInsecure=1#alice";
    let output = command(&temp, ["sub", "alice"]).output().unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        output.stdout,
        format!("# node via trojan\n{link}\n\n").as_bytes()
    );
    let output = command(&temp, ["sub", "alice", "--output", "json"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", text(&output));
    assert_eq!(
        output.stdout,
        format!("[{{\"server\":\"node\",\"protocol\":\"trojan\",\"link\":\"{link}\"}}]\n")
            .as_bytes()
    );
}
