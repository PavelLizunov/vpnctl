#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;

use serde_json::json;
use tempfile::TempDir;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

fn db_path(dir: &TempDir) -> PathBuf {
    dir.path().join("inventory.db")
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&db_path(dir)).await.expect("open")
}

fn server(id: &str) -> Server {
    Server {
        id: ServerId(id.to_string()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".to_string(),
        kernels: vec![KernelId("sing-box".to_string())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".to_string()),
            ProtocolId("tuic-v5".to_string()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".to_string(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(id: &str) -> User {
    User {
        id: UserId(id.to_string()),
        uuid: format!("uuid-of-{id}"),
        tuic_password: Some(format!("tuic-{id}")),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn open_creates_file_and_is_idempotent() {
    let dir = TempDir::new().unwrap();
    let path = db_path(&dir);
    assert!(!path.exists());
    let inv1 = SqliteInventory::open(&path).await.expect("first open");
    assert!(path.exists(), "open must create db file");
    inv1.add_server(&server("s1")).await.unwrap();
    inv1.close().await;

    let inv2 = SqliteInventory::open(&path).await.expect("second open");
    let got = inv2.get_server(&ServerId("s1".into())).await.unwrap();
    assert!(got.is_some(), "data must survive close + reopen");
    inv2.close().await;
}

#[test]
fn inventory_files_are_private_under_permissive_umask() {
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    const CHILD_DIR: &str = "VPNCTL_TEST_PRIVATE_INVENTORY_DIR";
    if let Some(root) = std::env::var_os(CHILD_DIR) {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let root = PathBuf::from(root);
            let path = root.join("nested/sub/inv.db");
            let inv = SqliteInventory::open(&path).await.unwrap();
            for dir in [root.join("nested"), root.join("nested/sub")] {
                assert_eq!(
                    std::fs::metadata(dir).unwrap().permissions().mode() & 0o777,
                    0o700
                );
            }
            for suffix in ["", "-wal", "-shm"] {
                let file = path.with_file_name(format!("inv.db{suffix}"));
                assert_eq!(
                    std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                    0o600
                );
            }
            inv.close().await;

            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
            for suffix in ["-wal", "-shm"] {
                let file = path.with_file_name(format!("inv.db{suffix}"));
                // Never truncate: a sidecar SQLite still maps must keep its size.
                std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&file)
                    .unwrap();
                std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644)).unwrap();
            }
            let inv = SqliteInventory::open(&path).await.unwrap();
            for suffix in ["", "-wal", "-shm"] {
                let file = path.with_file_name(format!("inv.db{suffix}"));
                assert_eq!(
                    std::fs::metadata(file).unwrap().permissions().mode() & 0o777,
                    0o600,
                    "existing inventory files are restricted on open"
                );
            }
            inv.close().await;
        });
        return;
    }
    for mask in ["000", "022"] {
        let dir = TempDir::new().unwrap();
        let output = Command::new("bash")
            .args([
                "-c",
                "umask \"$1\"; shift; exec \"$@\"",
                "inventory-permissions",
                mask,
            ])
            .arg(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "inventory_files_are_private_under_permissive_umask",
                "--nocapture",
            ])
            .env(CHILD_DIR, dir.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{:?}\n{}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[tokio::test]
async fn remove_server_cascades_to_dependents() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    inv.add_server(&server("s")).await.unwrap();
    inv.add_user(&user("u")).await.unwrap();
    let sid = ServerId("s".into());
    let uid = UserId("u".into());

    inv.set_server_secret(&sid, "vless.private_key", "AAA")
        .await
        .unwrap();
    inv.grant(&uid, &sid).await.unwrap();

    assert!(!inv.list_server_secrets(&sid).await.unwrap().is_empty());
    assert_eq!(inv.servers_for_user(&uid).await.unwrap().len(), 1);

    inv.remove_server(&sid).await.unwrap();

    assert!(
        inv.list_server_secrets(&sid).await.unwrap().is_empty(),
        "secrets did not CASCADE"
    );
    assert!(
        inv.servers_for_user(&uid).await.unwrap().is_empty(),
        "grants did not CASCADE"
    );

    inv.add_server(&server("s"))
        .await
        .expect("server_protocols must also CASCADE");
}

#[tokio::test]
async fn wireguard_private_roundtrips_through_inventory_verbatim() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let (priv_b64, pub_b64) = vpnctl_crypto::gen_wireguard_keypair();
    let u = User {
        id: UserId("alice".into()),
        uuid: "uuid-alice".into(),
        tuic_password: None,
        wireguard_pubkey: Some(pub_b64.clone()),
        wireguard_private: Some(priv_b64.clone()),
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&u).await.unwrap();

    let got = inv
        .get_user(&UserId("alice".into()))
        .await
        .unwrap()
        .expect("user exists");
    assert_eq!(got.wireguard_pubkey.as_deref(), Some(pub_b64.as_str()));
    assert_eq!(got.wireguard_private.as_deref(), Some(priv_b64.as_str()));

    let listed = inv.list_users().await.unwrap();
    let found = listed.iter().find(|x| x.id.0 == "alice").expect("listed");
    assert_eq!(found.wireguard_private.as_deref(), Some(priv_b64.as_str()));

    let token = got.sub_token.as_deref().expect("sub_token populated");
    let by_token = inv
        .find_user_by_sub_token(token)
        .await
        .unwrap()
        .expect("found");
    assert_eq!(
        by_token.wireguard_private.as_deref(),
        Some(priv_b64.as_str())
    );
}

#[tokio::test]
async fn audited_server_secret_batch_changes_only_and_never_logs_values() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let srv = server("audited");
    inv.add_server(&srv).await.unwrap();
    let values = [
        ("vless.sni", "example.org"),
        ("hysteria2.obfs.password", "fixture-secret"),
    ];
    let before = inv.recent_audit(100).await.unwrap().len();
    assert!(
        inv.set_server_secrets_audited(&srv.id, "admin", "server.secret.set", &values)
            .await
            .unwrap()
    );
    let audit = inv.recent_audit(100).await.unwrap();
    assert_eq!(audit.len(), before + 1);
    assert_eq!(audit[0].actor, "admin");
    assert_eq!(audit[0].action, "server.secret.set");
    assert_eq!(audit[0].target.as_deref(), Some("audited"));
    assert_eq!(
        audit[0].payload,
        Some(json!({"keys": ["vless.sni", "hysteria2.obfs.password"]}))
    );
    for (key, value) in values {
        assert_eq!(
            inv.get_server_secret(&srv.id, key)
                .await
                .unwrap()
                .as_deref(),
            Some(value)
        );
    }
    assert!(
        !inv.set_server_secrets_audited(&srv.id, "admin", "server.secret.set", &values)
            .await
            .unwrap()
    );
    assert!(
        !inv.set_server_secrets_audited(&srv.id, "admin", "server.secret.set", &[])
            .await
            .unwrap()
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before + 1);
    assert!(
        inv.set_server_secrets_audited(
            &ServerId("missing".into()),
            "admin",
            "server.secret.set",
            &values
        )
        .await
        .is_err()
    );
    assert_eq!(inv.recent_audit(100).await.unwrap().len(), before + 1);
}
