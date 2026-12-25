#![allow(clippy::expect_used, clippy::panic, clippy::unwrap_used)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;

async fn fixture() -> (TempDir, SqliteInventory, ServerId) {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    let sid = ServerId("quality-spec".into());
    inv.add_server(&Server {
        id: sid.clone(),
        address: "192.0.2.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    (dir, inv, sid)
}

async fn applied(inv: &SqliteInventory, sid: &ServerId) {
    inv.audit("spec", "server.deploy", Some(&sid.0), None)
        .await
        .unwrap();
}

#[tokio::test]
async fn removing_user_durably_marks_all_formerly_granted_servers_pending() {
    let (dir, inv, first) = fixture().await;
    let second = ServerId("second-granted-server".into());
    let unrelated = ServerId("unrelated-server".into());
    for sid in [&second, &unrelated] {
        let mut server = inv.get_server(&first).await.unwrap().unwrap();
        server.id = sid.clone();
        inv.add_server(&server).await.unwrap();
    }
    let uid = UserId("deleted-user".into());
    inv.add_user(&User {
        id: uid.clone(),
        uuid: "spec-deleted-user-uuid".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    for sid in [&first, &second] {
        inv.grant(&uid, sid).await.unwrap();
    }
    for sid in [&first, &second, &unrelated] {
        applied(&inv, sid).await;
        assert!(!inv.server_pending_deploy(sid).await.unwrap());
    }

    inv.remove_user(&uid).await.unwrap();
    let audit_count = inv.recent_audit(100).await.unwrap().len();
    inv.remove_user(&uid).await.unwrap();
    assert_eq!(
        inv.recent_audit(100).await.unwrap().len(),
        audit_count,
        "retrying deletion of an absent user must not emit revoke audit spam"
    );
    for sid in [&first, &second] {
        assert!(
            inv.server_pending_deploy(sid).await.unwrap(),
            "{}: removed access still needs deployment",
            sid.0
        );
    }
    let reopened = SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .unwrap();
    for sid in [&first, &second] {
        assert!(
            reopened.server_pending_deploy(sid).await.unwrap(),
            "{}: deletion must survive reopen",
            sid.0
        );
        for action in [
            "server.deploy.failed",
            "server.deploy.stale",
            "server.deploy.skipped",
        ] {
            reopened
                .audit("spec", action, Some(&sid.0), None)
                .await
                .unwrap();
            assert!(
                reopened.server_pending_deploy(sid).await.unwrap(),
                "{}: {action} must not clear revoked access",
                sid.0
            );
        }
    }
    assert!(!reopened.server_pending_deploy(&unrelated).await.unwrap());
    applied(&reopened, &first).await;
    assert!(!reopened.server_pending_deploy(&first).await.unwrap());
    assert!(
        reopened.server_pending_deploy(&second).await.unwrap(),
        "deploying one affected node must not clear another"
    );
    applied(&reopened, &second).await;
    assert!(!reopened.server_pending_deploy(&second).await.unwrap());
    assert!(!reopened.server_pending_deploy(&unrelated).await.unwrap());
}

#[tokio::test]
async fn every_granted_user_config_action_stays_pending_until_canonical_deploy() {
    for action in [
        "user.disable",
        "user.enable",
        "user.wireguard.regen",
        "user.mint_tuic_password",
        "boosty.disable",
        "boosty.enable",
        "user.set_vpn_router_device_id",
    ] {
        let (dir, inv, sid) = fixture().await;
        let other_sid = ServerId("unaffected-server".into());
        let mut other_server = inv.get_server(&sid).await.unwrap().unwrap();
        other_server.id = other_sid.clone();
        inv.add_server(&other_server).await.unwrap();
        let uid = UserId("changed-user".into());
        let other_uid = UserId("unaffected-user".into());
        for user_id in [&uid, &other_uid] {
            inv.add_user(&User {
                id: user_id.clone(),
                uuid: format!("spec-uuid-{}", user_id.0),
                tuic_password: None,
                wireguard_pubkey: None,
                wireguard_private: None,
                sub_token: None,
                vpn_router_device_id: None,
                disabled: false,
            })
            .await
            .unwrap();
        }
        inv.grant(&uid, &sid).await.unwrap();
        inv.grant(&other_uid, &other_sid).await.unwrap();
        applied(&inv, &sid).await;
        applied(&inv, &other_sid).await;
        assert!(
            !inv.server_pending_deploy(&sid).await.unwrap(),
            "{action}: baseline"
        );
        assert!(
            inv.users_pending_deploy_for_server(&sid)
                .await
                .unwrap()
                .is_empty()
        );

        inv.audit("spec", action, Some(&uid.0), None).await.unwrap();
        assert!(
            inv.server_pending_deploy(&sid).await.unwrap(),
            "{action}: mutation"
        );
        assert_eq!(
            inv.users_pending_deploy_for_server(&sid).await.unwrap(),
            vec![uid.clone()],
            "{action}: changed user must be pending"
        );
        let reopened = SqliteInventory::open(&dir.path().join("inventory.db"))
            .await
            .unwrap();
        for attempt in [
            "server.deploy.failed",
            "server.deploy.skipped",
            "server.deploy.stale",
        ] {
            reopened
                .audit("spec", attempt, Some(&sid.0), None)
                .await
                .unwrap();
            assert!(
                reopened.server_pending_deploy(&sid).await.unwrap(),
                "{action}: {attempt}"
            );
            assert_eq!(
                reopened
                    .users_pending_deploy_for_server(&sid)
                    .await
                    .unwrap(),
                vec![uid.clone()],
                "{action}: {attempt} cannot clear the user"
            );
        }
        assert!(
            !reopened.server_pending_deploy(&other_sid).await.unwrap(),
            "{action}: unrelated server"
        );
        assert!(
            reopened
                .users_pending_deploy_for_server(&other_sid)
                .await
                .unwrap()
                .is_empty()
        );
        applied(&reopened, &other_sid).await;
        assert!(
            reopened.server_pending_deploy(&sid).await.unwrap(),
            "{action}: wrong server applied"
        );
        assert_eq!(
            reopened
                .users_pending_deploy_for_server(&sid)
                .await
                .unwrap(),
            vec![uid]
        );
        applied(&reopened, &sid).await;
        assert!(
            !reopened.server_pending_deploy(&sid).await.unwrap(),
            "{action}: canonical apply"
        );
        assert!(
            reopened
                .users_pending_deploy_for_server(&sid)
                .await
                .unwrap()
                .is_empty()
        );
    }
}

#[tokio::test]
async fn deleting_user_rolls_back_when_durable_audit_evidence_cannot_be_written() {
    let (dir, inv, sid) = fixture().await;
    let uid = UserId("retained-user".into());
    inv.add_user(&User {
        id: uid.clone(),
        uuid: "spec-retained-user-uuid".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    inv.grant(&uid, &sid).await.unwrap();
    applied(&inv, &sid).await;
    let status = std::process::Command::new("python3")
        .args([
            "-c",
            "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); c.execute('DROP TABLE audit_log'); c.commit(); c.close()",
        ])
        .arg(dir.path().join("inventory.db"))
        .status()
        .unwrap();
    assert!(status.success(), "temporary audit fault injection failed");
    assert!(
        inv.remove_user(&uid).await.is_err(),
        "deletion without durable evidence must fail"
    );
    let retained = inv.users_for_server(&sid).await.unwrap();
    assert_eq!(
        retained.len(),
        1,
        "audit error must not cascade away the grant"
    );
    assert_eq!(
        retained[0].id, uid,
        "audit error must preserve the user and grant"
    );
}
