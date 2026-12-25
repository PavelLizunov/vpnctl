use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctld::router;

use crate::common::*;

#[tokio::test]
async fn admin_server_deploy_bootstraps_keys_but_keeps_pending_on_failure() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    s.inv
        .add_server(&Server {
            id: ServerId("wg-node".into()),
            address: "198.51.100.5".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("amneziawg".into())],
            enabled_protocols: vec![ProtocolId("wireguard".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
    s.inv
        .add_user(&User {
            id: UserId("wg-user".into()),
            uuid: "00000000-0000-0000-0000-000000000099".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
    s.inv
        .grant(&UserId("wg-user".into()), &ServerId("wg-node".into()))
        .await
        .unwrap();
    s.inv
        .audit(
            "admin",
            "user.grant",
            Some("wg-user"),
            Some(&serde_json::json!({ "server": "wg-node" })),
        )
        .await
        .unwrap();
    let app = router(s);
    let before = inv
        .list_server_secrets(&ServerId("wg-node".into()))
        .await
        .unwrap();
    assert!(!before.contains_key("wireguard.server_public_key"));
    assert!(!before.contains_key("wireguard.server_private_key"));

    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/wg-node/deploy"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);

    let after = inv
        .list_server_secrets(&ServerId("wg-node".into()))
        .await
        .unwrap();
    let pub_ = after.get("wireguard.server_public_key").expect("pubkey");
    let priv_ = after.get("wireguard.server_private_key").expect("private");
    assert_eq!(pub_.len(), 44, "WG pubkey is 44 b64 chars");
    assert_eq!(priv_.len(), 44);
    assert!(pub_.ends_with('='));
    assert!(priv_.ends_with('='));
    assert_ne!(pub_, priv_, "pub != priv");

    let audit = inv.recent_audit(5).await.unwrap();
    let row = audit
        .iter()
        .find(|a| {
            matches!(
                a.action.as_str(),
                "server.deploy.skipped" | "server.deploy.failed"
            )
        })
        .expect("failed/skipped deploy audit row");
    assert!(
        audit.iter().all(|a| a.action != "server.deploy"),
        "a skipped SSH push must not clear pending-deploy state"
    );
    assert!(
        inv.server_pending_deploy(&ServerId("wg-node".into()))
            .await
            .unwrap(),
        "failed/skipped deploy must leave the granted server pending"
    );
    let payload = row
        .payload
        .as_ref()
        .map(|v| v.to_string())
        .unwrap_or_default();
    assert!(
        payload.contains("wireguard.server_private_key"),
        "deploy audit payload should record the minted WG key; got {payload}"
    );
}
