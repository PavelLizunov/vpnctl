use std::sync::Arc;

use axum::body::Body;
use axum::http::Request;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ServerId, User};
use vpnctld::router;

use crate::common::{
    add_same_origin, count_autodeploy_rows, seed_verified, state, wait_for_autodeploy_rows,
};

#[tokio::test]
async fn revoke_from_user_detail_dispatches_auto_deploy_only_on_actual_revoke() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    seed_verified(&inv, 2, 1, &[(0, 0)]).await;
    let app = router(s);

    app.clone()
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/users/u0/grants/s1/revoke"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(
        count_autodeploy_rows(&inv).await,
        0,
        "no-op revoke must not dispatch an auto-deploy"
    );

    app.oneshot(
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/users/u0/grants/s0/revoke"),
        )
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();
    let rows = wait_for_autodeploy_rows(&inv, 1).await;
    let payload = rows[0].payload.as_ref().unwrap();
    assert_eq!(rows[0].target.as_deref(), Some("u0"));
    assert_eq!(payload["trigger"], "user.revoke");
    assert_eq!(payload["servers"], serde_json::json!(["s0"]));
}

#[tokio::test]
async fn granted_user_uuid_lands_in_rendered_node_config() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let inv = s.inv.clone();
    let registry = Arc::clone(&s.registry);
    seed_verified(&inv, 1, 1, &[]).await;
    let app = router(s);

    let sid = ServerId("s0".into());
    let server = inv.get_server(&sid).await.unwrap().unwrap();
    let (secrets, _minted) = vpnctl_inventory::bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .unwrap();
    let render = |users: &[User]| -> serde_json::Value {
        let kernel = registry.kernel(&KernelId("sing-box".into())).unwrap();
        let protocols: Vec<&dyn vpnctl_core::Protocol> = server
            .enabled_protocols
            .iter()
            .filter_map(|p| registry.protocol(p))
            .collect();
        let ctx = vpnctl_core::RenderCtx::new(&server, &secrets);
        let bytes = kernel.render_config(&ctx, users, &protocols).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    };
    let uuids_in = |cfg: &serde_json::Value| -> Vec<String> {
        cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .flat_map(|ib| ib["users"].as_array().cloned().unwrap_or_default())
            .filter_map(|u| u["uuid"].as_str().map(str::to_string))
            .collect()
    };

    let users = inv.users_for_server(&sid).await.unwrap();
    assert!(users.is_empty());
    assert!(uuids_in(&render(&users)).is_empty());

    app.oneshot(
        add_same_origin(
            Request::builder()
                .method("POST")
                .uri("/admin/users/u0/grants/s0"),
        )
        .body(Body::empty())
        .unwrap(),
    )
    .await
    .unwrap();

    let users = inv.users_for_server(&sid).await.unwrap();
    let uuids = uuids_in(&render(&users));
    assert_eq!(
        uuids,
        vec!["00000000-0000-0000-0000-000000000000".to_string()],
        "granted user's UUID must be present in the rendered inbounds[*].users[]"
    );
}
