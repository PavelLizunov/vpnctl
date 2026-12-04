use axum::body::Body;
use axum::http::{Request, StatusCode};
use tempfile::TempDir;
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};

use crate::common::{add_same_origin, fetch_html, state};

#[tokio::test]
async fn sends_the_operator_to_replacement_only_for_serverscamp() {
    let dir = TempDir::new().unwrap();
    let state = state(&dir).await;
    for (id, address, provider) in [
        ("scamp", "203.0.113.10", "ServersCamp"),
        ("generic", "203.0.113.11", "generic"),
    ] {
        state
            .inv
            .add_server(&Server {
                id: ServerId(id.into()),
                address: address.into(),
                ssh_port: 22,
                ssh_user: "root".into(),
                kernels: vec![KernelId("sing-box".into())],
                enabled_protocols: vec![ProtocolId("vless+reality".into())],
                trusted_host_fingerprint: None,
                hoster: provider.into(),
                jump_via: None,
                usage_coefficient: 1.0,
            })
            .await
            .unwrap();
    }
    let router = vpnctld::router(state.clone());
    let setup = fetch_html(router.clone(), "/admin/servers/scamp/setup").await;
    assert!(setup.contains("Replace ServersCamp VPS"));
    assert!(setup.contains("href=\"/admin/servers/scamp/serverscamp-replacement\""));
    let generic_setup = fetch_html(router.clone(), "/admin/servers/generic/setup").await;
    assert!(!generic_setup.contains("Replace ServersCamp VPS"));
    let generic = fetch_html(
        router.clone(),
        "/admin/servers/generic/serverscamp-replacement",
    )
    .await;
    assert!(generic.contains("This action is for ServersCamp Simple VPS."));
    let request = Request::post("/admin/servers/scamp/serverscamp-replacement");
    let stale = router
        .oneshot(
            add_same_origin(request)
                .body(Body::from("action=start&source=203.0.113.12"))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(stale.status(), StatusCode::BAD_REQUEST);
    assert!(
        state
            .inv
            .serverscamp_job(&ServerId("scamp".into()))
            .await
            .unwrap()
            .is_none()
    );
}
