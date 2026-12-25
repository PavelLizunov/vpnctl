use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ServerId};
use vpnctld::router;

use crate::common::*;

#[tokio::test]
async fn admin_kernel_disable_refuses_to_orphan_enabled_protocols() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let inv = s.inv.clone();
    let resp = router(s)
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/s0/kernels/sing-box/disable"),
            )
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&body);
    assert!(
        text.starts_with("vpnctl admin: cannot disable kernel 'sing-box'"),
        "{text}"
    );
    assert!(text.contains("vless+reality"), "{text}");
    let server = inv
        .get_server(&ServerId("s0".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(server.kernels, vec![KernelId("sing-box".into())]);
}
