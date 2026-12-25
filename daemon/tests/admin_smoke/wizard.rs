use axum::body::Body;
use axum::http::{Request, StatusCode};

use tempfile::TempDir;
use tower::ServiceExt;

use vpnctld::router;

use super::common::*;

#[tokio::test]
async fn admin_wizard_submit_rejects_shell_injection_in_address() {
    let dir = TempDir::new().unwrap();
    let app = router(state(&dir).await);
    let resp = app
        .oneshot(
            add_same_origin(
                Request::builder()
                    .method("POST")
                    .uri("/admin/servers/new")
                    .header("content-type", "application/x-www-form-urlencoded"),
            )
            .body(Body::from(
                "address=10.0.0.1%3B%20rm%20-rf%20%2F&root_password=hunter2",
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::BAD_REQUEST,
        "shell metacharacters in address must be rejected"
    );
}

#[tokio::test]
async fn admin_wizard_sse_consumes_session_on_first_attach() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    let session_id = s
        .wizard
        .insert("198.51.100.1".into(), "root".into(), "pw".into(), 22);
    assert_eq!(s.wizard.len(), 1, "precondition: session present");
    let app = router(s.clone());

    let resp = app
        .oneshot(
            Request::builder()
                .method("GET")
                .uri("/admin/servers/new/step-2/sse")
                .header("host", "localhost")
                .header("cookie", format!("vpnctl_wizard={session_id}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        StatusCode::OK,
        "first SSE attach with valid session must succeed"
    );
    assert_eq!(
        s.wizard.len(),
        0,
        "SSE attach must consume the wizard session"
    );
    drop(resp);
}
