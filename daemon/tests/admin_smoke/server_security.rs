use axum::body::Body;
use axum::http::{Request, StatusCode, header, request::Builder};

use tempfile::TempDir;
use tower::ServiceExt;
use vpnctld::router;

use crate::common::{add_same_origin, seed, state};

const APPLY: &str = "/admin/servers/s0/security/apply";

fn post(path: &str) -> Builder {
    Request::builder()
        .method("POST")
        .uri(path)
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
}

#[tokio::test]
async fn security_install_requires_confirmation_and_at_least_one_package() {
    let dir = TempDir::new().unwrap();
    let s = state(&dir).await;
    seed(&s.inv, 1, 0, &[]).await;
    let app = router(s);

    for body in [
        "revision=1700000000000000&package=openssl",
        "revision=1700000000000000&package=openssl&confirm=no",
        "revision=1700000000000000&confirm=yes",
        "revision=1700000000000000&package=&confirm=yes",
    ] {
        let response = app
            .clone()
            .oneshot(add_same_origin(post(APPLY)).body(Body::from(body)).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{body}");
    }
}
