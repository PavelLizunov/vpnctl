use std::sync::Arc;
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{Request, StatusCode};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use tempfile::TempDir;
use tokio::net::TcpSocket;
use tower::ServiceExt;
use url::form_urlencoded;
use vpnctl_core::{ProtocolId, UserId};
use vpnctld::{rate_limit::RateLimiter, router};

use crate::common::{
    add_same_origin, fetch_html, mark_ssh_available, seed, state, test_server, ticketed_sse_uri,
};

const ACTION: &str = "/admin/servers/retired/maintenance";

async fn post(app: &Router, path: &str, fields: &[(&str, &str)]) -> Response {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(fields.iter().copied())
        .finish();
    let request = add_same_origin(
        Request::post(path).header("content-type", "application/x-www-form-urlencoded"),
    )
    .body(Body::from(body))
    .unwrap();
    app.clone().oneshot(request).await.unwrap()
}

async fn submit_maintenance(app: &Router, expected_action: &str) -> StatusCode {
    let page = fetch_html(app.clone(), "/admin/servers/retired/setup").await;
    let form = page
        .split_once(&format!(r#"action="{ACTION}""#))
        .expect("maintenance form on the server setup page")
        .1
        .split_once("</form>")
        .unwrap()
        .0;
    let field = |name: &str| {
        let tag = form
            .split('>')
            .find(|tag| tag.contains(&format!(r#"name="{name}""#)))
            .unwrap();
        tag.split_once("value=\"")
            .unwrap()
            .1
            .split_once('"')
            .unwrap()
            .0
    };
    assert_eq!(field("action"), expected_action);
    let revision = field("revision");
    assert!(!revision.is_empty());
    post(
        app,
        ACTION,
        &[("action", expected_action), ("revision", revision)],
    )
    .await
    .status()
}

async fn assert_deploy_blocked(app: &Router, id: &str) {
    let deploy = format!("/admin/servers/{id}/deploy");
    assert_eq!(
        post(app, &deploy, &[]).await.status(),
        StatusCode::CONFLICT,
        "{id}"
    );
    // Encode the entire field, including the literal '%' in an escaped server ID.
    let stream = format!("{deploy}/sse");
    let ticket = post(app, "/admin/sse-ticket", &[("path", &stream)]).await;
    assert_eq!(ticket.status(), StatusCode::OK);
    let bytes = ticket.into_body().collect().await.unwrap().to_bytes();
    let ticket = std::str::from_utf8(&bytes).unwrap().trim();
    let request = || {
        Request::get(format!("{stream}?ticket={ticket}"))
            .header("host", "localhost")
            .body(Body::empty())
            .unwrap()
    };
    let response = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(response.status(), StatusCode::CONFLICT, "{id}");
    let replay = app.clone().oneshot(request()).await.unwrap();
    assert_eq!(replay.status(), StatusCode::FORBIDDEN);
}

async fn subscription(app: &Router, path: &str) -> Bytes {
    let request = Request::get(path)
        .header("host", "localhost")
        .header("user-agent", "v2rayN/7.0")
        .body(Body::empty())
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test]
async fn pause_blocks_deploy_and_failed_resume_preserves_the_public_subscription() {
    let dir = TempDir::new().unwrap();
    let mut st = state(&dir).await;
    st.rate_limiter = Arc::new(RateLimiter::new(20.0, 1.0, Duration::from_secs(60)));
    let inv = st.inv.clone();
    seed(&inv, 0, 1, &[]).await;
    let user = UserId("u0".into());
    let protocol = ProtocolId("vless+reality".into());
    // Reserve a local port without listening. No other service can take it during the test.
    let closed = TcpSocket::new_v4().unwrap();
    closed.bind(([127, 0, 0, 1], 0).into()).unwrap();
    let mut retired = test_server("retired", "127.0.0.1");
    retired.ssh_port = closed.local_addr().unwrap().port();
    retired.trusted_host_fingerprint =
        Some("SHA256:AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE".into());
    let active = test_server("active", "192.0.2.1");
    for node in [&active, &retired] {
        inv.add_server(node).await.unwrap();
        // The active peer is also redeployed in the mixed SSE case. Seed
        // its complete key set up front so bootstrap cannot replace a partial pair.
        vpnctl_inventory::bootstrap_server_secrets(&inv, node, &st.registry)
            .await
            .unwrap();
        mark_ssh_available(&inv, &node.id).await;
        inv.grant(&user, &node.id).await.unwrap();
        inv.audit("test", "server.deploy", Some(&node.id.0), None)
            .await
            .unwrap();
    }
    inv.set_server_protocol_hidden(&retired.id, &protocol, true)
        .await
        .unwrap();
    let path = format!("/sub/{}", inv.regenerate_sub_token(&user).await.unwrap());
    let registry = Arc::clone(&st.registry);
    let app = router(st);
    let before = subscription(&app, &path).await;
    let links = String::from_utf8(STANDARD.decode(&before).unwrap()).unwrap();
    assert!(links.contains("@192.0.2.1:") && !links.contains("127.0.0.1"));

    assert_eq!(
        submit_maintenance(&app, "pause").await,
        StatusCode::SEE_OTHER
    );
    assert!(inv.maintenance_paused(&retired.id).await.unwrap());
    assert_eq!(subscription(&app, &path).await, before);
    for id in ["retired", "%72etired"] {
        assert_deploy_blocked(&app, id).await;
    }

    // A previous successful SSH observation cannot replace a fresh authenticated connection.
    assert_eq!(
        submit_maintenance(&app, "resume").await,
        StatusCode::CONFLICT
    );
    assert!(inv.maintenance_paused(&retired.id).await.unwrap());
    assert_eq!(subscription(&app, &path).await, before);

    // A paused destination must remain in the per-user result even if an
    // active server also has pending changes. No login to a real host is used.
    for node in [&retired, &active] {
        inv.audit(
            "test",
            "user.grant",
            Some(&user.0),
            Some(&serde_json::json!({"server": node.id.0})),
        )
        .await
        .unwrap();
        let uri = ticketed_sse_uri(&app, "/admin/users/u0/deploy-pending/sse").await;
        let response = app
            .clone()
            .oneshot(
                Request::get(uri)
                    .header("host", "localhost")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let stream = String::from_utf8(
            response
                .into_body()
                .collect()
                .await
                .unwrap()
                .to_bytes()
                .to_vec(),
        )
        .unwrap();
        assert!(stream.contains("retired: Server maintenance is paused"));
        assert!(stream.contains("event: error") && !stream.contains("event: ok"));
        assert_eq!(stream.contains("deploying active"), node.id == active.id);
    }

    // Revocation is allowed while paused. Skipping the remote change must
    // not be reported as successful deployment of that revocation.
    inv.revoke(&user, &retired.id).await.unwrap();
    let errors = vpnctld::wizard_bootstrap::queue_servers_redeploy(
        vec![retired.clone()],
        &inv,
        &registry,
        &dir.path().join("no-key"),
    )
    .await;
    assert_eq!(errors.len(), 1);
    assert!(errors[0].contains("paused"));
    assert!(inv.server_pending_deploy(&retired.id).await.unwrap());

    // Model the inventory transition after a successful check, without running an SSH server.
    assert!(
        inv.set_maintenance_paused_as("test", &retired, None, false)
            .await
            .unwrap()
    );
    assert!(inv.server_pending_deploy(&retired.id).await.unwrap());
    assert_eq!(subscription(&app, &path).await, before);
}
