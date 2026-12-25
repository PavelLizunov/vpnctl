use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::extract::ConnectInfo;

use axum::http::{Request, StatusCode};

use http_body_util::BodyExt;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{TuicV5, VlessReality};
use vpnctld::rate_limit::{K_DENIALS_TO_BAN, RateLimiter};
use vpnctld::router;

use super::common::seed_with_limiter;

#[tokio::test]
async fn sub_persistent_ban_lands_after_k_consecutive_429s_with_redacted_audit() {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let mut reg = vpnctl_core::Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg.register_protocol(Box::new(TuicV5::new())).unwrap();

    let server = vpnctl_core::Server {
        id: vpnctl_core::ServerId("srv".into()),
        address: "10.0.0.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: vec![vpnctl_core::ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    inv.add_server(&server).await.unwrap();
    inv.set_server_secret(&server.id, "vless.public_key", "PUB_TEST")
        .await
        .unwrap();
    inv.set_server_secret(&server.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    let user = vpnctl_core::User {
        id: vpnctl_core::UserId("alice".into()),
        uuid: "uuid-alice".into(),
        tuic_password: Some("pw-alice".into()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    };
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &server.id).await.unwrap();
    let token = inv
        .get_user(&user.id)
        .await
        .unwrap()
        .unwrap()
        .sub_token
        .unwrap();

    let limiter = Arc::new(RateLimiter::new(1.0, 0.0, Duration::from_secs(60)));
    let inv_clone = inv.clone();
    let (state, _writer) = vpnctld::make_app_state_with_rate_limiter(inv, Arc::new(reg), limiter);
    let app = router(state);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/sub/{token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "first request must succeed");

    for n in 1..=K_DENIALS_TO_BAN {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            StatusCode::TOO_MANY_REQUESTS,
            "denial #{n} must be 429"
        );
    }

    let bans = inv_clone.active_bans().await.unwrap();
    let tok_ban = bans
        .iter()
        .find(|b| b.kind == "token" && b.key == token)
        .expect("persistent ban row missing after K consecutive 429s");
    let ttl_secs = (tok_ban.until_ts - chrono::Utc::now()).num_seconds();
    assert!(
        ttl_secs > 23 * 3600 && ttl_secs <= 24 * 3600,
        "ban TTL must be ~24h, got {ttl_secs}s"
    );
    assert!(
        tok_ban.reason.contains("consecutive 429"),
        "ban reason should mention escalation cause, got {:?}",
        tok_ban.reason
    );

    let audit = inv_clone.recent_audit(100).await.unwrap();
    let row = audit
        .iter()
        .find(|row| {
            row.action == "rate.ban.add"
                && row.payload.as_ref().is_some_and(|p| p["kind"] == "token")
        })
        .expect("token ban must be audited");
    let n = token.chars().count();
    let expected = format!(
        "{}…{} ({n} chars)",
        token.chars().take(4).collect::<String>(),
        token.chars().skip(n - 4).collect::<String>()
    );
    assert_eq!(row.target.as_deref(), Some(expected.as_str()));
    assert!(
        !format!("{audit:?}").contains(&token),
        "audit must not contain a bearer token"
    );

    let resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/sub/{token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::TOO_MANY_REQUESTS);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let s = std::str::from_utf8(&body).unwrap();
    assert!(
        s.contains("token-ban"),
        "post-ban response body must say 'token-ban', got {s:?}"
    );
}

#[tokio::test]
async fn sub_egress_ip_exempt_from_per_ip_ban() {
    let dir = TempDir::new().unwrap();
    let limiter = Arc::new(RateLimiter::new(1.0, 0.0, Duration::from_secs(60)));
    let (inv, state, token) = seed_with_limiter(&dir, limiter).await;
    let egress: SocketAddr = "10.0.0.1:40000".parse().unwrap();
    let app = router(state);

    let mut saw_ip_gate = false;
    let mut saw_token_gate = false;
    for _ in 0..(K_DENIALS_TO_BAN + 5) {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(format!("/sub/{token}"))
                    .extension(ConnectInfo(egress))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            let body = resp.into_body().collect().await.unwrap().to_bytes();
            let s = std::str::from_utf8(&body).unwrap();
            if s.contains("(ip)") {
                saw_ip_gate = true;
            }
            if s.contains("token") {
                saw_token_gate = true;
            }
        }
    }

    assert!(
        !saw_ip_gate,
        "egress source must never be throttled by the shared per-IP gate"
    );
    assert!(
        saw_token_gate,
        "egress source must still be protected by the per-token gate"
    );

    let bans = inv.active_bans().await.unwrap();
    assert!(
        !bans.iter().any(|b| b.kind == "ip" && b.key == "10.0.0.1"),
        "egress IP must never be persisted to the shared per-IP ban table: {bans:?}"
    );
}
