use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http_body_util::BodyExt;
use serde_json::Value;
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_protocols::turnrelay_applied_digest;
use vpnctld::{AppState, router};

use super::common::TEST_DEVICE_ID;

const RAW_UA: &str = "VPNRouter/2.4.1 v2rayN/6.62";
const LEGACY_UA: &str = "v2rayN/6.62";

const CAPABILITY: &str = "turnrelay-v1";
const FINGERPRINT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

struct Fixture {
    _dir: TempDir,
    state: AppState,
}

impl Fixture {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let registry = vpnctl_kernels::build_registry().unwrap();
        let (mut state, _writer) = vpnctld::make_app_state_for_tests(inv, Arc::new(registry));
        state.rate_limiter = Arc::new(vpnctld::rate_limit::RateLimiter::new(
            100.0,
            0.0,
            Duration::from_secs(60),
        ));
        for (sid, address, label, relay) in [
            ("de", "192.0.2.10", "Germany", true),
            ("is", "192.0.2.11", "Iceland", false),
            ("nl", "192.0.2.12", "Netherlands", false),
        ] {
            seed_server(&state, sid, address, label, relay).await;
        }
        let user = User {
            id: UserId("tester-1".into()),
            uuid: "11111111-2222-3333-4444-555555555555".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        };
        state.inv.add_user(&user).await.unwrap();
        state
            .inv
            .set_vpn_router_device_id(&user.id, TEST_DEVICE_ID)
            .await
            .unwrap();
        for server in ["de", "is", "nl"] {
            state
                .inv
                .grant(&user.id, &ServerId(server.into()))
                .await
                .unwrap();
        }
        Self { _dir: dir, state }
    }

    async fn add_server(&self, sid: &str, address: &str, label: &str, relay: bool) {
        seed_server(&self.state, sid, address, label, relay).await;
    }

    async fn configure_relay(&self, publish_targets: &str) {
        self.configure_relay_for("de", publish_targets).await;
    }

    async fn configure_relay_for(&self, exit: &str, publish_targets: &str) {
        let sid = ServerId(exit.into());
        let server = self.state.inv.get_server(&sid).await.unwrap().unwrap();
        let mut secrets = self.state.inv.list_server_secrets(&sid).await.unwrap();
        for (key, value) in [
            ("turnrelay.turn_server", "turn.example.org:3478"),
            ("turnrelay.turn_username", "turn-user"),
            ("turnrelay.turn_password", "turn-pass"),
            ("turnrelay.password", "exit-secret"),
            ("turnrelay.publish", "vless+reality"),
            ("turnrelay.publish_targets", publish_targets),
        ] {
            secrets.insert(key.into(), value.into());
            self.state
                .inv
                .set_server_secret(&sid, key, value)
                .await
                .unwrap();
        }
        let digest = turnrelay_applied_digest(&RenderCtx::new(&server, &secrets)).unwrap();
        self.state
            .inv
            .set_server_secret(&sid, "observed.turnrelay.applied", &digest)
            .await
            .unwrap();
        self.state
            .inv
            .set_server_secret(&sid, "observed.turnrelay.cert_sha256", FINGERPRINT)
            .await
            .unwrap();
    }
}

async fn seed_server(state: &AppState, sid: &str, address: &str, label: &str, relay: bool) {
    let mut protocols = vec![ProtocolId("vless+reality".into())];
    let mut kernels = vec![KernelId("sing-box".into())];
    if relay {
        protocols.push(ProtocolId("turnrelay".into()));
        kernels.push(KernelId("turnrelay".into()));
    }
    let server = Server {
        id: ServerId(sid.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels,
        enabled_protocols: protocols,
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    };
    state.inv.add_server(&server).await.unwrap();
    state
        .inv
        .set_server_display_name(&server.id, Some(label))
        .await
        .unwrap();
    state
        .inv
        .set_server_secret(&server.id, "vless.public_key", &format!("PUB_{sid}"))
        .await
        .unwrap();
    state
        .inv
        .set_server_secret(&server.id, "vless.short_id", "12345678")
        .await
        .unwrap();
}

fn expected_vless(address: &str, pbk: &str, label: &str) -> String {
    format!(
        "vless://11111111-2222-3333-4444-555555555555@{address}:443?encryption=none&type=tcp&security=reality&pbk={pbk}&fp=randomized&sni=yahoo.com&sid=12345678&spx=%2F&flow=xtls-rprx-vision&packetEncoding=xudp#{label}"
    )
}

fn baseline_lines() -> Vec<String> {
    vec![
        expected_vless("192.0.2.10", "PUB_de", "Germany%20VLESS%20~tester-1"),
        expected_vless("192.0.2.11", "PUB_is", "Iceland%20VLESS%20~tester-1"),
        expected_vless("192.0.2.12", "PUB_nl", "Netherlands%20VLESS%20~tester-1"),
    ]
}

fn baseline_blob() -> String {
    STANDARD.encode(baseline_lines().join("\n"))
}

async fn request(
    state: &AppState,
    user_agent: &str,
    capability: Option<&str>,
    platform: Option<&str>,
    core: Option<&str>,
) -> axum::http::Response<axum::body::Body> {
    let mut builder = Request::builder()
        .uri(format!("/api/v1/app/config/{TEST_DEVICE_ID}"))
        .header("user-agent", user_agent);
    if let Some(capability) = capability {
        builder = builder.header("X-VPNRouter-Capabilities", capability);
    }
    if let Some(platform) = platform {
        builder = builder.header("X-VPNRouter-Platform", platform);
    }
    if let Some(core) = core {
        builder = builder.header("X-VPNRouter-Core-Version", core);
    }
    router(state.clone())
        .oneshot(builder.body(Body::empty()).unwrap())
        .await
        .unwrap()
}

async fn body(state: &AppState, user_agent: &str, capability: Option<&str>) -> Vec<u8> {
    let response = request(state, user_agent, capability, None, None).await;
    assert_eq!(response.status(), StatusCode::OK);
    response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn decode_lines(bytes: &[u8]) -> Vec<String> {
    let text = std::str::from_utf8(bytes).unwrap();
    let encoded = if text.trim_start().starts_with('{') {
        let value: Value = serde_json::from_slice(bytes).unwrap();
        value["config"].as_str().unwrap_or_default().to_owned()
    } else {
        text.to_owned()
    };
    if encoded.is_empty() {
        return Vec::new();
    }
    String::from_utf8(STANDARD.decode(encoded).unwrap())
        .unwrap()
        .split('\n')
        .map(str::to_owned)
        .collect()
}

#[tokio::test]
async fn adding_turnrelay_settings_does_not_change_capability_less_bytes() {
    let fixture = Fixture::new().await;
    let before = body(&fixture.state, RAW_UA, None).await;
    assert_eq!(before, baseline_blob().as_bytes());

    fixture.configure_relay("").await;
    assert_eq!(body(&fixture.state, RAW_UA, None).await, before);
    assert_eq!(
        body(&fixture.state, RAW_UA, Some("turnrelay-v10")).await,
        before
    );
    assert_eq!(
        body(&fixture.state, LEGACY_UA, Some(CAPABILITY)).await,
        before
    );
}

async fn assert_no_turnrelay(state: &AppState, case: &str) {
    let lines = decode_lines(&body(state, RAW_UA, Some(CAPABILITY)).await);
    assert!(
        !lines.iter().any(|line| line.contains("turnrelay")),
        "TurnRelay must be omitted for {case}: {lines:?}"
    );
}

#[tokio::test]
async fn hidden_suppressed_revoked_detoured_and_unapplied_states_are_omitted() {
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_protocol_hidden(
                &ServerId("de".into()),
                &ProtocolId("turnrelay".into()),
                true,
            )
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "hidden").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_auto_suppress(&ServerId("de".into()), true)
            .await
            .unwrap();
        fixture
            .state
            .inv
            .set_server_suppressed(&ServerId("de".into()), true)
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "suppressed").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .revoke(&UserId("tester-1".into()), &ServerId("de".into()))
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "revoked").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_client_detour_via_as("test", &ServerId("de".into()), Some(&ServerId("is".into())))
            .await
            .unwrap();
        let detoured_lines = decode_lines(&body(&fixture.state, RAW_UA, Some(CAPABILITY)).await);
        assert!(
            detoured_lines.iter().any(|l| l.starts_with("turnrelay://")),
            "detoured exit with TurnRelay enabled should still issue its TurnRelay chain"
        );
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_secret(&ServerId("de".into()), "observed.turnrelay.applied", "")
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "undeployed").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_secret(&ServerId("de".into()), "observed.turnrelay.cert_sha256", "")
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "missing certificate").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_secret(&ServerId("de".into()), "turnrelay.password", "rotated")
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "rotated exit password").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_secret(&ServerId("de".into()), "turnrelay.turn_password", "rotated")
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "rotated TURN password").await;
    }
    {
        let fixture = Fixture::new().await;
        fixture.configure_relay("").await;
        fixture
            .state
            .inv
            .set_server_secret(&ServerId("de".into()), "turnrelay.publish", "")
            .await
            .unwrap();
        assert_no_turnrelay(&fixture.state, "publish disabled").await;
    }
}
