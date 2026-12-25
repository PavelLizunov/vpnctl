#![allow(clippy::unwrap_used, clippy::expect_used)]
// Independent tests derived from corp-policy-egress and its referenced contracts.
use axum::{
    Router,
    body::{Body, to_bytes},
    extract::ConnectInfo,
    http::{Request, StatusCode},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD},
};
use std::{
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicI64, Ordering},
    },
};
use tokio::sync::{Mutex, mpsc, oneshot};
use tower::ServiceExt;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
use vpnctl_inventory::{
    CorpCredentials, CorpReaderToken, CorpSetup, CorpSigningKey, SqliteInventory,
};
use vpnctld::{
    AppState, app,
    corp_egress::{
        AttemptState, EgressController, ProbeError, ProbeRequest, ProbeRunner, ProbeTicket,
    },
    corp_operator::OperatorConfig,
    corp_policy::PolicySigningKey,
};

const NOW: i64 = 1_800_000_000;
const PATH: &str = "/api/v1/corp/egress-observation";
const HOST: &str = "admin.corp.ninitux.com";
const OP_HOST: &str = "operator.example.test";
const OP_ORIGIN: &str = "https://operator.example.test";

struct Call {
    request: ProbeRequest,
    done: oneshot::Sender<Result<(), ProbeError>>,
}
struct FakeRunner {
    tx: mpsc::UnboundedSender<Call>,
}
impl std::fmt::Debug for FakeRunner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("FakeRunner { .. }")
    }
}
#[async_trait::async_trait]
impl ProbeRunner for FakeRunner {
    fn available(&self) -> bool {
        true
    }
    async fn run(&self, request: ProbeRequest) -> Result<(), ProbeError> {
        let (done, result) = oneshot::channel();
        self.tx
            .send(Call { request, done })
            .map_err(|_| ProbeError::Failed)?;
        result.await.unwrap_or(Err(ProbeError::Failed))
    }
}
struct Fixture {
    _dir: tempfile::TempDir,
    state: AppState,
    router: Router,
    calls: Mutex<mpsc::UnboundedReceiver<Call>>,
    job: tokio::task::JoinHandle<()>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        self.job.abort();
    }
}
fn user() -> User {
    User {
        id: UserId("egress-user".into()),
        uuid: "11111111-1111-4111-8111-111111111111".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}
fn sid() -> ServerId {
    ServerId("egress-node".into())
}
impl Fixture {
    async fn new(multi: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inventory.db"))
            .await
            .unwrap();
        inv.add_user(&user()).await.unwrap();
        let key = PolicySigningKey::generate().unwrap();
        let credentials = CorpCredentials {
            password_phc: "$argon2id$v=19$m=8192,t=1,p=1$c3ludGhldGljLXNhbHQxMg$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into(),
            reader_tokens: vec![CorpReaderToken { id: "reader".into(), token: "synthetic-reader-0123456789abcdef0123456789".into() }],
            signing_keys: vec![CorpSigningKey { id: "signer".into(), pkcs8: STANDARD.encode(key.export_pkcs8_der().unwrap().as_bytes()), spki: key.spki_base64().unwrap() }], active_key_id: "signer".into(),
        };
        inv.create_corp(
            &CorpSetup {
                user_id: user().id,
                policy_id: "egress-policy".into(),
                credentials,
            },
            "spec",
        )
        .await
        .unwrap();
        let protocols = if multi {
            vec![
                ProtocolId("vless+reality".into()),
                ProtocolId("vless-ws".into()),
            ]
        } else {
            vec![ProtocolId("vless+reality".into())]
        };
        inv.add_server(&Server {
            id: sid(),
            address: "192.0.2.10".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("xray".into())],
            enabled_protocols: protocols,
            trusted_host_fingerprint: None,
            hoster: "synthetic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
        inv.grant(&user().id, &sid()).await.unwrap();
        for (name, value) in [
            ("vless.public_key", URL_SAFE_NO_PAD.encode([7_u8; 32])),
            ("vless.short_id", "12345678".into()),
            ("vless.sni", "www.example.com".into()),
            ("vlessws.domain", "edge.example.test".into()),
            ("vlessws.path", "route123".into()),
        ] {
            inv.set_server_secret(&sid(), name, &value).await.unwrap();
        }
        let (mut state, job) =
            app::make_app_state_for_tests(inv, Arc::new(vpnctl_kernels::build_registry().unwrap()));
        let (tx, rx) = mpsc::unbounded_channel();
        let clock = Arc::new(AtomicI64::new(NOW));
        let c = Arc::clone(&clock);
        state.corp_egress = Arc::new(EgressController::new(
            Arc::new(FakeRunner { tx }),
            Arc::new(move || c.load(Ordering::SeqCst)),
        ));
        let c = Arc::clone(&clock);
        let config = OperatorConfig::from_parts(
            Some("operator".into()),
            Some("synthetic-password".into()),
            Some(OP_ORIGIN.into()),
            "synthetic-install-secret",
        )
        .with_clock(Arc::new(move || c.load(Ordering::SeqCst)));
        let router = app::router_with_corp_operator(state.clone(), config);
        Self {
            _dir: dir,
            state,
            router,
            calls: Mutex::new(rx),
            job,
        }
    }
    async fn version(&self) -> u64 {
        self.state
            .inv
            .corp_record()
            .await
            .unwrap()
            .unwrap()
            .status
            .config_version
    }
    async fn queue(&self) -> ProbeTicket {
        self.state
            .corp_egress
            .queue_probe(self.state.clone(), self.version().await, sid())
            .await
            .unwrap()
    }
    async fn next(&self) -> Call {
        tokio::time::timeout(
            std::time::Duration::from_secs(10),
            self.calls.lock().await.recv(),
        )
        .await
        .unwrap()
        .unwrap()
    }
    async fn observe(&self, token: &str, ip: &str) -> axum::response::Response {
        self.http("POST", PATH, HOST, Some(token), Some(ip), "")
            .await
    }
    async fn http(
        &self,
        method: &str,
        uri: &str,
        host: &str,
        token: Option<&str>,
        peer: Option<&str>,
        body: &str,
    ) -> axum::response::Response {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("host", host);
        if let Some(token) = token {
            req = req.header("authorization", format!("Bearer {token}"));
        }
        let mut req = req.body(Body::from(body.to_owned())).unwrap();
        if let Some(peer) = peer {
            req.extensions_mut().insert(ConnectInfo(
                format!("{peer}:12345").parse::<SocketAddr>().unwrap(),
            ));
        }
        self.router.clone().oneshot(req).await.unwrap()
    }
    async fn succeed(&self, call: Call, ip: &str) {
        let reply = self.observe(&call.request.token, ip).await;
        assert_eq!(reply.status(), StatusCode::NO_CONTENT);
        assert_eq!(reply.headers()["x-corp-probe"], call.request.token.as_str());
        assert_eq!(reply.headers()["cache-control"], "no-store");
        assert_eq!(reply.headers()["referrer-policy"], "no-referrer");
        assert!(reply.headers().contains_key("content-security-policy"));
        assert!(to_bytes(reply.into_body(), 1024).await.unwrap().is_empty());
        call.done.send(Ok(())).unwrap();
    }
    async fn proof(&self, ip: &str) {
        let ticket = self.queue().await;
        self.succeed(self.next().await, ip).await;
        assert_eq!(ticket.wait().await, Ok(()));
    }
    async fn op(&self, route: Option<(&str, &str)>) -> (StatusCode, String) {
        let auth = format!("Basic {}", STANDARD.encode("operator:synthetic-password"));
        let page = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/corp")
                    .header("host", OP_HOST)
                    .header("authorization", &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = page.status();
        let body = String::from_utf8(
            to_bytes(page.into_body(), 1_048_576)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        let Some((route, fields)) = route else {
            return (status, body);
        };
        assert_eq!(status, StatusCode::OK);
        let csrf = body
            .split_once("name=\"csrf\" value=\"")
            .unwrap()
            .1
            .split('"')
            .next()
            .unwrap();
        let response = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri(format!("/admin/corp{route}"))
                    .header("host", OP_HOST)
                    .header("authorization", auth)
                    .header("origin", OP_ORIGIN)
                    .header("content-type", "application/x-www-form-urlencoded")
                    .body(Body::from(format!("{fields}&csrf={csrf}")))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body = String::from_utf8(
            to_bytes(response.into_body(), 1_048_576)
                .await
                .unwrap()
                .to_vec(),
        )
        .unwrap();
        (status, body)
    }
}

#[tokio::test]
async fn observer_rejects_wrong_replayed_and_malformed_credentials_without_consuming_real_token() {
    let f = Fixture::new(false).await;
    let ticket = f.queue().await;
    let call = f.next().await;
    for token in ["forged", "", &format!("{}=", call.request.token.as_str())] {
        assert_eq!(
            f.observe(token, "198.51.100.20").await.status(),
            StatusCode::UNAUTHORIZED
        );
    }
    assert_eq!(
        f.observe(&call.request.token, "198.51.100.20")
            .await
            .status(),
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        f.observe(&call.request.token, "198.51.100.21")
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    call.done.send(Ok(())).unwrap();
    assert_eq!(ticket.wait().await, Ok(()));
    assert_eq!(
        f.state.inv.corp_verified_egress().await.unwrap()[0]
            .ip
            .to_string(),
        "198.51.100.20"
    );
}

#[tokio::test]
async fn runner_success_without_callback_and_partial_failure_never_persist() {
    let f = Fixture::new(false).await;
    let ticket = f.queue().await;
    f.next().await.done.send(Ok(())).unwrap();
    assert_eq!(ticket.wait().await, Err(ProbeError::Failed));
    assert!(f.state.inv.corp_verified_egress().await.unwrap().is_empty());
    let f = Fixture::new(true).await;
    let ticket = f.queue().await;
    f.succeed(f.next().await, "198.51.100.20").await;
    f.next().await.done.send(Err(ProbeError::Failed)).unwrap();
    assert_eq!(ticket.wait().await, Err(ProbeError::Failed));
    assert!(f.state.inv.corp_verified_egress().await.unwrap().is_empty());
}

impl Fixture {
    async fn export_operator_page(&self, name: &str) {
        let Ok(output) = std::env::var("CORP_OPERATOR_UI_OUTPUT_DIR") else {
            return;
        };
        let output = std::path::PathBuf::from(output);
        std::fs::create_dir_all(output.join("assets")).unwrap();
        let auth = format!("Basic {}", STANDARD.encode("operator:synthetic-password"));
        let response = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/corp")
                    .header("host", OP_HOST)
                    .header("authorization", &auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut headers = serde_json::Map::new();
        for name in [
            "cache-control",
            "content-type",
            "content-security-policy",
            "referrer-policy",
            "x-content-type-options",
            "x-frame-options",
            "x-robots-tag",
        ] {
            headers.insert(
                name.into(),
                response.headers()[name].to_str().unwrap().into(),
            );
        }
        let metadata =
            serde_json::json!({"status": response.status().as_u16(), "headers": headers});
        let body = to_bytes(response.into_body(), 1_048_576).await.unwrap();
        std::fs::write(output.join(format!("{name}.html")), body).unwrap();
        std::fs::write(
            output.join(format!("{name}.json")),
            serde_json::to_vec_pretty(&metadata).unwrap(),
        )
        .unwrap();
        let css = self
            .router
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/admin/corp/assets/operator.css")
                    .header("host", OP_HOST)
                    .header("authorization", auth)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(css.status(), StatusCode::OK);
        std::fs::write(
            output.join("assets/operator.css"),
            to_bytes(css.into_body(), 1_048_576).await.unwrap(),
        )
        .unwrap();
    }
}

#[tokio::test]
async fn export_synthetic_operator_egress_states_for_browser_verification() {
    let f = Fixture::new(false).await;
    f.proof("198.51.100.20").await;
    assert!(
        !f.state
            .inv
            .corp_record()
            .await
            .unwrap()
            .unwrap()
            .status
            .enabled
    );
    assert!(
        f.state
            .corp_egress
            .ready_to_enable(&f.state, f.version().await)
            .await
            .unwrap()
    );
    f.export_operator_page("egress-ready").await;
    let ticket = f.queue().await;
    let call = f.next().await;
    assert_eq!(
        f.state.corp_egress.attempt(&sid()).state,
        AttemptState::Running
    );
    f.export_operator_page("egress-running").await;
    call.done.send(Err(ProbeError::Failed)).unwrap();
    assert_eq!(ticket.wait().await, Err(ProbeError::Failed));
    assert!(
        f.state
            .corp_egress
            .ready_to_enable(&f.state, f.version().await)
            .await
            .unwrap()
    );
    f.export_operator_page("egress-failed").await;
    assert_eq!(
        f.op(Some((
            "/enabled",
            &format!(
                "expected_config_version={}&enabled=true&confirm=true",
                f.version().await
            )
        )))
        .await
        .0,
        StatusCode::SEE_OTHER
    );
    assert!(
        f.state
            .inv
            .corp_record()
            .await
            .unwrap()
            .unwrap()
            .status
            .enabled
    );
    f.export_operator_page("egress-enabled").await;
}
