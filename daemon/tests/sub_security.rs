#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::{TuicV5, VlessReality};

const SECRET_FP: &str = "sha256:DEADBEEFCAFEBABE0123456789ABCDEF";

#[derive(Clone)]
struct AppState {
    inv: SqliteInventory,
    registry: Arc<Registry>,
}

impl std::fmt::Debug for AppState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AppState").finish_non_exhaustive()
    }
}

fn router(state: AppState) -> axum::Router {
    use axum::extract::{Path, State};
    use axum::http::StatusCode as Sc;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use vpnctl_core::RenderCtx;

    async fn health() -> impl IntoResponse {
        let body = json!({"status":"ok","version":env!("CARGO_PKG_VERSION")}).to_string();
        (Sc::OK, [("content-type", "application/json")], body)
    }
    fn plain(c: Sc, m: &'static str) -> axum::response::Response {
        (c, [("content-type", "text/plain; charset=utf-8")], m).into_response()
    }
    async fn sub(State(s): State<AppState>, Path(token): Path<String>) -> axum::response::Response {
        let user = match s.inv.find_user_by_sub_token(&token).await {
            Ok(Some(u)) => u,
            Ok(None) => return plain(Sc::NOT_FOUND, "not found\n"),
            Err(_) => return plain(Sc::INTERNAL_SERVER_ERROR, "internal error\n"),
        };
        let servers = match s.inv.servers_for_user(&user.id).await {
            Ok(v) => v,
            Err(_) => return plain(Sc::INTERNAL_SERVER_ERROR, "internal error\n"),
        };
        let (mut srv_outs, mut tags): (Vec<Value>, Vec<String>) = (vec![], vec![]);
        for srv in &servers {
            let Ok(secrets) = s.inv.list_server_secrets(&srv.id).await else {
                continue;
            };
            let ctx = RenderCtx::new(srv, &secrets);
            for pid in &srv.enabled_protocols {
                let Some(p) = s.registry.protocol(pid) else {
                    continue;
                };
                let Ok(mut v) = p.client_config(&ctx, &user) else {
                    continue;
                };
                let tag = format!("{}-{}", srv.id.0, pid.0);
                if let Some(o) = v.as_object_mut() {
                    o.insert("tag".into(), Value::String(tag.clone()));
                }
                srv_outs.push(v);
                tags.push(tag);
            }
        }
        let mut outs: Vec<Value> = vec![];
        if !tags.is_empty() {
            outs.push(json!({"type":"selector","tag":"proxy",
                "outbounds": tags, "default": tags.first().cloned()}));
        }
        outs.extend(srv_outs);
        outs.push(json!({"type":"direct","tag":"direct"}));
        outs.push(json!({"type":"block","tag":"block"}));
        let body = json!({"log": {"level":"info"}, "outbounds": outs,
            "route": {"final": if tags.is_empty() {"direct"} else {"proxy"},
                "auto_detect_interface": true}});
        (
            Sc::OK,
            [("content-type", "application/json")],
            body.to_string(),
        )
            .into_response()
    }
    axum::Router::new()
        .route("/api/v1/health", get(health))
        .route("/sub/{token}", get(sub))
        .with_state(state)
}

fn mk_server(id: &str, addr: &str, fp: Option<&str>, protos: &[&str]) -> Server {
    Server {
        id: ServerId(id.into()),
        address: addr.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: protos.iter().map(|p| ProtocolId((*p).into())).collect(),
        trusted_host_fingerprint: fp.map(String::from),
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}
fn mk_user(id: &str, uuid: &str, pw: Option<&str>) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: pw.map(String::from),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}
async fn open_inv(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap()
}
fn full_registry() -> Arc<Registry> {
    let mut r = Registry::new();
    r.register_kernel(Box::new(SingBox::new())).unwrap();
    r.register_protocol(Box::new(VlessReality::new())).unwrap();
    r.register_protocol(Box::new(TuicV5::new())).unwrap();
    Arc::new(r)
}
async fn token_for(inv: &SqliteInventory, id: &UserId) -> String {
    inv.get_user(id).await.unwrap().unwrap().sub_token.unwrap()
}

async fn seed_full(dir: &TempDir) -> (SqliteInventory, Arc<Registry>, String) {
    let inv = open_inv(dir).await;
    let srv = mk_server(
        "srv",
        "10.0.0.1",
        Some(SECRET_FP),
        &["vless+reality", "tuic-v5"],
    );
    inv.add_server(&srv).await.unwrap();
    inv.set_server_secret(&srv.id, "vless.public_key", "PUB_TEST")
        .await
        .unwrap();
    inv.set_server_secret(&srv.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    inv.set_server_secret(&srv.id, "vless.private_key", "PRIV_REALITY_SECRET")
        .await
        .unwrap();
    let user = mk_user("alice", "uuid-alice-2026", Some("tuic-pw-alice"));
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &srv.id).await.unwrap();
    let token = token_for(&inv, &user.id).await;
    (inv, full_registry(), token)
}

fn body_string(b: &[u8]) -> String {
    b.iter().copied().map(char::from).collect()
}

async fn get(app: axum::Router, uri: &str) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
    let resp = app
        .oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
        .await
        .unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let body = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    (status, headers, body)
}

async fn full_app() -> (axum::Router, String, TempDir) {
    let dir = TempDir::new().unwrap();
    let (inv, registry, token) = seed_full(&dir).await;
    (router(AppState { inv, registry }), token, dir)
}

#[tokio::test]
async fn t3_response_does_not_leak_sub_token() {
    let (app, token, _d) = full_app().await;
    let (status, _h, body) = get(app, &format!("/sub/{token}")).await;
    assert_eq!(status, StatusCode::OK);
    assert!(
        !body_string(&body).contains(&token),
        "rendered config MUST NOT contain the user's sub_token"
    );
}

#[tokio::test]
async fn t4_response_does_not_leak_reality_private_key() {
    let (app, token, _d) = full_app().await;
    let (status, _h, body) = get(app, &format!("/sub/{token}")).await;
    assert_eq!(status, StatusCode::OK);
    let raw = body_string(&body);
    assert!(
        !raw.contains("private_key"),
        "client config MUST NOT mention 'private_key' (REALITY privkey is server-side)"
    );
    assert!(
        !raw.contains("PRIV_REALITY_SECRET"),
        "REALITY private_key value leaked into client config"
    );
}
