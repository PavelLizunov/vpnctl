use std::sync::Arc;

use tempfile::TempDir;

use vpnctl_inventory::SqliteInventory;
use vpnctl_protocols::TuicV5;
use vpnctld::AppState;

use crate::fixtures;

pub(crate) async fn seed(dir: &TempDir) -> (AppState, String) {
    let (_, state, token) = seed_with_limiter(dir, Arc::default()).await;
    (state, token)
}

pub(crate) async fn seed_with_limiter(
    dir: &TempDir,
    limiter: Arc<vpnctld::rate_limit::RateLimiter>,
) -> (SqliteInventory, AppState, String) {
    seed_with_protocols(dir, limiter, &["vless+reality", "tuic-v5"]).await
}

pub(crate) async fn seed_with_protocols(
    dir: &TempDir,
    limiter: Arc<vpnctld::rate_limit::RateLimiter>,
    protocols: &[&str],
) -> (SqliteInventory, AppState, String) {
    let inv = crate::inventory::open(dir).await;
    let mut reg = fixtures::reality_registry();
    reg.register_protocol(Box::new(TuicV5::new())).unwrap();

    let server = fixtures::server("srv", "10.0.0.1", &["sing-box"], protocols);
    inv.add_server(&server).await.unwrap();
    inv.set_server_secret(&server.id, "vless.public_key", "PUB_TEST")
        .await
        .unwrap();
    inv.set_server_secret(&server.id, "vless.short_id", "12345678")
        .await
        .unwrap();
    let user = fixtures::user("alice", "uuid-alice", Some("pw-alice"));
    inv.add_user(&user).await.unwrap();
    inv.grant(&user.id, &server.id).await.unwrap();
    let token = fixtures::subscription_token(&inv, &user.id).await;

    let inv_clone = inv.clone();
    let (state, _writer) = vpnctld::make_app_state_with_rate_limiter(inv, Arc::new(reg), limiter);
    (inv_clone, state, token)
}
