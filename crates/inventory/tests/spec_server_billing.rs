#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::{BillingCycle, ServerBillingInput, SqliteInventory};

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open")
}

fn srv(id: &str, hoster: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: format!("{id}.example.com"),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: hoster.into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

#[tokio::test]
async fn advance_server_billing_cycle_guarded_prevents_duplicate_billing() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let s = srv("s_guarded", "hetzner");
    inv.add_server(&s).await.unwrap();

    let input = ServerBillingInput {
        due_date: "2026-05-01".into(),
        billing_cycle: BillingCycle::Monthly,
        amount_cents: 1000,
        currency: "EUR".into(),
        auto_renew: true,
        billing_url: None,
        notes: None,
        initial_payments_count: None,
    };
    inv.set_server_billing(&s.id, &input).await.unwrap();

    let first = inv
        .advance_server_billing_cycle_guarded(&s.id, "2026-05-01", true)
        .await
        .unwrap();
    assert!(first.is_some());
    assert_eq!(first.unwrap().due_date, "2026-06-01");

    let second = inv
        .advance_server_billing_cycle_guarded(&s.id, "2026-05-01", true)
        .await
        .unwrap();
    assert!(
        second.is_none(),
        "CAS mismatch must prevent duplicate advancement"
    );

    let payments = inv.list_server_payments(&s.id).await.unwrap();
    assert_eq!(
        payments.len(),
        1,
        "exactly one payment snapshot must be recorded"
    );

    let input_no_renew = ServerBillingInput {
        due_date: "2026-06-01".into(),
        billing_cycle: BillingCycle::Monthly,
        amount_cents: 1000,
        currency: "EUR".into(),
        auto_renew: false,
        billing_url: None,
        notes: None,
        initial_payments_count: None,
    };
    inv.set_server_billing(&s.id, &input_no_renew)
        .await
        .unwrap();

    let third = inv
        .advance_server_billing_cycle_guarded(&s.id, "2026-06-01", true)
        .await
        .unwrap();
    assert!(
        third.is_none(),
        "auto_renew = false must reject auto advancement"
    );
}

async fn record_eur_payment(inv: &SqliteInventory, sid: &ServerId, amount_minor: i64) {
    inv.record_server_payment(
        sid,
        &vpnctl_inventory::ServerPaymentInput {
            amount_minor,
            currency: "EUR".into(),
            cycle: BillingCycle::Monthly,
            notes: None,
        },
    )
    .await
    .unwrap();
}

fn assert_total_overflow<T>(
    result: Result<T, vpnctl_inventory::SqliteInventoryError>,
    expected: &str,
) {
    assert!(
        matches!(result, Err(vpnctl_inventory::SqliteInventoryError::Invalid(message)) if message == expected),
        "expected a bounded error for {expected}"
    );
}

#[tokio::test]
async fn server_payment_totals_accept_i64_max_and_reject_one_more_cent() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = srv("payments", "generic");
    inv.add_server(&server).await.unwrap();
    record_eur_payment(&inv, &server.id, i64::MAX - 1).await;
    record_eur_payment(&inv, &server.id, 1).await;
    assert_eq!(
        inv.server_spend_and_count(&server.id, "EUR").await.unwrap(),
        (i64::MAX, 2)
    );
    let summary = inv.get_fleet_billing_summary().await.unwrap();
    assert_eq!(summary.servers[0].total_spend_minor, i64::MAX);
    assert_eq!(summary.total_spend_minor, i64::MAX);

    record_eur_payment(&inv, &server.id, 1).await;
    let expected = "server payment total overflow";
    assert_total_overflow(
        inv.server_spend_and_count(&server.id, "EUR").await,
        expected,
    );
    assert_total_overflow(inv.server_total_spend(&server.id, "EUR").await, expected);
    // The fleet query computes this same subtotal with SQLite SUM.
    assert_total_overflow(inv.get_fleet_billing_summary().await, expected);
    assert_eq!(
        inv.server_spend_and_count(&server.id, "USD").await.unwrap(),
        (0, 3),
        "unmatched snapshots count as payments without contributing to spend"
    );
}
