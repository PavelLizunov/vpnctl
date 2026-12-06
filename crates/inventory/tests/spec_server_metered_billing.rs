#![allow(clippy::unwrap_used)]

use std::mem::discriminant;

use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::{
    BillingCycle, CurrencyRate, CurrencySettingsInput, MeteredBillingCadence, ServerBillingInput,
    ServerMeteredBilling, ServerMeteredBillingInput, ServerPaymentInput, SqliteInventory,
};

const METERED_SET: &str = "server.billing.metered.set";
const BILLING_CLEAR: &str = "server.billing.clear";

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap()
}

async fn connect(dir: &TempDir) -> SqliteConnection {
    SqliteConnection::connect_with(
        &SqliteConnectOptions::new()
            .filename(dir.path().join("inv.db"))
            .foreign_keys(true),
    )
    .await
    .unwrap()
}

fn server() -> Server {
    Server {
        id: ServerId("metered-test".into()),
        address: "metered-test.example.com".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn fixture() -> (TempDir, SqliteInventory, ServerId) {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = server();
    inv.add_server(&server).await.unwrap();
    (dir, inv, server.id)
}

fn hourly() -> ServerMeteredBillingInput {
    ServerMeteredBillingInput {
        currency: "EUR".into(),
        monthly_estimate_micros: 8_123_457,
        hourly_rate_micros: Some(1),
        cadence: MeteredBillingCadence::Hourly,
    }
}

fn ten_minutes() -> ServerMeteredBillingInput {
    ServerMeteredBillingInput {
        currency: "USD".into(),
        monthly_estimate_micros: 5_765_431,
        hourly_rate_micros: None,
        cadence: MeteredBillingCadence::TenMinutes,
    }
}

fn fixed_term() -> ServerBillingInput {
    ServerBillingInput {
        due_date: "2020-01-01".into(),
        billing_cycle: BillingCycle::Monthly,
        amount_cents: 950,
        currency: "EUR".into(),
        auto_renew: true,
        billing_url: None,
        notes: Some("existing fixed-term agreement".into()),
        initial_payments_count: Some(2),
    }
}

fn assert_metered(
    record: &ServerMeteredBilling,
    sid: &ServerId,
    input: &ServerMeteredBillingInput,
) {
    assert_eq!(&record.server_id, sid);
    assert_eq!(record.currency, input.currency);
    assert_eq!(
        record.monthly_estimate_micros,
        input.monthly_estimate_micros
    );
    assert_eq!(record.hourly_rate_micros, input.hourly_rate_micros);
    assert_eq!(
        discriminant(&record.cadence),
        discriminant(&input.cadence),
        "billing cadence must round-trip"
    );
}

async fn audit_actions(inv: &SqliteInventory) -> Vec<String> {
    let mut actions: Vec<_> = inv
        .recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .map(|row| row.action)
        .collect();
    actions.sort_unstable();
    actions
}

#[tokio::test]
async fn both_cadences_preserve_exact_amounts_across_reopen() {
    for input in [hourly(), ten_minutes()] {
        let (dir, inv, sid) = fixture().await;
        assert!(
            inv.get_server_metered_billing(&sid)
                .await
                .unwrap()
                .is_none()
        );

        let saved = inv.set_server_metered_billing(&sid, &input).await.unwrap();
        assert_metered(&saved, &sid, &input);
        drop(inv);

        let reopened = open(&dir).await;
        let loaded = reopened
            .get_server_metered_billing(&sid)
            .await
            .unwrap()
            .unwrap();
        assert_metered(&loaded, &sid, &input);
    }
}

#[tokio::test]
async fn only_changed_metered_saves_add_an_audit_entry() {
    let (_dir, inv, sid) = fixture().await;
    let first = hourly();
    let changed = ten_minutes();
    let baseline = audit_actions(&inv).await;

    for (index, input) in [&first, &changed].into_iter().enumerate() {
        let saved = inv.set_server_metered_billing(&sid, input).await.unwrap();
        assert_metered(&saved, &sid, input);
        let mut expected = vec![METERED_SET.to_owned(); index + 1];
        expected.extend(baseline.iter().cloned());
        expected.sort_unstable();
        assert_eq!(audit_actions(&inv).await, expected);

        let repeated = inv.set_server_metered_billing(&sid, input).await.unwrap();
        assert_metered(&repeated, &sid, input);
        assert_eq!(audit_actions(&inv).await, expected);

        let loaded = inv.get_server_metered_billing(&sid).await.unwrap().unwrap();
        assert_metered(&loaded, &sid, input);
    }
}

#[tokio::test]
async fn audit_failure_rolls_back_metered_creates_and_updates() {
    for has_existing_record in [false, true] {
        let (dir, inv, sid) = fixture().await;
        let original = hourly();
        if has_existing_record {
            inv.set_server_metered_billing(&sid, &original)
                .await
                .unwrap();
        }
        let baseline = audit_actions(&inv).await;

        let mut conn = connect(&dir).await;
        sqlx::query(
            "CREATE TRIGGER reject_metered_audit BEFORE INSERT ON audit_log
             WHEN NEW.action = 'server.billing.metered.set'
             BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
        )
        .execute(&mut conn)
        .await
        .unwrap();

        assert!(
            inv.set_server_metered_billing(&sid, &ten_minutes())
                .await
                .is_err(),
            "an audit failure must fail the save"
        );
        let loaded = inv.get_server_metered_billing(&sid).await.unwrap();
        if has_existing_record {
            assert_metered(&loaded.unwrap(), &sid, &original);
            let repeated = inv
                .set_server_metered_billing(&sid, &original)
                .await
                .unwrap();
            assert_metered(&repeated, &sid, &original);
        } else {
            assert!(loaded.is_none());
        }
        assert_eq!(audit_actions(&inv).await, baseline);
    }
}

#[tokio::test]
async fn missing_server_cannot_acquire_metered_billing() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let sid = server().id;
    let baseline = audit_actions(&inv).await;

    assert!(
        inv.set_server_metered_billing(&sid, &hourly())
            .await
            .is_err()
    );
    assert!(
        inv.get_server_metered_billing(&sid)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(audit_actions(&inv).await, baseline);
}

#[tokio::test]
async fn invalid_amounts_and_currencies_leave_the_existing_record_intact() {
    let (_dir, inv, sid) = fixture().await;
    let original = hourly();
    inv.set_server_metered_billing(&sid, &original)
        .await
        .unwrap();
    let baseline = audit_actions(&inv).await;

    for (label, input) in [
        (
            "zero monthly estimate",
            ServerMeteredBillingInput {
                monthly_estimate_micros: 0,
                ..hourly()
            },
        ),
        (
            "negative monthly estimate",
            ServerMeteredBillingInput {
                monthly_estimate_micros: -1,
                ..ten_minutes()
            },
        ),
        (
            "missing hourly rate",
            ServerMeteredBillingInput {
                hourly_rate_micros: None,
                ..hourly()
            },
        ),
        (
            "zero hourly rate",
            ServerMeteredBillingInput {
                hourly_rate_micros: Some(0),
                ..hourly()
            },
        ),
        (
            "negative hourly rate",
            ServerMeteredBillingInput {
                hourly_rate_micros: Some(-1),
                ..hourly()
            },
        ),
        (
            "hourly rate on ten-minute cadence",
            ServerMeteredBillingInput {
                hourly_rate_micros: Some(1),
                ..ten_minutes()
            },
        ),
    ]
    .into_iter()
    .chain(
        ["", "EU", "EURO", "eur", "EuR", "E1R", "EU ", "ÉR", "ÉUR"].map(|currency| {
            (
                currency,
                ServerMeteredBillingInput {
                    currency: currency.into(),
                    ..hourly()
                },
            )
        }),
    ) {
        assert!(
            inv.set_server_metered_billing(&sid, &input).await.is_err(),
            "invalid input was accepted: {label:?}"
        );
        let loaded = inv.get_server_metered_billing(&sid).await.unwrap().unwrap();
        assert_metered(&loaded, &sid, &original);
        assert_eq!(audit_actions(&inv).await, baseline);
    }
}

#[tokio::test]
async fn existing_fixed_term_billing_and_payments_survive_a_metered_save_attempt() {
    let (_dir, inv, sid) = fixture().await;
    let fixed = inv.set_server_billing(&sid, &fixed_term()).await.unwrap();
    let payments = inv.list_server_payments(&sid).await.unwrap();
    assert_eq!(payments.len(), 2);
    let baseline = audit_actions(&inv).await;

    assert!(
        inv.set_server_metered_billing(&sid, &hourly())
            .await
            .is_err()
    );
    assert!(
        inv.get_server_metered_billing(&sid)
            .await
            .unwrap()
            .is_none()
    );
    assert_eq!(inv.get_server_billing(&sid).await.unwrap(), Some(fixed));
    assert_eq!(inv.list_server_payments(&sid).await.unwrap(), payments);
    assert_eq!(audit_actions(&inv).await, baseline);
}

#[tokio::test]
async fn existing_metered_billing_rejects_fixed_term_setup_and_initial_payments() {
    let (_dir, inv, sid) = fixture().await;
    let input = ten_minutes();
    inv.set_server_metered_billing(&sid, &input).await.unwrap();
    let baseline = audit_actions(&inv).await;

    assert!(inv.set_server_billing(&sid, &fixed_term()).await.is_err());
    assert!(inv.get_server_billing(&sid).await.unwrap().is_none());
    assert!(inv.list_server_payments(&sid).await.unwrap().is_empty());
    let loaded = inv.get_server_metered_billing(&sid).await.unwrap().unwrap();
    assert_metered(&loaded, &sid, &input);
    assert_eq!(audit_actions(&inv).await, baseline);
}

#[tokio::test]
async fn concurrent_fixed_term_and_metered_setters_have_one_winner() {
    let (dir, inv, sid) = fixture().await;
    let other = open(&dir).await;
    let fixed_input = fixed_term();
    let metered_input = hourly();

    let (fixed, metered) = tokio::join!(
        inv.set_server_billing(&sid, &fixed_input),
        other.set_server_metered_billing(&sid, &metered_input),
    );
    assert_ne!(
        fixed.is_ok(),
        metered.is_ok(),
        "exactly one setter must win"
    );

    let stored_fixed = inv.get_server_billing(&sid).await.unwrap();
    let stored_metered = inv.get_server_metered_billing(&sid).await.unwrap();
    let payments = inv.list_server_payments(&sid).await.unwrap();
    match (fixed, metered) {
        (Ok(record), Err(_)) => {
            assert_eq!(stored_fixed, Some(record));
            assert!(stored_metered.is_none());
            assert_eq!(payments.len(), 2);
        }
        (Err(_), Ok(record)) => {
            assert!(stored_fixed.is_none());
            assert_metered(&record, &sid, &metered_input);
            assert_metered(&stored_metered.unwrap(), &sid, &metered_input);
            assert!(payments.is_empty());
        }
        _ => unreachable!("the setters must have exactly one winner"),
    }
}

#[tokio::test]
async fn renewal_and_payment_paths_leave_metered_billing_without_a_due_date_or_payments() {
    let (_dir, inv, sid) = fixture().await;
    let input = hourly();
    inv.set_server_metered_billing(&sid, &input).await.unwrap();

    let _ = inv.advance_server_billing_cycle(&sid).await;
    let _ = inv
        .advance_server_billing_cycle_guarded(&sid, "2020-01-01", true)
        .await;
    assert!(inv.advance_auto_renew_servers().await.unwrap().is_empty());
    let _ = inv
        .record_server_payment(
            &sid,
            &ServerPaymentInput {
                amount_minor: 950,
                currency: "EUR".into(),
                cycle: BillingCycle::Monthly,
                notes: None,
            },
        )
        .await;

    assert!(inv.get_server_billing(&sid).await.unwrap().is_none());
    assert!(inv.list_server_payments(&sid).await.unwrap().is_empty());
    let loaded = inv.get_server_metered_billing(&sid).await.unwrap().unwrap();
    assert_metered(&loaded, &sid, &input);
}

#[tokio::test]
async fn deleting_a_server_clears_metered_billing_even_through_sqlite() {
    for via_inventory in [true, false] {
        let (dir, inv, sid) = fixture().await;
        inv.set_server_metered_billing(&sid, &hourly())
            .await
            .unwrap();

        if via_inventory {
            inv.remove_server(&sid).await.unwrap();
        } else {
            let mut conn = connect(&dir).await;
            let deleted = sqlx::query("DELETE FROM servers WHERE id = ?")
                .bind(&sid.0)
                .execute(&mut conn)
                .await
                .unwrap();
            assert_eq!(deleted.rows_affected(), 1);
        }

        assert!(
            inv.get_server_metered_billing(&sid)
                .await
                .unwrap()
                .is_none()
        );
        inv.add_server(&server()).await.unwrap();
        assert!(
            inv.get_server_metered_billing(&sid)
                .await
                .unwrap()
                .is_none()
        );
    }
}

#[tokio::test]
async fn clear_allows_switching_in_both_directions_and_keeps_payments() {
    let (_dir, inv, sid) = fixture().await;
    let mut fixed = fixed_term();
    let metered = hourly();
    inv.set_server_billing(&sid, &fixed).await.unwrap();
    let payments = inv.list_server_payments(&sid).await.unwrap();
    assert_eq!(payments.len(), 2);
    fixed.initial_payments_count = None;

    for expected_metered in [false, true] {
        let mut expected_audit = audit_actions(&inv).await;
        assert!(
            !inv.clear_server_billing(&sid, !expected_metered)
                .await
                .unwrap()
        );
        assert_eq!(audit_actions(&inv).await, expected_audit);

        assert!(
            inv.clear_server_billing(&sid, expected_metered)
                .await
                .unwrap()
        );
        assert!(inv.get_server_billing(&sid).await.unwrap().is_none());
        assert!(
            inv.get_server_metered_billing(&sid)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(inv.list_server_payments(&sid).await.unwrap(), payments);

        expected_audit.push(BILLING_CLEAR.to_owned());
        expected_audit.sort_unstable();
        assert_eq!(audit_actions(&inv).await, expected_audit);
        assert!(
            !inv.clear_server_billing(&sid, expected_metered)
                .await
                .unwrap()
        );
        assert_eq!(audit_actions(&inv).await, expected_audit);

        if expected_metered {
            let saved = inv.set_server_billing(&sid, &fixed).await.unwrap();
            assert_eq!(inv.get_server_billing(&sid).await.unwrap(), Some(saved));
        } else {
            inv.set_server_metered_billing(&sid, &metered)
                .await
                .unwrap();
            let loaded = inv.get_server_metered_billing(&sid).await.unwrap().unwrap();
            assert_metered(&loaded, &sid, &metered);
        }
        assert_eq!(inv.list_server_payments(&sid).await.unwrap(), payments);
    }

    let clear_targets: Vec<_> = inv
        .recent_audit(100)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.action == BILLING_CLEAR)
        .map(|row| row.target)
        .collect();
    assert_eq!(clear_targets, vec![Some(sid.0); 2]);
}

#[tokio::test]
async fn clearing_billing_for_a_missing_server_is_a_noop() {
    let (_dir, inv, _sid) = fixture().await;
    let missing = ServerId("missing-server".into());
    let baseline = audit_actions(&inv).await;

    for expected_metered in [false, true] {
        assert!(
            !inv.clear_server_billing(&missing, expected_metered)
                .await
                .unwrap()
        );
    }
    assert_eq!(audit_actions(&inv).await, baseline);
}

#[tokio::test]
async fn audit_failure_rolls_back_billing_clear_in_both_modes() {
    for expected_metered in [false, true] {
        let (dir, inv, sid) = fixture().await;
        let metered = hourly();
        if expected_metered {
            inv.set_server_metered_billing(&sid, &metered)
                .await
                .unwrap();
        } else {
            inv.set_server_billing(&sid, &fixed_term()).await.unwrap();
        }
        let fixed = inv.get_server_billing(&sid).await.unwrap();
        let payments = inv.list_server_payments(&sid).await.unwrap();
        let baseline = audit_actions(&inv).await;

        let mut conn = connect(&dir).await;
        sqlx::query(
            "CREATE TRIGGER reject_clear_audit BEFORE INSERT ON audit_log
             WHEN NEW.action = 'server.billing.clear'
             BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END",
        )
        .execute(&mut conn)
        .await
        .unwrap();

        assert!(
            inv.clear_server_billing(&sid, expected_metered)
                .await
                .is_err()
        );
        assert_eq!(inv.get_server_billing(&sid).await.unwrap(), fixed);
        let loaded = inv.get_server_metered_billing(&sid).await.unwrap();
        if expected_metered {
            assert_metered(&loaded.unwrap(), &sid, &metered);
        } else {
            assert!(loaded.is_none());
        }
        assert_eq!(inv.list_server_payments(&sid).await.unwrap(), payments);
        assert_eq!(audit_actions(&inv).await, baseline);
    }
}

#[tokio::test]
async fn fleet_lists_exact_estimates_and_rounds_each_one_before_conversion_and_sum() {
    for (currency, rate) in [("EUR", 1), ("USD", 3)] {
        let dir = TempDir::new().unwrap();
        let inv = open(&dir).await;
        inv.set_currency_settings(&CurrencySettingsInput {
            display_currency: Some("EUR".into()),
            default_markup_bps: Some(10_000),
            markup_overrides: None,
            rate_overrides: None,
            auto_refresh: None,
        })
        .await
        .unwrap();
        if currency == "USD" {
            inv.upsert_currency_rate(&CurrencyRate {
                base_currency: "USD".into(),
                target_currency: "EUR".into(),
                rate_micros: 3_000_000,
                source: "test".into(),
                fetched_at: "2026-10-25T00:00:00Z".into(),
            })
            .await
            .unwrap();
        }

        // The first two estimates total 14,999 micros but contribute a cent each.
        for (id, micros, subtotal_cents) in [
            ("half-cent", 5_000, 1),
            ("near-cent", 9_999, 2),
            ("below-half-cent", 4_999, 2),
        ] {
            let server = Server {
                id: ServerId(id.into()),
                address: format!("{id}.example.com"),
                ..server()
            };
            inv.add_server(&server).await.unwrap();
            let input = ServerMeteredBillingInput {
                currency: currency.into(),
                monthly_estimate_micros: micros,
                ..ten_minutes()
            };
            inv.set_server_metered_billing(&server.id, &input)
                .await
                .unwrap();

            let fleet = inv.list_fleet_billing().await.unwrap();
            let item = fleet
                .iter()
                .find(|item| item.server_id == server.id)
                .unwrap();
            assert!(item.billing.is_none());
            assert_metered(item.metered_billing.as_ref().unwrap(), &server.id, &input);

            let summary = inv.get_fleet_billing_summary().await.unwrap();
            assert_eq!(
                summary.monthly_burn_minor,
                subtotal_cents * rate,
                "{id} in {currency}"
            );
        }
    }
}
