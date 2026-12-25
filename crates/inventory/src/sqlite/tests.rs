#![allow(clippy::unwrap_used, clippy::expect_used)]

mod wg_addressing;

use super::*;
use serde_json::json;
use tempfile::tempdir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};

async fn fresh() -> SqliteInventory {
    let dir = Box::leak(Box::new(tempdir().expect("tempdir")));
    let path = dir.path().join("inv.db");
    SqliteInventory::open(&path).await.expect("open inventory")
}

fn sample_server(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: "1.2.3.4".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![
            ProtocolId("vless+reality".into()),
            ProtocolId("tuic-v5".into()),
        ],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn sample_user(id: &str) -> User {
    User {
        id: UserId(id.into()),
        uuid: format!("uuid-{id}"),
        tuic_password: Some(format!("pw-{id}")),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

#[tokio::test]
async fn billing_renew_rejects_concurrent_tariff_edits_with_same_due_date() {
    use sqlx::sqlite::SqlitePoolOptions;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};

    for edit in [
        "amount_cents = 2000",
        "billing_cycle = 'annual'",
        "currency = 'USD'",
        "auto_renew = 0",
        "billing_url = 'https://example.com/billing'",
        "notes = 'changed tariff'",
    ] {
        let mut inv = fresh().await;
        let server = sample_server("billing-race");
        inv.add_server(&server).await.unwrap();
        inv.set_server_billing(
            &server.id,
            &ServerBillingInput {
                due_date: "2026-10-01".into(),
                billing_cycle: BillingCycle::Monthly,
                amount_cents: 1000,
                currency: "EUR".into(),
                auto_renew: true,
                billing_url: None,
                notes: None,
                initial_payments_count: None,
            },
        )
        .await
        .unwrap();

        let checkouts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&checkouts);
        let options = (*inv.pool.connect_options()).clone();
        inv.pool = SqlitePoolOptions::new()
            .min_connections(1)
            .max_connections(1)
            .before_acquire(move |conn, _| {
                let checkout = counter.fetch_add(1, Ordering::SeqCst);
                Box::pin(async move {
                    // Checkout 4 starts the transaction after the billing and two currency reads.
                    if checkout == 3 {
                        sqlx::query(&format!(
                            "UPDATE server_billing SET {edit} WHERE server_id = 'billing-race'"
                        ))
                        .execute(&mut *conn)
                        .await?;
                    }
                    Ok(true)
                })
            })
            .connect_with(options)
            .await
            .unwrap();
        checkouts.store(0, Ordering::SeqCst);

        let renewed = inv
            .advance_server_billing_cycle_guarded(&server.id, "2026-10-01", false)
            .await
            .unwrap();
        assert!(renewed.is_none(), "stale tariff must be rejected: {edit}");
        assert!(
            inv.list_server_payments(&server.id)
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            inv.get_server_billing(&server.id)
                .await
                .unwrap()
                .unwrap()
                .due_date,
            "2026-10-01"
        );
        assert!(
            inv.recent_audit(100)
                .await
                .unwrap()
                .iter()
                .all(|a| !a.action.starts_with("server.billing.advance"))
        );
    }
}

#[tokio::test]
async fn migrations_apply_and_tables_exist() -> Result<()> {
    let inv = fresh().await;
    assert!(inv.list_servers().await?.is_empty());
    Ok(())
}

#[tokio::test]
async fn concurrent_registration_rejects_the_same_canonical_address() -> Result<()> {
    for (left_address, right_address) in [
        ("192.0.2.1", "192.0.2.1"),
        ("2001:0db8:0:0:0:0:0:1", "2001:db8::1"),
        ("LOCALHOST", "localhost"),
    ] {
        let inv = fresh().await;
        let mut left = sample_server("left");
        left.address = left_address.into();
        let mut right = sample_server("right");
        right.address = right_address.into();

        // Hold the writer so both registrations start before either can insert.
        let writer = inv.pool.begin_with("BEGIN IMMEDIATE").await?;
        let registrations = async {
            tokio::join!(
                inv.register_server(&left, "admin"),
                inv.register_server(&right, "cli"),
            )
        };
        tokio::pin!(registrations);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(100), &mut registrations)
                .await
                .is_err()
        );
        writer.commit().await?;
        let (left_result, right_result) = registrations.await;
        let results = [left_result, right_result];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        let error = results.into_iter().find_map(|result| result.err()).unwrap();
        assert!(matches!(error, SqliteInventoryError::AlreadyExists(_)));
        let servers = inv.list_servers().await?;
        assert_eq!(servers.len(), 1);
        assert_eq!(servers[0].kernels.len(), 1);
        assert_eq!(servers[0].enabled_protocols.len(), 2);
        assert_eq!(
            servers[0].address,
            if servers[0].id == left.id {
                left_address
            } else {
                right_address
            }
        );
        let audit = inv.recent_audit(10).await?;
        assert_eq!(
            audit.len(),
            1,
            "rejected registration must not write an audit"
        );
        assert_eq!(audit[0].action, "server.register");
        assert_eq!(audit[0].target.as_deref(), Some(servers[0].id.0.as_str()));
    }
    Ok(())
}

#[tokio::test]
async fn users_for_server_excludes_disabled_users() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("srv")).await?;
    inv.add_user(&sample_user("alice")).await?;
    inv.add_user(&sample_user("bob")).await?;
    inv.grant(&UserId("alice".into()), &ServerId("srv".into()))
        .await?;
    inv.grant(&UserId("bob".into()), &ServerId("srv".into()))
        .await?;
    let initial = inv.users_for_server(&ServerId("srv".into())).await?;
    assert_eq!(initial.len(), 2);
    assert!(!initial[0].disabled);
    assert!(!initial[1].disabled);

    assert!(inv.set_user_disabled(&UserId("alice".into()), true).await?);
    let users = inv.users_for_server(&ServerId("srv".into())).await?;
    assert_eq!(
        users.len(),
        1,
        "disabled user must be excluded from the node config slice"
    );
    assert_eq!(users[0].id.0, "bob");
    assert!(!users[0].disabled);

    assert!(
        inv.set_user_disabled(&UserId("alice".into()), false)
            .await?
    );
    let reenabled = inv.users_for_server(&ServerId("srv".into())).await?;
    assert_eq!(
        reenabled.len(),
        2,
        "re-enabled user must return to the node config slice"
    );
    assert!(!reenabled[0].disabled);
    assert!(!reenabled[1].disabled);
    Ok(())
}

#[tokio::test]
async fn users_for_server_protocol_applies_only_matching_grant_overrides() -> Result<()> {
    let inv = fresh().await;
    let dnstt = ProtocolId("dnstt".into());
    let tuic = ProtocolId("tuic-v5".into());
    let mut server = sample_server("srv");
    server.enabled_protocols.push(dnstt.clone());
    inv.add_server(&server).await?;
    let mut other = sample_server("other");
    other.address = "192.0.2.2".into();
    other.enabled_protocols.push(dnstt.clone());
    inv.add_server(&other).await?;

    for id in ["alice", "bob", "carol", "dan"] {
        inv.add_user(&sample_user(id)).await?;
        inv.grant(&UserId(id.into()), &server.id).await?;
    }
    inv.add_user(&sample_user("erin")).await?;
    inv.grant(&UserId("erin".into()), &other.id).await?;
    inv.grant(&UserId("alice".into()), &other.id).await?;
    inv.set_grant_protocol_override(&UserId("alice".into()), &other.id, &dnstt, true)
        .await?;

    let bob_uuid = "12345678-1234-1234-1234-123456789abc";
    inv.set_grant_client_uuid(&UserId("bob".into()), &server.id, bob_uuid)
        .await?;
    let carol = UserId("carol".into());
    inv.set_grant_protocol_override(&carol, &server.id, &dnstt, true)
        .await?;
    assert!(inv.set_user_disabled(&UserId("dan".into()), true).await?);

    let identities = |users: Vec<User>| {
        let mut identities: Vec<_> = users
            .into_iter()
            .map(|user| (user.id.0, user.uuid))
            .collect();
        identities.sort_unstable();
        identities
    };
    let baseline = identities(inv.users_for_server(&server.id).await?);
    assert_eq!(
        baseline,
        vec![
            ("alice".to_owned(), "uuid-alice".to_owned()),
            ("bob".to_owned(), bob_uuid.to_owned()),
            ("carol".to_owned(), "uuid-carol".to_owned()),
        ]
    );
    assert_eq!(
        identities(inv.users_for_server_protocol(&server.id, &dnstt).await?),
        vec![
            ("alice".to_owned(), "uuid-alice".to_owned()),
            ("bob".to_owned(), bob_uuid.to_owned()),
        ]
    );
    assert_eq!(
        identities(inv.users_for_server_protocol(&server.id, &tuic).await?),
        baseline
    );

    inv.set_grant_protocol_override(&carol, &server.id, &dnstt, false)
        .await?;
    assert_eq!(
        identities(inv.users_for_server_protocol(&server.id, &dnstt).await?),
        baseline
    );
    Ok(())
}

#[tokio::test]
async fn cascade_delete_user_removes_grants() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("srv")).await?;
    inv.add_user(&sample_user("alice")).await?;
    inv.grant(&UserId("alice".into()), &ServerId("srv".into()))
        .await?;
    inv.remove_user(&UserId("alice".into())).await?;
    let users = inv.users_for_server(&ServerId("srv".into())).await?;
    assert!(users.is_empty());
    Ok(())
}

#[tokio::test]
async fn known_user_uuids_keep_disabled_revoked_and_deleted_uuids() -> Result<()> {
    let inv = fresh().await;
    let srv = ServerId("srv".into());
    inv.add_server(&sample_server("srv")).await?;
    for id in ["alice", "bob", "carol"] {
        inv.add_user(&sample_user(id)).await?;
        inv.grant(&UserId(id.into()), &srv).await?;
    }
    let bob_override = "11111111-2222-4333-8444-555555555555";
    let carol_override = "66666666-7777-4888-9999-aaaaaaaaaaaa";
    inv.set_grant_client_uuid(&UserId("bob".into()), &srv, bob_override)
        .await?;
    inv.set_grant_client_uuid(&UserId("carol".into()), &srv, carol_override)
        .await?;

    let alice_old = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";
    inv.set_grant_client_uuid(&UserId("alice".into()), &srv, alice_old)
        .await?;
    inv.set_grant_client_uuid(
        &UserId("alice".into()),
        &srv,
        "12345678-1234-4234-8234-123456789abc",
    )
    .await?;
    inv.set_user_disabled(&UserId("alice".into()), true).await?;
    inv.revoke(&UserId("bob".into()), &srv).await?;
    inv.remove_user(&UserId("carol".into())).await?;

    let known = inv.known_user_uuids().await?;
    for uuid in [
        "uuid-alice",
        alice_old,
        "uuid-bob",
        bob_override,
        "uuid-carol",
        carol_override,
    ] {
        assert!(known.contains(uuid), "{uuid} must stay known: {known:?}");
    }
    assert!(!known.contains("never-seen"));
    Ok(())
}

#[tokio::test]
async fn grant_rejects_effective_uuid_collision() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("de")).await?;
    let shared = "f1c70219-0d27-4d9a-a145-0ffa00000e01";
    let mut aaa = sample_user("aaa");
    aaa.uuid = shared.into();
    inv.add_user(&aaa).await?;
    inv.add_user(&sample_user("bbb")).await?;

    inv.grant(&UserId("bbb".into()), &ServerId("de".into()))
        .await?;
    inv.set_grant_client_uuid(&UserId("bbb".into()), &ServerId("de".into()), shared)
        .await?;

    let err = inv
        .grant(&UserId("aaa".into()), &ServerId("de".into()))
        .await;
    assert!(
        matches!(err, Err(SqliteInventoryError::AlreadyExists(_))),
        "expected AlreadyExists collision, got {err:?}"
    );
    assert!(
        inv.client_uuid_for(&UserId("aaa".into()), &ServerId("de".into()))
            .await?
            .is_none(),
        "rejected grant must not create a grant row"
    );
    Ok(())
}

#[tokio::test]
async fn assert_no_uuid_collisions_catches_manual_edit() -> Result<()> {
    let inv = fresh().await;
    inv.add_server(&sample_server("de")).await?;
    inv.add_user(&sample_user("alice")).await?;
    inv.add_user(&sample_user("bob")).await?;
    inv.grant(&UserId("alice".into()), &ServerId("de".into()))
        .await?;
    inv.grant(&UserId("bob".into()), &ServerId("de".into()))
        .await?;
    inv.assert_no_uuid_collisions(&ServerId("de".into()))
        .await?;

    sqlx::query(
        "UPDATE grants SET client_uuid = 'uuid-alice' WHERE user_id='bob' AND server_id='de'",
    )
    .execute(&inv.pool)
    .await?;
    let err = inv.assert_no_uuid_collisions(&ServerId("de".into())).await;
    assert!(
        matches!(err, Err(SqliteInventoryError::Invalid(_))),
        "planted collision must fail the deploy assertion, got {err:?}"
    );

    sqlx::query("UPDATE users SET disabled = 1 WHERE id='bob'")
        .execute(&inv.pool)
        .await?;
    inv.assert_no_uuid_collisions(&ServerId("de".into()))
        .await?;
    Ok(())
}

#[tokio::test]
async fn deploy_input_revision_changes_with_render_inputs() -> Result<()> {
    let inv = fresh().await;
    let server = sample_server("s1");
    inv.add_server(&server).await?;
    let initial = inv.deploy_input_revision(&server.id).await?;
    assert_eq!(initial, inv.deploy_input_revision(&server.id).await?);

    inv.set_server_secret(&server.id, "vless.short_id", "deadbeef")
        .await?;
    let with_secret = inv.deploy_input_revision(&server.id).await?;
    assert_ne!(initial, with_secret);
    assert!(
        !inv.audit_deploy_if_revision(
            "admin",
            &server.id,
            &initial,
            &serde_json::json!({"test": true}),
        )
        .await?
    );
    assert!(
        inv.audit_deploy_if_revision(
            "admin",
            &server.id,
            &with_secret,
            &serde_json::json!({"test": true}),
        )
        .await?
    );

    let user = sample_user("u");
    inv.add_user(&user).await?;
    inv.grant(&user.id, &server.id).await?;
    assert_ne!(with_secret, inv.deploy_input_revision(&server.id).await?);
    Ok(())
}

#[tokio::test]
async fn revoke_rolls_back_both_delete_and_audit_on_failure() -> Result<()> {
    for trigger in [
        "CREATE TRIGGER fail_revoke_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'user.revoke'
         BEGIN SELECT RAISE(ABORT, 'audit unavailable'); END",
        "CREATE TRIGGER fail_revoke_delete BEFORE DELETE ON grants
         BEGIN SELECT RAISE(ABORT, 'delete unavailable'); END",
    ] {
        let inv = fresh().await;
        let user = sample_user("alice");
        let server = sample_server("srv");
        inv.add_user(&user).await?;
        inv.add_server(&server).await?;
        inv.grant(&user.id, &server.id).await?;
        sqlx::query(trigger).execute(&inv.pool).await?;

        assert!(
            inv.revoke_audited(&user.id, &server.id, "admin", "test")
                .await
                .is_err()
        );
        assert_eq!(inv.count_grants().await?, 1);
        assert!(inv.recent_audit(10).await?.is_empty());
    }
    Ok(())
}

#[tokio::test]
async fn subscription_render_inputs_match_individual_lookups() -> Result<()> {
    let inv = fresh().await;
    let user = sample_user("reader");
    let peer = sample_user("peer");
    inv.add_user(&user).await?;
    inv.add_user(&peer).await?;
    for id in ["a", "b", "c"] {
        let mut server = sample_server(id);
        server
            .enabled_protocols
            .push(ProtocolId("wireguard".into()));
        inv.add_server(&server).await?;
        inv.grant(&user.id, &server.id).await?;
        inv.grant(&peer.id, &server.id).await?;
        inv.set_server_secret(&server.id, "vless.public_key", id)
            .await?;
    }
    let a = ServerId("a".into());
    let b = ServerId("b".into());
    inv.set_grant_client_uuid(&user.id, &a, "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        .await?;
    inv.set_server_display_name(&a, Some("Custom label"))
        .await?;
    inv.set_server_udp_pair_enabled(&a, true).await?;
    inv.set_server_protocol_hidden(&a, &ProtocolId("tuic-v5".into()), true)
        .await?;
    inv.set_grant_protocol_override(&user.id, &b, &ProtocolId("tuic-v5".into()), true)
        .await?;
    inv.set_client_detour_via_as("test", &ServerId("c".into()), Some(&a))
        .await?;
    inv.set_server_auto_suppress(&b, true).await?;
    inv.set_server_suppressed(&b, true).await?;
    let inputs = inv.subscription_render_inputs(&user.id, true).await?;
    assert_eq!(
        inputs
            .iter()
            .map(|i| i.server.id.0.as_str())
            .collect::<Vec<_>>(),
        ["a", "b", "c"]
    );
    for input in inputs {
        let id = &input.server.id;
        assert_eq!(input.suppressed, inv.is_server_auto_suppressed(id).await?);
        assert_eq!(input.detour_via, inv.client_detour_via(id).await?);
        assert_eq!(input.display_name, inv.server_display_name(id).await?);
        assert_eq!(input.udp_pair, inv.is_server_udp_pair_enabled(id).await?);
        assert_eq!(
            Some(input.client_uuid),
            inv.client_uuid_for(&user.id, id).await?
        );
        assert_eq!(
            input.visible,
            inv.visible_protocols_for_subscription(&user.id, id).await?
        );
        assert_eq!(input.secrets, inv.list_server_secrets(id).await?);
        let expected = inv.users_for_server(id).await?;
        assert_eq!(
            serde_json::to_value(&input.peers)?,
            serde_json::to_value(expected)?
        );
    }
    assert!(
        inv.subscription_render_inputs(&user.id, false)
            .await?
            .iter()
            .all(|i| i.peers.is_empty())
    );
    assert!(
        inv.subscription_render_inputs(&UserId("absent".into()), true)
            .await?
            .is_empty()
    );
    sqlx::query("DROP TABLE server_secrets")
        .execute(inv.pool())
        .await?;
    assert!(
        inv.subscription_render_inputs(&user.id, false)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn telegram_delivery_claim_is_exclusive_and_success_without_message_id_is_final() {
    let inv = fresh().await;
    let id = inv
        .insert_alert("test.delivery", None, "warning", "test", None)
        .await
        .unwrap();
    let now = chrono::Utc::now();
    let audit_before: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(inv.pool())
        .await
        .unwrap();
    let (first, second) = tokio::join!(
        inv.claim_alert_telegram_delivery(id, now, false),
        inv.claim_alert_telegram_delivery(id, now, false),
    );
    let claims = [first.unwrap(), second.unwrap()];
    assert_eq!(claims.iter().filter(|claim| **claim == Some(1)).count(), 1);
    assert_eq!(claims.iter().filter(|claim| claim.is_none()).count(), 1);
    assert!(
        inv.claim_alert_telegram_delivery(id, now, true)
            .await
            .unwrap()
            .is_none()
    );
    inv.record_alert_telegram_delivery(id, None).await.unwrap();
    let state: (i64, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT telegram_attempts, telegram_delivered_at, telegram_next_attempt_at FROM admin_alerts WHERE id = ?1",
    ).bind(id).fetch_one(inv.pool()).await.unwrap();
    assert_eq!(state.0, 1);
    assert!(state.1.is_some());
    assert!(state.2.is_none());
    inv.record_alert_telegram_delivery(id, None).await.unwrap();
    inv.defer_alert_telegram_delivery(id, now).await.unwrap();
    assert!(
        inv.pending_alert_telegram_deliveries(now + chrono::Duration::hours(1))
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        inv.expire_alert_telegram_deliveries(now + chrono::Duration::hours(25))
            .await
            .unwrap(),
        0
    );
    let audit_after: (i64,) = sqlx::query_as("SELECT COUNT(*) FROM audit_log")
        .fetch_one(inv.pool())
        .await
        .unwrap();
    assert_eq!(audit_before, audit_after);
    assert!(
        inv.claim_alert_telegram_delivery(-1, now, false)
            .await
            .unwrap()
            .is_none()
    );
}
