#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::{Duration, Utc};
use tempfile::TempDir;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::{
    SqliteInventory, SuflyorP100ClaimNotices, SuflyorP100CreateNotices, SuflyorP100Decision,
    SuflyorP100DecisionNotices, SuflyorP100OutboxDraft, SuflyorP100RequestState,
};

fn no_create_notices() -> SuflyorP100CreateNotices<'static> {
    SuflyorP100CreateNotices { expired_text: None }
}

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .expect("open")
}

async fn add_user(inv: &SqliteInventory, id: &str) {
    inv.add_user(&User {
        id: UserId(id.to_owned()),
        uuid: format!("synthetic-uuid-{id}"),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: Some(format!("synthetic-sub-{id}")),
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .expect("add user");
}

fn draft<'a>(chat_id: i64, kind: &'a str, payload: &'a str) -> SuflyorP100OutboxDraft<'a> {
    SuflyorP100OutboxDraft {
        chat_id,
        kind,
        payload,
    }
}

#[tokio::test]
async fn owner_decision_after_expiry_denies_instead_of_approving() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let now = Utc::now();
    inv.suflyor_p100_create_request(
        "alice",
        "request-1",
        "start-token-0001",
        now,
        now + Duration::days(7),
        no_create_notices(),
    )
    .await
    .unwrap();
    inv.suflyor_p100_claim(
        10,
        "start-token-0001",
        100,
        100,
        now,
        SuflyorP100ClaimNotices {
            claimed: &[],
            expired: &[],
            claimed_by_other: &[],
        },
    )
    .await
    .unwrap();
    let expired_payload = r#"{"chat_id":100,"text":"expired"}"#;
    let expired = [draft(100, "subscriber_expired", expired_payload)];
    let outcome = inv
        .suflyor_p100_decide(
            20,
            "request-1",
            true,
            1,
            now + Duration::days(8),
            SuflyorP100DecisionNotices {
                decided: &[],
                expired: &expired,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        SuflyorP100Decision::Expired { ref request }
            if request.state == SuflyorP100RequestState::Denied
                && request.decided_by.is_none()
    ));
    let request = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(request.state, SuflyorP100RequestState::Denied);
    assert_eq!(request.decided_by, None);
    assert!(request.expired_at.is_some());
    assert_eq!(inv.suflyor_p100_outbox("request-1").await.unwrap().len(), 1);
    assert!(inv.suflyor_p100_update_processed(20).await.unwrap());
}
