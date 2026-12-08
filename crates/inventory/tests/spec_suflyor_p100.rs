#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use chrono::{Duration, Utc};
use tempfile::TempDir;
use vpnctl_core::{User, UserId};
use vpnctl_inventory::{
    SqliteInventory, SuflyorP100Claim, SuflyorP100ClaimNotices, SuflyorP100CreateNotices,
    SuflyorP100Decision, SuflyorP100DecisionNotices, SuflyorP100OutboxDraft,
    SuflyorP100RequestState,
};

fn no_create_notices() -> SuflyorP100CreateNotices<'static> {
    SuflyorP100CreateNotices { expired_text: None }
}

fn no_decision_notices() -> SuflyorP100DecisionNotices<'static> {
    SuflyorP100DecisionNotices {
        decided: &[],
        expired: &[],
    }
}

fn decision_notices<'a>(
    decided: &'a [SuflyorP100OutboxDraft<'a>],
) -> SuflyorP100DecisionNotices<'a> {
    SuflyorP100DecisionNotices {
        decided,
        expired: &[],
    }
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
async fn repeated_request_reuses_the_same_row_and_deep_link() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let now = Utc::now();
    let first = inv
        .suflyor_p100_create_request(
            "alice",
            "request-1",
            "start-token-0001",
            now,
            now + Duration::days(7),
            no_create_notices(),
        )
        .await
        .unwrap()
        .request;
    let second = inv
        .suflyor_p100_create_request(
            "alice",
            "request-2",
            "start-token-0002",
            now,
            now + Duration::days(7),
            no_create_notices(),
        )
        .await
        .unwrap()
        .request;
    assert_eq!(first.id, second.id);
    assert_eq!(first.start_token, second.start_token);
    assert_eq!(second.state, SuflyorP100RequestState::Pending);
    assert_eq!(
        inv.suflyor_p100_request_by_token("start-token-0001")
            .await
            .unwrap()
            .unwrap()
            .id,
        "request-1"
    );
    assert!(
        inv.suflyor_p100_request_by_token("start-token-0002")
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn one_chat_claims_a_link_and_a_second_chat_is_rejected() {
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

    let owner_payload = r#"{"chat_id":1,"text":"owner"}"#;
    let subscriber_payload = r#"{"chat_id":100,"text":"pending"}"#;
    let claimed = [
        draft(1, "owner_request", owner_payload),
        draft(100, "subscriber_pending", subscriber_payload),
    ];
    let outcome = inv
        .suflyor_p100_claim(
            10,
            "start-token-0001",
            100,
            100,
            now,
            SuflyorP100ClaimNotices {
                claimed: &claimed,
                expired: &[],
                claimed_by_other: &[],
            },
        )
        .await
        .unwrap();
    assert!(matches!(outcome, SuflyorP100Claim::Claimed { .. }));
    let request = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(request.telegram_chat_id, Some(100));
    assert_eq!(request.telegram_user_id, Some(100));
    assert_eq!(inv.suflyor_p100_outbox("request-1").await.unwrap().len(), 2);

    let duplicate = inv
        .suflyor_p100_claim(
            10,
            "start-token-0001",
            100,
            100,
            now,
            SuflyorP100ClaimNotices {
                claimed: &claimed,
                expired: &[],
                claimed_by_other: &[],
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        duplicate,
        SuflyorP100Claim::Duplicate {
            request_id: Some(ref id)
        } if id.as_str() == "request-1"
    ));
    assert_eq!(
        inv.suflyor_p100_outbox("request-1").await.unwrap().len(),
        2,
        "a retried update must not enqueue duplicate messages"
    );

    let other_payload = r#"{"chat_id":200,"text":"unavailable"}"#;
    let other = [draft(200, "subscriber_unavailable", other_payload)];
    let rejected = inv
        .suflyor_p100_claim(
            11,
            "start-token-0001",
            200,
            200,
            now,
            SuflyorP100ClaimNotices {
                claimed: &claimed,
                expired: &[],
                claimed_by_other: &other,
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        rejected,
        SuflyorP100Claim::ClaimedByOther { ref request_id } if request_id.as_str() == "request-1"
    ));
    let request = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(request.telegram_chat_id, Some(100));
    assert_eq!(
        inv.suflyor_p100_outbox("request-1").await.unwrap().len(),
        3,
        "the second chat gets one refusal but never rebinds the request"
    );
}

#[tokio::test]
async fn decision_is_final_and_retried_updates_do_not_change_it() {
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

    let decision_payload = r#"{"chat_id":100,"text":"approved"}"#;
    let decisions = [draft(100, "subscriber_decision", decision_payload)];
    let decided = inv
        .suflyor_p100_decide(20, "request-1", true, 1, now, decision_notices(&decisions))
        .await
        .unwrap();
    assert!(matches!(
        decided,
        SuflyorP100Decision::Updated { ref request }
            if request.state == SuflyorP100RequestState::Approved
    ));
    let duplicate = inv
        .suflyor_p100_decide(20, "request-1", false, 1, now, decision_notices(&decisions))
        .await
        .unwrap();
    assert!(matches!(
        duplicate,
        SuflyorP100Decision::Duplicate {
            request_id: Some(ref id)
        } if id.as_str() == "request-1"
    ));
    let final_attempt = inv
        .suflyor_p100_decide(21, "request-1", false, 1, now, decision_notices(&decisions))
        .await
        .unwrap();
    assert!(matches!(
        final_attempt,
        SuflyorP100Decision::AlreadyFinal { ref request }
            if request.state == SuflyorP100RequestState::Approved
    ));
    assert!(inv.suflyor_p100_update_processed(20).await.unwrap());
    assert!(!inv.suflyor_p100_update_processed(999).await.unwrap());
}

#[tokio::test]
async fn expired_link_denies_the_request_and_notifies_once() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let now = Utc::now();
    inv.suflyor_p100_create_request(
        "alice",
        "request-1",
        "start-token-0001",
        now - Duration::days(8),
        now - Duration::days(1),
        no_create_notices(),
    )
    .await
    .unwrap();
    let expired_payload = r#"{"chat_id":100,"text":"expired"}"#;
    let expired = [draft(100, "subscriber_expired", expired_payload)];
    let outcome = inv
        .suflyor_p100_claim(
            10,
            "start-token-0001",
            100,
            100,
            now,
            SuflyorP100ClaimNotices {
                claimed: &[],
                expired: &expired,
                claimed_by_other: &[],
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        outcome,
        SuflyorP100Claim::Expired { ref request_id } if request_id.as_str() == "request-1"
    ));
    let request = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(request.state, SuflyorP100RequestState::Denied);
    assert_eq!(request.telegram_chat_id, None);
    assert_eq!(inv.suflyor_p100_outbox("request-1").await.unwrap().len(), 1);
}

#[tokio::test]
async fn outbox_tracks_retry_and_delivery() {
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
    let payload = r#"{"chat_id":1,"text":"owner"}"#;
    let drafts = [draft(1, "owner_request", payload)];
    inv.suflyor_p100_claim(
        10,
        "start-token-0001",
        100,
        100,
        now,
        SuflyorP100ClaimNotices {
            claimed: &drafts,
            expired: &[],
            claimed_by_other: &[],
        },
    )
    .await
    .unwrap();
    let item = inv
        .suflyor_p100_pending_outbox("request-1")
        .await
        .unwrap()
        .pop()
        .unwrap();
    inv.suflyor_p100_mark_outbox_failed(item.id, now, "synthetic failure")
        .await
        .unwrap();
    let failed = inv
        .suflyor_p100_pending_outbox("request-1")
        .await
        .unwrap()
        .pop()
        .unwrap();
    assert_eq!(failed.attempts, 1);
    assert_eq!(failed.last_error.as_deref(), Some("synthetic failure"));
    inv.suflyor_p100_mark_outbox_sent(failed.id, now)
        .await
        .unwrap();
    assert!(
        inv.suflyor_p100_pending_outbox("request-1")
            .await
            .unwrap()
            .is_empty()
    );
    let sent = inv.suflyor_p100_outbox("request-1").await.unwrap();
    assert_eq!(sent.len(), 1);
    assert!(sent[0].sent_at.is_some());
    assert_eq!(sent[0].attempts, 2);
}

#[tokio::test]
async fn a_finished_cycle_does_not_block_the_next_request_and_old_actions_stay_old() {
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
    inv.suflyor_p100_decide(20, "request-1", true, 1, now, no_decision_notices())
        .await
        .unwrap();

    let next = inv
        .suflyor_p100_create_request(
            "alice",
            "request-2",
            "start-token-0002",
            now + Duration::seconds(1),
            now + Duration::days(8),
            no_create_notices(),
        )
        .await
        .unwrap()
        .request;
    assert_eq!(next.id, "request-2");
    assert_eq!(next.start_token, "start-token-0002");
    assert_eq!(next.state, SuflyorP100RequestState::Pending);
    let latest = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(latest.id, "request-2", "status follows the latest cycle");
    let history = inv.suflyor_p100_request_history("alice").await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[0].id, "request-2");
    assert_eq!(history[1].id, "request-1");
    assert_eq!(history[1].state, SuflyorP100RequestState::Approved);

    let old_callback = inv
        .suflyor_p100_decide(
            30,
            "request-1",
            false,
            1,
            now + Duration::seconds(2),
            no_decision_notices(),
        )
        .await
        .unwrap();
    assert!(matches!(
        old_callback,
        SuflyorP100Decision::AlreadyFinal { ref request }
            if request.id.as_str() == "request-1" && request.state == SuflyorP100RequestState::Approved
    ));
    let old_link = inv
        .suflyor_p100_claim(
            31,
            "start-token-0001",
            200,
            200,
            now + Duration::seconds(3),
            SuflyorP100ClaimNotices {
                claimed: &[],
                expired: &[],
                claimed_by_other: &[],
            },
        )
        .await
        .unwrap();
    assert!(matches!(
        old_link,
        SuflyorP100Claim::AlreadyFinal { ref request_id, .. } if request_id.as_str() == "request-1"
    ));
    let latest = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(latest.id, "request-2");
    assert_eq!(latest.state, SuflyorP100RequestState::Pending);
    assert_eq!(
        latest.telegram_chat_id, None,
        "the old link must not bind the new cycle"
    );
}

#[tokio::test]
async fn an_expired_pending_cycle_is_closed_before_a_new_cycle_starts() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let now = Utc::now();
    inv.suflyor_p100_create_request(
        "alice",
        "request-1",
        "start-token-0001",
        now - Duration::days(8),
        now - Duration::days(1),
        no_create_notices(),
    )
    .await
    .unwrap();
    let next = inv
        .suflyor_p100_create_request(
            "alice",
            "request-2",
            "start-token-0002",
            now,
            now + Duration::days(7),
            no_create_notices(),
        )
        .await
        .unwrap()
        .request;
    assert_eq!(next.id, "request-2");
    let history = inv.suflyor_p100_request_history("alice").await.unwrap();
    assert_eq!(history.len(), 2);
    assert_eq!(history[1].id, "request-1");
    assert_eq!(
        history[1].state,
        SuflyorP100RequestState::Denied,
        "the expired cycle is closed before the new one"
    );
    assert!(
        inv.suflyor_p100_request_by_token("start-token-0001")
            .await
            .unwrap()
            .unwrap()
            .state
            == SuflyorP100RequestState::Denied
    );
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

#[tokio::test]
async fn opening_a_new_cycle_queues_the_old_expiry_notice() {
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
    let outcome = inv
        .suflyor_p100_create_request(
            "alice",
            "request-2",
            "start-token-0002",
            now + Duration::days(8),
            now + Duration::days(15),
            SuflyorP100CreateNotices {
                expired_text: Some("Request {request_id} expired"),
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.request.id, "request-2");
    assert_eq!(outcome.expired_request_id.as_deref(), Some("request-1"));
    let history = inv.suflyor_p100_request_history("alice").await.unwrap();
    assert_eq!(history[0].id, "request-2");
    assert_eq!(history[1].id, "request-1");
    assert_eq!(history[1].state, SuflyorP100RequestState::Denied);
    let outbox = inv.suflyor_p100_outbox("request-1").await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].kind, "subscriber_expired");
    assert!(outbox[0].payload.contains("Request request-1 expired"));
    assert_eq!(
        inv.suflyor_p100_request("alice").await.unwrap().unwrap().id,
        "request-2"
    );
}

#[tokio::test]
async fn create_after_a_status_expiry_still_queues_the_notice() {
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
    assert!(
        inv.suflyor_p100_expire("request-1", now + Duration::days(8))
            .await
            .unwrap()
    );
    let outcome = inv
        .suflyor_p100_create_request(
            "alice",
            "request-2",
            "start-token-0002",
            now + Duration::days(8),
            now + Duration::days(15),
            SuflyorP100CreateNotices {
                expired_text: Some("Request {request_id} expired"),
            },
        )
        .await
        .unwrap();
    assert_eq!(outcome.request.id, "request-2");
    assert_eq!(outcome.expired_request_id.as_deref(), Some("request-1"));
    let outbox = inv.suflyor_p100_outbox("request-1").await.unwrap();
    assert_eq!(outbox.len(), 1);
    assert_eq!(outbox[0].kind, "subscriber_expired");
    assert!(outbox[0].payload.contains("Request request-1 expired"));
}

#[tokio::test]
async fn an_old_button_after_status_expiry_never_approves_or_duplicates_notices() {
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
    assert!(
        inv.suflyor_p100_expire("request-1", now + Duration::days(8))
            .await
            .unwrap()
    );
    let expired_payload = r#"{"chat_id":100,"text":"expired"}"#;
    let expired = [draft(100, "subscriber_expired", expired_payload)];
    for update_id in [20, 21] {
        let outcome = inv
            .suflyor_p100_decide(
                update_id,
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
            SuflyorP100Decision::AlreadyFinal { ref request }
                if request.state == SuflyorP100RequestState::Denied
                    && request.expired_at.is_some()
        ));
    }
    let request = inv.suflyor_p100_request("alice").await.unwrap().unwrap();
    assert_eq!(request.state, SuflyorP100RequestState::Denied);
    assert_eq!(request.decided_by, None);
    let outbox = inv.suflyor_p100_outbox("request-1").await.unwrap();
    assert_eq!(outbox.len(), 1, "the expired notice is unique per request");
    assert_eq!(outbox[0].kind, "subscriber_expired");
}

#[tokio::test]
async fn outbox_and_request_leases_serialize_concurrent_flushes() {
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
    let payload = r#"{"chat_id":1,"text":"owner"}"#;
    let drafts = [draft(1, "owner_request", payload)];
    inv.suflyor_p100_claim(
        10,
        "start-token-0001",
        100,
        100,
        now,
        SuflyorP100ClaimNotices {
            claimed: &drafts,
            expired: &[],
            claimed_by_other: &[],
        },
    )
    .await
    .unwrap();

    let first_lease = inv
        .suflyor_p100_acquire_outbox_lease("request-1", now, 30)
        .await
        .unwrap()
        .expect("first request lease");
    assert!(
        inv.suflyor_p100_acquire_outbox_lease("request-1", now, 30)
            .await
            .unwrap()
            .is_none()
    );
    let second_lease = inv
        .suflyor_p100_acquire_outbox_lease("request-1", now + Duration::seconds(31), 30)
        .await
        .unwrap()
        .expect("expired request lease is reclaimable");
    inv.suflyor_p100_release_outbox_lease("request-1", first_lease)
        .await
        .unwrap();
    assert!(
        inv.suflyor_p100_acquire_outbox_lease("request-1", now + Duration::seconds(32), 30)
            .await
            .unwrap()
            .is_none(),
        "a stale release cannot clear the successor's lease"
    );

    let first = inv
        .suflyor_p100_claim_outbox("request-1", now, 30)
        .await
        .unwrap()
        .unwrap();
    assert!(
        inv.suflyor_p100_claim_outbox("request-1", now + Duration::seconds(1), 30)
            .await
            .unwrap()
            .is_none(),
        "a live row lease prevents a second sender"
    );
    assert!(
        inv.suflyor_p100_has_pending_outbox("request-1")
            .await
            .unwrap()
    );
    inv.suflyor_p100_mark_outbox_failed(first.id, now + Duration::seconds(2), "synthetic")
        .await
        .unwrap();
    let retried = inv
        .suflyor_p100_claim_outbox("request-1", now + Duration::seconds(3), 30)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(retried.id, first.id);
    assert!(retried.lease_until.is_some());
    inv.suflyor_p100_mark_outbox_sent(retried.id, now + Duration::seconds(4))
        .await
        .unwrap();
    assert!(
        !inv.suflyor_p100_has_pending_outbox("request-1")
            .await
            .unwrap()
    );
    inv.suflyor_p100_release_outbox_lease("request-1", second_lease)
        .await
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_barrier_of_two_claims_leases_the_row_once() {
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
    let payload = r#"{"chat_id":1,"text":"owner"}"#;
    let drafts = [draft(1, "owner_request", payload)];
    inv.suflyor_p100_claim(
        10,
        "start-token-0001",
        100,
        100,
        now,
        SuflyorP100ClaimNotices {
            claimed: &drafts,
            expired: &[],
            claimed_by_other: &[],
        },
    )
    .await
    .unwrap();

    let left_inventory = inv.clone();
    let right_inventory = inv.clone();
    let (left, right) = tokio::join!(
        left_inventory.suflyor_p100_claim_outbox("request-1", now, 60),
        right_inventory.suflyor_p100_claim_outbox("request-1", now, 60),
    );
    let claimed: Vec<_> = [left.unwrap(), right.unwrap()]
        .into_iter()
        .flatten()
        .collect();
    assert_eq!(claimed.len(), 1, "only one sender may lease the row");
    assert!(claimed[0].lease_until.is_some());
}

#[tokio::test]
async fn a_lapsed_boosty_link_is_visible_to_the_entitlement_check() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let user = UserId("alice".into());
    assert!(inv.p100_subscription_active(&user).await.unwrap());
    inv.link_boosty_subscriber(&user, 42).await.unwrap();
    inv.observe_boosty_lapse(&user, Some(1)).await.unwrap();
    assert!(!inv.p100_subscription_active(&user).await.unwrap());
    inv.observe_boosty_lapse(&user, None).await.unwrap();
    assert!(inv.p100_subscription_active(&user).await.unwrap());
}

#[tokio::test]
async fn bundle_requires_fresh_positive_paid_evidence_for_the_current_blog() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    add_user(&inv, "alice").await;
    let user = UserId("alice".into());
    let settings = vpnctl_inventory::BoostySettings {
        enabled: true,
        blog_url: Some("synthetic-blog".into()),
        access_token: Some("synthetic-initial-credential".into()),
        ..Default::default()
    };
    inv.set_boosty_settings(&settings).await.unwrap();
    inv.link_boosty_subscriber(&user, 42).await.unwrap();
    assert!(!inv.has_active_boosty_bundle(&user).await.unwrap());
    let generation = inv
        .boosty_bundle_generation_for(&settings)
        .await
        .unwrap()
        .unwrap();
    inv.publish_boosty_bundle_report(generation, "not valid JSON", &[])
        .await
        .unwrap();
    assert!(!inv.has_active_boosty_bundle(&user).await.unwrap());
    let now = Utc::now().timestamp();
    for (timestamp, paid, expected) in [
        (now - 90000, vec![42], false),
        (now - 1, vec![17], false),
        (now - 1, vec![42], true),
    ] {
        inv.publish_boosty_bundle_report(
            generation,
            &serde_json::json!({"observed_at": timestamp,
            "suflyor_paid_subscribers": paid})
            .to_string(),
            &[],
        )
        .await
        .unwrap();
        assert_eq!(inv.has_active_boosty_bundle(&user).await.unwrap(), expected);
    }
    inv.observe_boosty_lapse(&user, Some(now)).await.unwrap();
    assert!(!inv.has_active_boosty_bundle(&user).await.unwrap());
    inv.observe_boosty_lapse(&user, None).await.unwrap();
    assert!(inv.has_active_boosty_bundle(&user).await.unwrap());
    let fresh_report =
        serde_json::json!({"observed_at": now, "suflyor_paid_subscribers": [42]}).to_string();
    let mut changed = settings.clone();
    changed.access_token = Some("synthetic-other-credential".into());
    inv.set_boosty_settings(&changed).await.unwrap();
    assert!(!inv.has_active_boosty_bundle(&user).await.unwrap());
    assert!(
        !inv.publish_boosty_bundle_report(generation, &fresh_report, &[])
            .await
            .unwrap()
    );
    assert!(
        inv.boosty_bundle_generation_for(&settings)
            .await
            .unwrap()
            .is_none()
    );
    inv.set_boosty_settings(&settings).await.unwrap();
    assert!(
        !inv.publish_boosty_bundle_report(generation, &fresh_report, &[])
            .await
            .unwrap()
    );
    let current = inv
        .boosty_bundle_generation_for(&settings)
        .await
        .unwrap()
        .unwrap();
    assert_ne!(current, generation);
    assert!(
        inv.publish_boosty_bundle_report(current, &fresh_report, &[])
            .await
            .unwrap()
    );
    assert!(inv.has_active_boosty_bundle(&user).await.unwrap());
    inv.unlink_boosty_subscriber(&user).await.unwrap();
    assert!(!inv.has_active_boosty_bundle(&user).await.unwrap());
}
