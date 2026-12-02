#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

//! Spec tests for the server callsign vocabulary, registration with an identity
//! (display name) and hoster edits.
//!
//! Written from the published contract only:
//! * `available_callsigns` returns unique English Title Case words of 4-6 ASCII
//!   letters, always including `Flint`, never clashing case-insensitively with
//!   an existing explicit label or another technical id.
//! * `register_server_with_identity` atomically persists the server (hoster
//!   from `Server::hoster`), its display name, its initial settings and an
//!   audit row; it accepts only a canonical name from the available vocabulary,
//!   rejects duplicates case-insensitively (labels, legacy labels, other ids)
//!   and leaves nothing behind on failure.
//! * `set_server_hoster` trims, requires 1..=64 chars, rejects control
//!   characters, changes only the hoster, errors on an unknown server and
//!   writes exactly one audit row per real edit (none for a no-op).

use std::collections::HashSet;
use std::time::Duration;

use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
use tempfile::TempDir;
use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
use vpnctl_inventory::{SqliteInventory, SqliteInventoryError};

const CALLSIGN: &str = "Flint";

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .expect("open")
}

fn sid(id: &str) -> ServerId {
    ServerId(id.into())
}

fn srv(id: &str) -> Server {
    Server {
        id: sid(id),
        address: match id {
            "alpha-1" => "192.0.2.1",
            "alpha-2" => "192.0.2.2",
            "bravo-1" => "192.0.2.3",
            "flint" => "192.0.2.4",
            "old-node" => "192.0.2.5",
            _ => panic!("missing fixture address for {id}"),
        }
        .into(),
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

/// A word from the required vocabulary shape: Title Case, 4-6 ASCII letters.
fn is_title_case_word(word: &str) -> bool {
    let bytes = word.as_bytes();
    (4..=6).contains(&bytes.len())
        && bytes[0].is_ascii_uppercase()
        && bytes[1..].iter().all(u8::is_ascii_lowercase)
}

fn has_ci(words: &[String], needle: &str) -> bool {
    words.iter().any(|w| w.eq_ignore_ascii_case(needle))
}

fn folded(words: &[String]) -> Vec<String> {
    let mut out: Vec<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    out.sort();
    out
}

async fn available(inv: &SqliteInventory) -> Vec<String> {
    inv.available_callsigns()
        .await
        .expect("available callsigns")
}

async fn audit_total(inv: &SqliteInventory) -> usize {
    inv.recent_audit(1000).await.unwrap().len()
}

async fn audit_for(inv: &SqliteInventory, target: &str) -> usize {
    inv.recent_audit(1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.target.as_deref() == Some(target))
        .count()
}

fn assert_validation_error(err: SqliteInventoryError, context: &str) {
    match &err {
        SqliteInventoryError::Invalid(_) | SqliteInventoryError::AlreadyExists(_) => {}
        other => panic!("{context}: expected a validation/conflict rejection, got {other:?}"),
    }
}

/// Seed a display name the way a legacy database would hold it: straight into
/// the row, bypassing whatever guards the operator-facing setters apply.
async fn seed_legacy_display_name(dir: &TempDir, id: &str, name: &str) {
    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(dir.path().join("inv.db")))
        .await
        .expect("second pool");
    sqlx::query("UPDATE servers SET display_name = ?1 WHERE id = ?2")
        .bind(name)
        .bind(id)
        .execute(&pool)
        .await
        .expect("seed legacy display name");
    pool.close().await;
}

/// Every server id and every explicit label currently visible.
async fn taken_identifiers(inv: &SqliteInventory) -> Vec<String> {
    let mut taken = Vec::new();
    for server in inv.list_servers().await.unwrap() {
        taken.push(server.id.0.clone());
        if let Some(label) = inv.server_display_name(&server.id).await.unwrap() {
            taken.push(label);
        }
    }
    taken
}

async fn assert_available_has_no_clashes(inv: &SqliteInventory) {
    let words = available(inv).await;
    let taken = taken_identifiers(inv).await;
    for word in &words {
        for identifier in &taken {
            assert!(
                !word.eq_ignore_ascii_case(identifier),
                "available callsign {word:?} clashes with in-use identifier {identifier:?}"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// available_callsigns
// ---------------------------------------------------------------------------

#[tokio::test]
async fn available_callsigns_are_title_case_words_of_four_to_six_ascii_letters() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let words = available(&inv).await;
    assert!(!words.is_empty(), "vocabulary must not be empty");
    for word in &words {
        assert!(
            is_title_case_word(word),
            "{word:?} is not a Title Case 4-6 letter ASCII word"
        );
    }
}

#[tokio::test]
async fn available_callsigns_are_unique_case_insensitively() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let words = available(&inv).await;
    let unique: HashSet<String> = words.iter().map(|w| w.to_ascii_lowercase()).collect();
    assert_eq!(
        unique.len(),
        words.len(),
        "vocabulary contains case-insensitive duplicates: {words:?}"
    );
}

#[tokio::test]
async fn available_callsigns_include_flint_on_a_fresh_inventory() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let words = available(&inv).await;
    assert!(
        has_ci(&words, CALLSIGN),
        "vocabulary must include {CALLSIGN}, got {words:?}"
    );
}

#[tokio::test]
async fn available_callsigns_drop_a_word_already_used_as_an_explicit_label() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    inv.register_server_with_identity(&srv("bravo-1"), "admin", &[], CALLSIGN)
        .await
        .unwrap();
    let words = available(&inv).await;

    assert!(
        !has_ci(&words, CALLSIGN),
        "{CALLSIGN} is already a display name but the vocabulary still offers it: {words:?}"
    );
    assert_available_has_no_clashes(&inv).await;
}

#[tokio::test]
async fn available_callsigns_drop_a_word_clashing_with_another_technical_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    // A server whose id is the callsign word: same letters, different case.
    inv.add_server(&srv("flint")).await.unwrap();

    let words = available(&inv).await;
    assert!(
        !has_ci(&words, CALLSIGN),
        "id 'flint' is taken but the vocabulary still offers {CALLSIGN}: {words:?}"
    );
    assert_available_has_no_clashes(&inv).await;
}

#[tokio::test]
async fn available_callsigns_drop_a_word_clashing_with_a_legacy_label() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("old-node")).await.unwrap();
    seed_legacy_display_name(&dir, "old-node", "flint").await;

    let words = available(&inv).await;
    assert!(
        !has_ci(&words, CALLSIGN),
        "legacy label 'flint' still leaves {CALLSIGN} available: {words:?}"
    );
    assert_available_has_no_clashes(&inv).await;
}

#[tokio::test]
async fn available_callsigns_are_unaffected_by_non_clashing_servers() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let before = available(&inv).await;

    inv.add_server(&srv("alpha-1")).await.unwrap();
    let id = sid("alpha-1");
    inv.set_server_display_name(&id, Some("Kyrgyzstan"))
        .await
        .unwrap();

    let after = available(&inv).await;
    assert_eq!(
        folded(&before),
        folded(&after),
        "a non-clashing legacy label changed the vocabulary"
    );
}

// ---------------------------------------------------------------------------
// register_server_with_identity
// ---------------------------------------------------------------------------

#[tokio::test]
async fn register_persists_server_label_settings_and_audit_atomically() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    assert!(
        has_ci(&available(&inv).await, CALLSIGN),
        "fixture assumption: {CALLSIGN} is available on a fresh inventory"
    );

    let mut server = srv("alpha-1");
    server.hoster = "hetzner".into();
    server.ssh_port = 2222;
    server.ssh_user = "admin".into();
    inv.register_server_with_identity(
        &server,
        "admin",
        &[("fixture.alpha", "one"), ("fixture.beta", "two")],
        CALLSIGN,
    )
    .await
    .unwrap();

    let got = inv
        .get_server(&server.id)
        .await
        .unwrap()
        .expect("server must be persisted");
    assert_eq!(
        got.hoster, "hetzner",
        "hoster must come from Server::hoster"
    );
    assert_eq!(got.address, server.address);
    assert_eq!(got.ssh_port, 2222);
    assert_eq!(got.ssh_user, "admin");

    assert_eq!(
        inv.server_display_name(&server.id)
            .await
            .unwrap()
            .as_deref(),
        Some(CALLSIGN),
        "the callsign must become the display name"
    );

    assert_eq!(
        inv.get_server_secret(&server.id, "fixture.alpha")
            .await
            .unwrap()
            .as_deref(),
        Some("one")
    );
    assert_eq!(
        inv.get_server_secret(&server.id, "fixture.beta")
            .await
            .unwrap()
            .as_deref(),
        Some("two")
    );

    let rows: Vec<_> = inv
        .recent_audit(1000)
        .await
        .unwrap()
        .into_iter()
        .filter(|row| row.actor == "admin" && row.target.as_deref() == Some(server.id.0.as_str()))
        .collect();
    assert!(
        !rows.is_empty(),
        "registration must audit the acting operator against the new server"
    );
}

#[tokio::test]
async fn register_accepts_any_listed_vocabulary_word() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let word = available(&inv)
        .await
        .into_iter()
        .next()
        .expect("non-empty vocabulary");

    inv.register_server_with_identity(&srv("alpha-1"), "admin", &[], &word)
        .await
        .unwrap();

    assert_eq!(
        inv.server_display_name(&sid("alpha-1")).await.unwrap(),
        Some(word.clone()),
        "a listed vocabulary word {word:?} must be accepted verbatim"
    );
}

#[tokio::test]
async fn register_rejects_non_canonical_casing() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    assert!(has_ci(&available(&inv).await, CALLSIGN));

    for variant in ["flint", "FLINT", "fLiNt"] {
        let err = inv
            .register_server_with_identity(&srv("alpha-1"), "admin", &[], variant)
            .await
            .expect_err("non-canonical casing must be rejected");
        assert_validation_error(err, variant);
        assert!(
            inv.get_server(&sid("alpha-1")).await.unwrap().is_none(),
            "rejected callsign {variant:?} must not persist a server"
        );
    }
}

#[tokio::test]
async fn register_rejects_words_outside_the_vocabulary() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    // Right shape, not a vocabulary word; plus plainly malformed names.
    for candidate in ["Qwrtz", "Flintx", "Flint2", "Flin", "Flint stone", ""] {
        let err = inv
            .register_server_with_identity(&srv("alpha-1"), "admin", &[], candidate)
            .await
            .expect_err("callsigns outside the vocabulary must be rejected");
        assert_validation_error(err, candidate);
        assert!(
            inv.get_server(&sid("alpha-1")).await.unwrap().is_none(),
            "rejected callsign {candidate:?} must not persist a server"
        );
    }
}

#[tokio::test]
async fn register_rejects_duplicate_callsign_case_insensitively() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    inv.register_server_with_identity(&srv("alpha-1"), "admin", &[], CALLSIGN)
        .await
        .unwrap();

    let err = inv
        .register_server_with_identity(&srv("bravo-1"), "admin", &[], "flint")
        .await
        .expect_err("duplicate callsign must be rejected");
    assert_validation_error(err, "duplicate callsign");

    assert!(
        inv.get_server(&sid("bravo-1")).await.unwrap().is_none(),
        "the losing registration must not persist a row"
    );
    let labels: Vec<String> = {
        let mut out = Vec::new();
        for server in inv.list_servers().await.unwrap() {
            if let Some(label) = inv.server_display_name(&server.id).await.unwrap() {
                out.push(label);
            }
        }
        out
    };
    assert_eq!(
        labels
            .iter()
            .filter(|l| l.eq_ignore_ascii_case(CALLSIGN))
            .count(),
        1,
        "exactly one server may own the callsign, got {labels:?}"
    );
}

#[tokio::test]
async fn register_rejects_callsign_taken_by_a_legacy_label() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("old-node")).await.unwrap();
    seed_legacy_display_name(&dir, "old-node", "flint").await;

    let err = inv
        .register_server_with_identity(&srv("bravo-1"), "admin", &[], CALLSIGN)
        .await
        .expect_err("a legacy explicit label owns the word");
    assert_validation_error(err, "legacy label conflict");
    assert!(
        inv.get_server(&sid("bravo-1")).await.unwrap().is_none(),
        "rejected registration must not persist a row"
    );
}

#[tokio::test]
async fn register_rejects_callsign_clashing_with_another_technical_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("flint")).await.unwrap();

    let err = inv
        .register_server_with_identity(&srv("bravo-1"), "admin", &[], CALLSIGN)
        .await
        .expect_err("an existing id owns the word case-insensitively");
    assert_validation_error(err, "id conflict");
    assert!(
        inv.get_server(&sid("bravo-1")).await.unwrap().is_none(),
        "rejected registration must not persist a row"
    );
}

#[tokio::test]
async fn failed_registration_leaves_no_server_settings_or_audit() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.register_server_with_identity(
        &srv("alpha-1"),
        "admin",
        &[("fixture.alpha", "one")],
        CALLSIGN,
    )
    .await
    .unwrap();

    let audit_before = audit_total(&inv).await;
    let loser = srv("bravo-1");
    let err = inv
        .register_server_with_identity(&loser, "admin", &[("fixture.loser", "leak")], "flint")
        .await
        .expect_err("duplicate callsign must fail");
    assert_validation_error(err, "duplicate callsign rollback");

    assert!(
        inv.get_server(&loser.id).await.unwrap().is_none(),
        "failed registration leaked a server row"
    );
    assert!(
        inv.list_server_secrets(&loser.id).await.unwrap().is_empty(),
        "failed registration leaked initial settings"
    );
    assert_eq!(
        audit_total(&inv).await,
        audit_before,
        "failed registration leaked an audit row"
    );
    // The winner is untouched.
    assert_eq!(
        inv.server_display_name(&sid("alpha-1"))
            .await
            .unwrap()
            .as_deref(),
        Some(CALLSIGN)
    );
    assert_eq!(
        inv.get_server_secret(&sid("alpha-1"), "fixture.alpha")
            .await
            .unwrap()
            .as_deref(),
        Some("one")
    );
}

#[tokio::test]
async fn failed_registration_into_an_existing_id_does_not_mutate_the_owner() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();
    let audit_before = audit_total(&inv).await;

    let err = inv
        .register_server_with_identity(&srv("alpha-1"), "admin", &[], CALLSIGN)
        .await
        .expect_err("the id is already taken");
    assert_validation_error(err, "existing id rollback");

    assert_eq!(
        inv.server_display_name(&sid("alpha-1")).await.unwrap(),
        None,
        "the failed insert must not leave a display name behind"
    );
    assert_eq!(
        audit_total(&inv).await,
        audit_before,
        "the failed insert must not leave an audit row behind"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_registration_of_one_callsign_has_at_most_one_winner() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let other = open(&dir).await;
    assert!(
        has_ci(&available(&inv).await, CALLSIGN),
        "fixture assumption: {CALLSIGN} is available"
    );

    let first = srv("alpha-1");
    let second = srv("bravo-1");
    let (first_id, second_id) = (first.id.clone(), second.id.clone());
    let first_inv = inv.clone();
    let second_inv = other.clone();
    let mut first_task = tokio::spawn(async move {
        first_inv
            .register_server_with_identity(&first, "admin", &[], CALLSIGN)
            .await
    });
    let mut second_task = tokio::spawn(async move {
        second_inv
            .register_server_with_identity(&second, "admin", &[], CALLSIGN)
            .await
    });
    let joined = tokio::time::timeout(Duration::from_secs(15), async {
        tokio::join!(&mut first_task, &mut second_task)
    })
    .await;
    let (first_result, second_result) = match joined {
        Ok(results) => results,
        Err(_) => {
            first_task.abort();
            second_task.abort();
            panic!("concurrent registrations did not finish within 15 seconds");
        }
    };
    let first_result = first_result.expect("first task");
    let second_result = second_result.expect("second task");

    let first_ok = first_result.is_ok();
    let second_ok = second_result.is_ok();
    assert!(
        !(first_ok && second_ok),
        "both concurrent registrations of one callsign succeeded"
    );
    if let Err(err) = first_result {
        assert_validation_error(err, "concurrent loser (first)");
    }
    if let Err(err) = second_result {
        assert_validation_error(err, "concurrent loser (second)");
    }

    let first_persisted = inv.get_server(&first_id).await.unwrap().is_some();
    let second_persisted = inv.get_server(&second_id).await.unwrap().is_some();
    assert!(
        !(first_persisted && second_persisted),
        "two servers share one callsign"
    );
    assert_eq!(
        first_persisted, first_ok,
        "a successful registration must persist its row"
    );
    assert_eq!(
        second_persisted, second_ok,
        "a successful registration must persist its row"
    );
    assert!(
        first_persisted || second_persisted,
        "one of the two concurrent registrations must win"
    );
    // The loser leaves no initial settings behind either.
    for (id, persisted) in [(&first_id, first_persisted), (&second_id, second_persisted)] {
        if !persisted {
            assert!(
                inv.list_server_secrets(id).await.unwrap().is_empty(),
                "losing registration {id:?} leaked settings"
            );
        }
    }
    assert_available_has_no_clashes(&inv).await;
}

// ---------------------------------------------------------------------------
// set_server_display_name vs the vocabulary
// ---------------------------------------------------------------------------

#[tokio::test]
async fn set_server_display_name_cannot_assign_a_word_owned_by_another_label() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.register_server_with_identity(&srv("alpha-1"), "admin", &[], CALLSIGN)
        .await
        .unwrap();
    inv.add_server(&srv("bravo-1")).await.unwrap();

    for attempt in [CALLSIGN, "flint"] {
        let err = inv
            .set_server_display_name(&sid("bravo-1"), Some(attempt))
            .await
            .expect_err("a conflicting vocabulary word must be refused");
        assert_validation_error(err, attempt);
        assert_eq!(
            inv.server_display_name(&sid("bravo-1")).await.unwrap(),
            None,
            "the refused assignment must not stick"
        );
    }
}

#[tokio::test]
async fn set_server_display_name_cannot_assign_a_word_clashing_with_an_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("flint")).await.unwrap();
    inv.add_server(&srv("bravo-1")).await.unwrap();

    let err = inv
        .set_server_display_name(&sid("bravo-1"), Some(CALLSIGN))
        .await
        .expect_err("the word clashes with another server id");
    assert_validation_error(err, "id clash on manual label");
    assert_eq!(
        inv.server_display_name(&sid("bravo-1")).await.unwrap(),
        None
    );
}

#[tokio::test]
async fn set_server_display_name_still_allows_arbitrary_labels() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    inv.set_server_display_name(&sid("alpha-1"), Some("Kyrgyzstan"))
        .await
        .unwrap();
    assert_eq!(
        inv.server_display_name(&sid("alpha-1"))
            .await
            .unwrap()
            .as_deref(),
        Some("Kyrgyzstan")
    );
}

#[tokio::test]
async fn legacy_arbitrary_labels_survive_registration_and_hoster_edits() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("old-node")).await.unwrap();
    seed_legacy_display_name(&dir, "old-node", "Kyrgyzstan").await;

    inv.register_server_with_identity(&srv("alpha-1"), "admin", &[], CALLSIGN)
        .await
        .unwrap();
    inv.set_server_hoster(&sid("old-node"), "hetzner")
        .await
        .unwrap();

    assert_eq!(
        inv.server_display_name(&sid("old-node"))
            .await
            .unwrap()
            .as_deref(),
        Some("Kyrgyzstan"),
        "an arbitrary legacy label must never be rewritten"
    );
    assert_eq!(
        inv.server_display_name(&sid("alpha-1"))
            .await
            .unwrap()
            .as_deref(),
        Some(CALLSIGN)
    );
}

// ---------------------------------------------------------------------------
// set_server_hoster
// ---------------------------------------------------------------------------

#[tokio::test]
async fn set_server_hoster_trims_and_persists() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    inv.set_server_hoster(&sid("alpha-1"), "  hetzner  ")
        .await
        .unwrap();

    let got = inv.get_server(&sid("alpha-1")).await.unwrap().unwrap();
    assert_eq!(got.hoster, "hetzner", "hoster must be stored trimmed");
}

#[tokio::test]
async fn set_server_hoster_rejects_empty_and_whitespace_only() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    for blank in ["", "   ", "\t\n"] {
        let err = inv
            .set_server_hoster(&sid("alpha-1"), blank)
            .await
            .expect_err("blank hoster must be rejected");
        assert_validation_error(err, "blank hoster");
    }
    let got = inv.get_server(&sid("alpha-1")).await.unwrap().unwrap();
    assert_eq!(got.hoster, "generic", "a rejected edit must not persist");
}

#[tokio::test]
async fn set_server_hoster_accepts_one_to_sixty_four_chars() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    inv.set_server_hoster(&sid("alpha-1"), "h").await.unwrap();
    assert_eq!(
        inv.get_server(&sid("alpha-1"))
            .await
            .unwrap()
            .unwrap()
            .hoster,
        "h"
    );

    let max = "h".repeat(64);
    inv.set_server_hoster(&sid("alpha-1"), &max).await.unwrap();
    assert_eq!(
        inv.get_server(&sid("alpha-1"))
            .await
            .unwrap()
            .unwrap()
            .hoster,
        max
    );

    let too_long = "h".repeat(65);
    let err = inv
        .set_server_hoster(&sid("alpha-1"), &too_long)
        .await
        .expect_err("65 chars must be rejected");
    assert_validation_error(err, "over-long hoster");
    assert_eq!(
        inv.get_server(&sid("alpha-1"))
            .await
            .unwrap()
            .unwrap()
            .hoster,
        max,
        "a rejected edit must not persist"
    );
}

#[tokio::test]
async fn set_server_hoster_rejects_control_characters() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    for bad in ["het\u{0}zner", "het\nzner", "he\tzner", "he\u{7f}zner"] {
        let err = inv
            .set_server_hoster(&sid("alpha-1"), bad)
            .await
            .expect_err("control characters must be rejected");
        assert_validation_error(err, bad);
    }
    assert_eq!(
        inv.get_server(&sid("alpha-1"))
            .await
            .unwrap()
            .unwrap()
            .hoster,
        "generic",
        "a rejected edit must not persist"
    );
}

#[tokio::test]
async fn set_server_hoster_errors_on_a_missing_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;

    let err = inv
        .set_server_hoster(&sid("does-not-exist"), "hetzner")
        .await
        .expect_err("unknown server must error");
    assert_validation_error(err, "missing server");
    assert!(
        inv.get_server(&sid("does-not-exist"))
            .await
            .unwrap()
            .is_none()
    );
}

#[tokio::test]
async fn set_server_hoster_noop_writes_no_audit_row() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();

    inv.set_server_hoster(&sid("alpha-1"), "hetzner")
        .await
        .unwrap();
    let after_edit = audit_total(&inv).await;
    assert_eq!(
        audit_for(&inv, "alpha-1").await,
        1,
        "the real edit must audit exactly once"
    );

    inv.set_server_hoster(&sid("alpha-1"), "hetzner")
        .await
        .unwrap();
    inv.set_server_hoster(&sid("alpha-1"), "  hetzner  ")
        .await
        .unwrap();
    assert_eq!(
        audit_total(&inv).await,
        after_edit,
        "no-op hoster saves must not audit"
    );
}

#[tokio::test]
async fn set_server_hoster_emits_one_audit_row_per_edit() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-1")).await.unwrap();
    let before = audit_for(&inv, "alpha-1").await;

    inv.set_server_hoster(&sid("alpha-1"), "hetzner")
        .await
        .unwrap();
    assert_eq!(audit_for(&inv, "alpha-1").await, before + 1);

    inv.set_server_hoster(&sid("alpha-1"), "ovh").await.unwrap();
    assert_eq!(audit_for(&inv, "alpha-1").await, before + 2);
}

#[tokio::test]
async fn set_server_hoster_changes_nothing_else() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    inv.add_server(&srv("alpha-2")).await.unwrap();
    let mut server = srv("alpha-1");
    server.ssh_port = 2200;
    server.usage_coefficient = 1.5;
    server.jump_via = Some(sid("alpha-2"));
    server.trusted_host_fingerprint = Some("SHA256:fixture".into());
    inv.add_server(&server).await.unwrap();
    inv.set_server_display_name(&sid("alpha-1"), Some("Kyrgyzstan"))
        .await
        .unwrap();
    let before = inv.get_server(&server.id).await.unwrap().unwrap();

    inv.set_server_hoster(&server.id, "hetzner").await.unwrap();

    let after = inv.get_server(&server.id).await.unwrap().unwrap();
    assert_eq!(after.hoster, "hetzner");
    assert_eq!(after.id.0, before.id.0);
    assert_eq!(after.address, before.address);
    assert_eq!(after.ssh_port, before.ssh_port);
    assert_eq!(after.ssh_user, before.ssh_user);
    assert_eq!(
        after.trusted_host_fingerprint,
        before.trusted_host_fingerprint
    );
    assert_eq!(after.usage_coefficient, before.usage_coefficient);
    assert_eq!(
        after.jump_via.as_ref().map(|v| v.0.clone()),
        before.jump_via.as_ref().map(|v| v.0.clone())
    );
    assert_eq!(after.kernels, before.kernels);
    assert_eq!(after.enabled_protocols, before.enabled_protocols);
    assert_eq!(
        inv.server_display_name(&server.id)
            .await
            .unwrap()
            .as_deref(),
        Some("Kyrgyzstan"),
        "a hoster edit must not touch the display name"
    );
}

#[tokio::test]
async fn claim_blocks_other_connection_from_claiming_or_registering_word() {
    let dir = TempDir::new().unwrap();
    let first = open(&dir).await;
    let second = open(&dir).await;
    let holder = first
        .claim_server_callsign(&sid("alpha-1"), CALLSIGN)
        .await
        .unwrap();
    assert!(
        second
            .claim_server_callsign(&sid("alpha-2"), CALLSIGN)
            .await
            .is_err()
    );
    let other = srv("bravo-1");
    assert!(
        second
            .register_server_with_identity(&other, "admin", &[], CALLSIGN)
            .await
            .is_err()
    );
    assert!(second.get_server(&other.id).await.unwrap().is_none());
    assert!(second.add_server(&srv("flint")).await.is_err());
    second.add_server(&other).await.unwrap();
    assert!(
        second
            .set_server_display_name(&other.id, Some("flint"))
            .await
            .is_err()
    );
    let independent = second
        .claim_server_callsign(&sid("alpha-2"), "Raven")
        .await
        .unwrap();
    independent
        .register(&srv("alpha-2"), "admin", &[])
        .await
        .unwrap();
    holder
        .register(&srv("alpha-1"), "admin", &[])
        .await
        .unwrap();
    assert_eq!(
        second
            .server_display_name(&sid("alpha-1"))
            .await
            .unwrap()
            .as_deref(),
        Some(CALLSIGN)
    );
}

#[tokio::test]
async fn dropping_claim_releases_word_without_partial_server() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let claim = inv
        .claim_server_callsign(&sid("alpha-1"), CALLSIGN)
        .await
        .unwrap();
    drop(claim);
    assert!(inv.get_server(&sid("alpha-1")).await.unwrap().is_none());
    let next = inv
        .claim_server_callsign(&sid("alpha-2"), CALLSIGN)
        .await
        .unwrap();
    next.register(&srv("alpha-2"), "admin", &[]).await.unwrap();
    assert!(inv.get_server(&sid("alpha-2")).await.unwrap().is_some());
}

#[tokio::test]
async fn claim_register_is_bound_to_originally_claimed_id() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let claim = inv
        .claim_server_callsign(&sid("alpha-1"), CALLSIGN)
        .await
        .unwrap();
    let wrong = srv("bravo-1");
    assert!(claim.register(&wrong, "admin", &[]).await.is_err());
    assert!(inv.get_server(&wrong.id).await.unwrap().is_none());
    claim.register(&srv("alpha-1"), "admin", &[]).await.unwrap();
    assert!(inv.get_server(&sid("alpha-1")).await.unwrap().is_some());
}

#[tokio::test]
async fn direct_registration_rejects_own_id_equal_to_callsign_case_insensitively() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let server = srv("flint");
    assert!(
        inv.register_server_with_identity(&server, "admin", &[], CALLSIGN)
            .await
            .is_err()
    );
    assert!(inv.get_server(&server.id).await.unwrap().is_none());
    assert!(inv.recent_audit(100).await.unwrap().is_empty());
    assert!(
        inv.claim_server_callsign(&sid("alpha-1"), CALLSIGN)
            .await
            .is_ok()
    );
}

#[tokio::test]
async fn localhost_registration_records_a_loopback_ip() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let mut server = srv("old-node");
    server.address = "localhost".into();
    let claim = inv
        .claim_server_callsign(&server.id, CALLSIGN)
        .await
        .unwrap();
    claim.register(&server, "admin", &[]).await.unwrap();
    assert!(
        inv.resolved_ips_for_server(&server.id)
            .await
            .unwrap()
            .iter()
            .any(std::net::IpAddr::is_loopback)
    );
}
