#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use crate::sqlite::SqliteInventory;

#[tokio::test]
async fn snapshot_to_publishes_private_file_in_shared_directory() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    let backup_dir = dir.path().join("shared");
    std::fs::create_dir(&backup_dir).unwrap();
    std::fs::set_permissions(&backup_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
    let snapshot = backup_dir.join("snapshot.db");
    snapshot_to(&inv, &snapshot).await.unwrap();
    assert_eq!(
        snapshot.metadata().unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(backup_dir.read_dir().unwrap().count(), 1);
}

#[tokio::test]
async fn snapshot_refuses_to_overwrite_existing_file() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&db).await.unwrap();
    let backup_dir = dir.path().join("backups");
    std::fs::create_dir_all(&backup_dir).unwrap();
    let target = backup_dir.join("inv.db.2026-01-01T00-00-00.000Z.bak");
    std::fs::write(&target, b"pre-existing").unwrap();
    let err = snapshot_to(&inv, &target).await;
    assert!(
        err.is_err(),
        "snapshot_to MUST refuse to clobber an existing file"
    );
    assert_eq!(
        std::fs::read(&target).unwrap(),
        b"pre-existing",
        "existing snapshot file must be untouched on collision"
    );
}

#[tokio::test]
async fn prune_keeps_recent_hourly_and_per_day_per_month() {
    let dir = tempfile::tempdir().unwrap();
    let backup_dir = dir.path().to_path_buf();
    let mut at = chrono::DateTime::parse_from_rfc3339("2026-05-17T12:00:00Z")
        .unwrap()
        .with_timezone(&chrono::Utc);
    for _ in 0..48 {
        let name = snapshot_filename_at(at);
        std::fs::write(backup_dir.join(name), b"x").unwrap();
        at -= chrono::Duration::minutes(15);
    }
    for d in 1..=10 {
        let day = chrono::DateTime::parse_from_rfc3339(&format!("2026-05-{:02}T03:00:00Z", d))
            .unwrap()
            .with_timezone(&chrono::Utc);
        std::fs::write(backup_dir.join(snapshot_filename_at(day)), b"x").unwrap();
    }
    for m in 1..=6 {
        let mo = chrono::DateTime::parse_from_rfc3339(&format!("2026-{:02}-01T00:00:00Z", m))
            .unwrap()
            .with_timezone(&chrono::Utc);
        std::fs::write(backup_dir.join(snapshot_filename_at(mo)), b"x").unwrap();
    }

    let policy = Retention {
        keep_hourly: 4,
        keep_daily: 3,
        keep_monthly: 2,
    };
    let removed = prune_snapshots(&backup_dir, policy).unwrap();
    let remaining = list_snapshots(&backup_dir).unwrap();
    assert!(
        remaining.len() <= policy.keep_hourly + policy.keep_daily + policy.keep_monthly,
        "kept {} > cap {}",
        remaining.len(),
        policy.keep_hourly + policy.keep_daily + policy.keep_monthly
    );
    assert!(removed > 0, "should have removed some old snapshots");
}

#[cfg(unix)]
#[tokio::test]
async fn restore_swaps_db_when_snapshot_valid() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&db).await.unwrap();
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId};
    inv.add_server(&Server {
        id: ServerId("live-only".into()),
        address: "203.0.113.99".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    let snap = snapshot_now(&inv, dir.path()).await.unwrap();
    inv.add_server(&Server {
        id: ServerId("after-snapshot".into()),
        address: "203.0.113.100".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    inv.close().await;
    restore_from(&snap, &db).await.unwrap();
    let restored = SqliteInventory::open(&db).await.unwrap();
    let servers = restored.list_servers().await.unwrap();
    let ids: std::collections::HashSet<String> = servers.into_iter().map(|s| s.id.0).collect();
    assert!(
        ids.contains("live-only"),
        "restored DB must contain pre-snapshot row"
    );
    assert!(
        !ids.contains("after-snapshot"),
        "restored DB must NOT contain post-snapshot row"
    );
}

#[tokio::test]
async fn restore_includes_committed_wal_frames_and_removes_destination_sidecars() {
    use sqlx::sqlite::{SqliteConnectOptions, SqliteJournalMode, SqlitePoolOptions};
    use vpnctl_core::{ServerId, UserId};

    let (dir, snapshot) = populated_snapshot().await;
    let writer = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            SqliteConnectOptions::new()
                .filename(&snapshot)
                .journal_mode(SqliteJournalMode::Wal)
                .pragma("wal_autocheckpoint", "0"),
        )
        .await
        .unwrap();
    let main_file = std::fs::read(&snapshot).unwrap();
    let wal_only_uuid = "00000000-0000-0000-0000-000000000002";
    let mut tx = writer.begin_with("BEGIN IMMEDIATE").await.unwrap();
    sqlx::query("INSERT INTO users (id, uuid, sub_token) VALUES ('wal-user', ?1, 'fixture-token')")
        .bind(wal_only_uuid)
        .execute(&mut *tx)
        .await
        .unwrap();
    sqlx::query("INSERT INTO grants (user_id, server_id) VALUES ('wal-user', 'de')")
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    assert_eq!(std::fs::read(&snapshot).unwrap(), main_file);

    let target = dir.path().join("restored.db");
    let sidecars = ["restored.db-wal", "restored.db-shm", "restored.db-journal"];
    std::fs::write(&target, b"previous inventory").unwrap();
    for name in sidecars {
        std::fs::write(dir.path().join(name), b"stale sidecar").unwrap();
    }
    restore_from(&snapshot, &target).await.unwrap();
    for name in sidecars {
        assert!(!dir.path().join(name).exists(), "stale sidecar {name}");
    }
    let restored = SqliteInventory::open(&target).await.unwrap();
    assert_eq!(
        restored
            .client_uuid_for(&UserId("wal-user".into()), &ServerId("de".into()))
            .await
            .unwrap()
            .as_deref(),
        Some(wal_only_uuid)
    );
    writer.close().await;
}

#[tokio::test]
async fn restore_preserves_destination_owner_group_and_mode() {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, chown};

    let (dir, snapshot) = populated_snapshot().await;
    let target = dir.path().join("restored.db");
    std::fs::write(&target, b"old database").unwrap();
    if target.metadata().unwrap().uid() == 0 {
        chown(&target, Some(65534), Some(65534)).unwrap();
    }
    std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o640)).unwrap();
    let before = target.metadata().unwrap();
    restore_from(&snapshot, &target).await.unwrap();
    let after = target.metadata().unwrap();
    assert_eq!(after.uid(), before.uid());
    assert_eq!(after.gid(), before.gid());
    assert_eq!(after.mode() & 0o7777, before.mode() & 0o7777);
    let restored = SqliteInventory::open(&target).await.unwrap();
    assert_eq!(restored.list_servers().await.unwrap().len(), 1);
    let billing = restored
        .get_server_metered_billing(&vpnctl_core::ServerId("de".into()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(billing.monthly_estimate_micros, 7_123_456);
    assert_eq!(billing.hourly_rate_micros, None);
    assert_eq!(billing.cadence, crate::MeteredBillingCadence::TenMinutes);
    assert_eq!(billing.currency, "EUR");
    assert_eq!(
        restored
            .get_server_subscription_audience(&vpnctl_core::ServerId("de".into()))
            .await
            .unwrap(),
        crate::ServerSubscriptionAudience::Restricted(Some(vpnctl_core::UserId("alice".into())))
    );
    restored.close().await;
}

async fn populated_snapshot() -> (tempfile::TempDir, std::path::PathBuf) {
    use vpnctl_core::{KernelId, ProtocolId, Server, ServerId, User, UserId};
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&db).await.unwrap();
    inv.add_user(&User {
        id: UserId("alice".into()),
        uuid: "11111111-1111-1111-1111-111111111111".into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    })
    .await
    .unwrap();
    inv.regenerate_sub_token(&UserId("alice".into()))
        .await
        .unwrap();
    inv.add_server(&Server {
        id: ServerId("de".into()),
        address: "1.2.3.4".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    })
    .await
    .unwrap();
    inv.set_server_metered_billing(
        &ServerId("de".into()),
        &crate::ServerMeteredBillingInput {
            currency: "EUR".into(),
            monthly_estimate_micros: 7_123_456,
            hourly_rate_micros: None,
            cadence: crate::MeteredBillingCadence::TenMinutes,
        },
    )
    .await
    .unwrap();
    inv.grant(&UserId("alice".into()), &ServerId("de".into()))
        .await
        .unwrap();
    inv.set_server_subscription_audience(&ServerId("de".into()), Some(&UserId("alice".into())))
        .await
        .unwrap();

    let snap = snapshot_now(&inv, dir.path()).await.unwrap();
    (dir, snap)
}

#[tokio::test]
async fn verify_snapshot_fails_when_snapshot_is_from_newer_binary() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("inv.db");
    let inv = SqliteInventory::open(&db).await.unwrap();
    let snap = snapshot_now(&inv, dir.path()).await.unwrap();
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&snap))
        .await
        .unwrap();
    let max_version: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM _sqlx_migrations")
            .fetch_one(&pool)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO _sqlx_migrations
         (version, description, installed_on, success, checksum, execution_time)
         VALUES (?, 'fake_future_migration', '2030-01-01T00:00:00Z', 1, X'00', 0)",
    )
    .bind(max_version + 1)
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;

    let report = verify_snapshot(&snap).await.unwrap();
    let mig_check = report
        .checks
        .iter()
        .find(|c| c.name == "schema_migrations_match_binary")
        .expect("schema_migrations_match_binary check must be present");
    assert_eq!(
        mig_check.status,
        CheckStatus::Fail,
        "snapshot from newer binary should Fail at migration replay, got: {mig_check:?}"
    );
    assert!(
        mig_check.detail.contains("migration replay failed"),
        "Fail detail should explain it was a migration replay failure, got: {}",
        mig_check.detail
    );
    assert_eq!(report.overall, CheckStatus::Fail);
    assert!(
        !report
            .checks
            .iter()
            .any(|c| c.name == "users_present" || c.name == "servers_present"),
        "data checks must short-circuit on migration failure; got {:?}",
        report.checks
    );
}

#[tokio::test]
async fn restore_rejects_foreign_sqlite_without_replacing_target() {
    for schema in [
        "CREATE TABLE foreign_data (id INTEGER)",
        "CREATE TABLE users (id TEXT); CREATE TABLE servers (id TEXT)",
        "CREATE TABLE _sqlx_migrations (version INTEGER)",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let snapshot = dir.path().join("foreign.db");
        let pool = sqlx::sqlite::SqlitePoolOptions::new()
            .connect_with(
                sqlx::sqlite::SqliteConnectOptions::new()
                    .filename(&snapshot)
                    .create_if_missing(true),
            )
            .await
            .unwrap();
        sqlx::raw_sql(schema).execute(&pool).await.unwrap();
        pool.close().await;
        let target = dir.path().join("inv.db");
        std::fs::write(&target, b"original target").unwrap();
        let err = restore_from(&snapshot, &target).await.unwrap_err();
        assert!(err.to_string().contains("not a vpnctl backup"), "{err}");
        assert_eq!(std::fs::read(&target).unwrap(), b"original target");
    }
}

#[tokio::test]
async fn foreign_key_violations_fail_verification_and_block_restore() {
    let (dir, snapshot) = populated_snapshot().await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(
            sqlx::sqlite::SqliteConnectOptions::new()
                .filename(&snapshot)
                .foreign_keys(false),
        )
        .await
        .unwrap();
    sqlx::query("UPDATE grants SET user_id = 'missing-parent'")
        .execute(&pool)
        .await
        .unwrap();
    pool.close().await;
    let report = verify_snapshot(&snapshot).await.unwrap();
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "foreign_key_check")
        .expect("foreign_key_check must be present");
    assert_eq!(check.status, CheckStatus::Fail, "{report:?}");
    assert_eq!(report.overall, CheckStatus::Fail, "{report:?}");

    let target = dir.path().join("restored.db");
    std::fs::write(&target, b"original inventory").unwrap();
    let err = restore_from(&snapshot, &target).await.unwrap_err();
    assert!(err.to_string().contains("foreign_key_check"), "{err}");
    assert_eq!(std::fs::read(&target).unwrap(), b"original inventory");
    assert!(!dir.path().read_dir().unwrap().any(|entry| {
        entry
            .unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".vpnctl-stage-")
    }));
}

#[tokio::test]
async fn verify_snapshot_fails_on_integrity_violation_without_changing_snapshot() {
    let (_dir, snap) = populated_snapshot().await;
    let pool = sqlx::sqlite::SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(sqlx::sqlite::SqliteConnectOptions::new().filename(&snap))
        .await
        .unwrap();
    sqlx::raw_sql(
        "CREATE TABLE integrity_probe (value INTEGER CHECK (value > 0));
         PRAGMA ignore_check_constraints = ON;
         INSERT INTO integrity_probe VALUES (-1)",
    )
    .execute(&pool)
    .await
    .unwrap();
    pool.close().await;
    let before = std::fs::read(&snap).unwrap();

    let report = verify_snapshot(&snap).await.unwrap();
    let check = report
        .checks
        .iter()
        .find(|c| c.name == "integrity_check")
        .expect("integrity_check must be present");
    assert_eq!(check.status, CheckStatus::Fail, "{report:?}");
    assert_eq!(report.overall, CheckStatus::Fail, "{report:?}");
    assert_eq!(report.user_count, 1);
    assert_eq!(report.server_count, 1);
    assert_eq!(std::fs::read(&snap).unwrap(), before);
}
