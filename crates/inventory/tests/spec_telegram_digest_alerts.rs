#![allow(clippy::unwrap_used, clippy::expect_used)]

use sqlx::{Connection, SqliteConnection, sqlite::SqliteConnectOptions};
use tempfile::TempDir;
use vpnctl_inventory::SqliteInventory;

async fn open(dir: &TempDir) -> SqliteInventory {
    SqliteInventory::open(&dir.path().join("inventory.db"))
        .await
        .expect("open inventory")
}

async fn connect(dir: &TempDir) -> SqliteConnection {
    SqliteConnection::connect_with(
        &SqliteConnectOptions::new().filename(dir.path().join("inventory.db")),
    )
    .await
    .expect("open independent SQLite connection")
}

async fn fire(inv: &SqliteInventory, kind: &str) -> i64 {
    inv.insert_alert_if_no_unacked(kind, None, "warning", "sample alert", None)
        .await
        .expect("insert alert")
        .expect("new alert ID")
}

#[tokio::test]
async fn digest_returns_only_eligible_open_alerts_in_descending_id_order() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    assert!(inv.telegram_digest_alerts().await.unwrap().is_empty());

    let ordinary = fire(&inv, "server.unreachable").await;
    fire(&inv, "user.sub_no_traffic").await;
    let suffix = fire(&inv, "user.sub_no_traffic_recovered").await;
    fire(&inv, "user.sub_no_traffic:").await;
    let dot = fire(&inv, "user.sub_no_traffic.sample").await;
    fire(&inv, "user.sub_no_traffic:sample:detail").await;
    let different_case = fire(&inv, "User.sub_no_traffic:sample").await;
    let different_separator = fire(&inv, "user.subXnoYtraffic:sample").await;

    for kind in ["server.singbox.restarted", "user.sub_no_traffic:acked"] {
        let id = fire(&inv, kind).await;
        assert!(inv.ack_alert(id).await.unwrap());
    }

    let mut observer = connect(&dir).await;
    let before: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut observer)
        .await
        .unwrap();

    let actual = inv.telegram_digest_alerts().await.unwrap();
    assert!(actual.iter().all(|alert| alert.acked_at.is_none()));
    let actual: Vec<_> = actual
        .iter()
        .map(|alert| (alert.id, alert.kind.as_str()))
        .collect();
    assert_eq!(
        actual,
        [
            (different_separator, "user.subXnoYtraffic:sample"),
            (different_case, "User.sub_no_traffic:sample"),
            (dot, "user.sub_no_traffic.sample"),
            (suffix, "user.sub_no_traffic_recovered"),
            (ordinary, "server.unreachable"),
        ]
    );

    let after: i64 = sqlx::query_scalar("PRAGMA data_version")
        .fetch_one(&mut observer)
        .await
        .unwrap();
    assert_eq!(
        after, before,
        "digest must leave the database and audit unchanged"
    );
}

#[tokio::test]
async fn digest_caps_results_after_excluding_newer_alerts() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    let oldest = fire(&inv, "server.eligible:oldest").await;
    let mut expected = Vec::new();
    for index in 0..50 {
        expected.push(fire(&inv, &format!("server.eligible:{index}")).await);
    }
    expected.reverse();

    for index in 0..55 {
        fire(&inv, &format!("user.sub_no_traffic:sample-{index}")).await;
    }
    let acknowledged = fire(&inv, "server.eligible:acknowledged").await;
    assert!(inv.ack_alert(acknowledged).await.unwrap());

    let actual: Vec<_> = inv
        .telegram_digest_alerts()
        .await
        .unwrap()
        .into_iter()
        .map(|alert| alert.id)
        .collect();
    assert!(
        !actual.contains(&oldest),
        "the 51st eligible alert is over the cap"
    );
    assert_eq!(actual, expected);
}

#[tokio::test]
async fn digest_propagates_database_query_failure() {
    let dir = TempDir::new().unwrap();
    let inv = open(&dir).await;
    fire(&inv, "server.unreachable").await;
    assert_eq!(inv.telegram_digest_alerts().await.unwrap().len(), 1);

    let mut connection = connect(&dir).await;
    sqlx::query("DROP TABLE admin_alerts")
        .execute(&mut connection)
        .await
        .expect("drop alert table in the temporary inventory");

    assert!(inv.telegram_digest_alerts().await.is_err());
}
