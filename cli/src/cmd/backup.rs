//! `vpnctl backup …` and `vpnctl restore <snapshot>` — the CLI side
//! of Phase C-4.
//!
//! # When the CLI matters vs the web
//!
//! `The web admin UI is the ONLY operator surface` (AGENTS.md) — and indeed the
//! Settings page covers the everyday cases (list snapshots, take a
//! snapshot now, download for off-site copy). The CLI exists for the
//! one case that fundamentally can't go through the web:
//!
//!   * **Restore.** The daemon owns the open `inv.db` handle + WAL.
//!     Replacing the file while the daemon is running causes
//!     undefined behaviour (silent corruption is the failure mode).
//!     So restore demands: stop daemon → CLI swaps the file → start
//!     daemon. That's an SSH session by definition.
//!
//! Backup `snapshot` / `list` / `prune` are mirrored here as
//! quality-of-life helpers (the same operator may want to script a
//! cron job that copies the newest snapshot to a remote host, or
//! verify retention from a non-browser context).
//!
//! All commands read the canonical backup dir from the
//! `VPNCTLD_BACKUP_DIR` env var, falling back to
//! `vpnctl_inventory::DEFAULT_BACKUP_DIR`. The daemon's systemd unit
//! sets the env var when there's a non-default install layout; the
//! CLI honours it so backup commands see the same snapshots as the
//! daemon and web UI.

use std::path::PathBuf;

use clap::Subcommand;

use crate::OutputFormat;
use crate::ui;
use vpnctl_core::humanize::format_size_bytes;
use vpnctl_inventory::{
    SqliteInventory, backup_dir_from_env, list_snapshots, prune_snapshots, snapshot_now,
};

#[derive(Subcommand, Debug)]
pub(crate) enum BackupCmd {
    /// Take a snapshot now. Mirrors the web `snapshot now` button.
    Snapshot,
    /// List snapshots in the configured backup directory, newest first.
    List,
    /// Apply the default retention policy: keep 24 hourly plus 30
    /// daily plus 12 monthly snapshots; remove everything else.
    /// Mirrors what the daemon scheduler does at the end of every
    /// tick.
    Prune,
}

pub(crate) async fn run(
    cmd: BackupCmd,
    db: Option<PathBuf>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let dir = backup_dir_from_env();
    match cmd {
        BackupCmd::Snapshot => {
            let db_path = ui::resolve_db_path(db)?;
            let inv = SqliteInventory::open(&db_path).await?;
            let snap = snapshot_now(&inv, &dir).await?;
            match output {
                OutputFormat::Text => println!("snapshot written: {}", snap.display()),
                OutputFormat::Json => println!(
                    "{}",
                    serde_json::json!({"snapshot": snap.display().to_string()})
                ),
            }
            Ok(())
        }
        BackupCmd::List => {
            let list = list_snapshots(&dir)?;
            match output {
                OutputFormat::Text => {
                    if list.is_empty() {
                        println!("(no snapshots in {})", dir.display());
                    } else {
                        println!("{:<32}  {:>10}  file", "created (UTC)", "size");
                        for snap in &list {
                            println!(
                                "{:<32}  {:>10}  {}",
                                snap.created.as_deref().unwrap_or("?"),
                                format_size_bytes(snap.size_bytes),
                                snap.path.display()
                            );
                        }
                    }
                }
                OutputFormat::Json => {
                    let arr: Vec<_> = list
                        .iter()
                        .map(|s| {
                            serde_json::json!({
                                "created": s.created,
                                "file_name": s.file_name,
                                "path": s.path.display().to_string(),
                                "size_bytes": s.size_bytes,
                            })
                        })
                        .collect();
                    println!("{}", serde_json::Value::Array(arr));
                }
            }
            Ok(())
        }
        BackupCmd::Prune => {
            let removed = prune_snapshots(&dir, vpnctl_inventory::Retention::default())?;
            match output {
                OutputFormat::Text => {
                    println!("pruned {removed} snapshot(s) in {}", dir.display());
                }
                OutputFormat::Json => {
                    println!(
                        "{}",
                        serde_json::json!({"removed": removed, "dir": dir.display().to_string()})
                    );
                }
            }
            Ok(())
        }
    }
}

/// `vpnctl restore <snapshot>` — atomic swap of the snapshot file
/// over the live `inv.db`. Daemon MUST be stopped first; we don't
/// try to detect that (no good cross-platform way) — the operator
/// follows the documented sequence:
///
///   1. `sudo systemctl stop vpnctld`
///   2. `vpnctl restore /var/lib/vpnctl/backups/inv.db.<ts>.bak`
///   3. `sudo systemctl start vpnctld`
pub(crate) async fn run_restore(
    snapshot: PathBuf,
    db: Option<PathBuf>,
    output: OutputFormat,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db)?;
    if !snapshot.exists() {
        anyhow::bail!("snapshot not found: {}", snapshot.display());
    }
    vpnctl_inventory::restore_from(&snapshot, &db_path).await?;
    match output {
        OutputFormat::Text => {
            println!(
                "ok — restored {} -> {}",
                snapshot.display(),
                db_path.display()
            );
            println!("now run `sudo systemctl start vpnctld` to bring the daemon back up");
        }
        OutputFormat::Json => {
            println!(
                "{}",
                serde_json::json!({
                    "restored_from": snapshot.display().to_string(),
                    "db_path": db_path.display().to_string(),
                })
            );
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn restore_docs_distinguish_snapshots_from_encrypted_bundles() {
        let doc = include_str!("../../../docs/specs/backup-restore.md");
        assert!(doc.contains("vpnctl restore <snapshot>"));
        assert!(doc.contains("vpnctl --db /var/lib/vpnctl/inv.db restore <snapshot>"));
        assert!(!doc.contains("vpnctl restore <bundle>"));
        assert!(doc.contains("scripts/vpnctl-restore.sh <archive.tar.zst.age>"));
        assert!(doc.contains("vpnctl-snap/inv.db"));
    }

    #[test]
    fn backup_docs_separate_snapshot_and_bundle_retention() {
        let doc = include_str!("../../../docs/specs/backup-restore.md");
        let snapshots = doc
            .split_once("### Daemon SQLite snapshots")
            .unwrap()
            .1
            .split_once("### Daily encrypted disaster-recovery bundles")
            .unwrap();
        assert!(snapshots.0.contains("VACUUM INTO"));
        assert!(snapshots.0.contains("runs hourly"));
        assert!(snapshots.0.contains("24 newest snapshots"));
        assert!(snapshots.0.contains("last-verified.db"));
        assert!(!snapshots.0.contains("vpnctl-backup.sh"));
        assert!(snapshots.1.contains("scripts/vpnctl-backup.sh"));
        assert!(snapshots.1.contains("00:00 UTC daily"));
        assert!(snapshots.1.contains("RETENTION_DAYS` (default 14)"));
        assert!(snapshots.1.contains("OFFSITE_RETENTION_DAYS` (default 30)"));
        assert!(
            include_str!("../../../README.md")
                .contains("[backup/restore contract](docs/specs/backup-restore.md)")
        );
        assert!(
            include_str!("../../../docs/specs/commercial-operations.md")
                .contains("[backup/restore contract](backup-restore.md)")
        );
    }

    #[tokio::test]
    async fn run_restore_rejects_encrypted_bundle_without_replacing_inventory() {
        let dir = TempDir::new().unwrap();
        let bundle = dir.path().join("archive.tar.zst.age");
        std::fs::write(&bundle, b"age-encryption.org/v1\nnot a SQLite snapshot").unwrap();
        let db = dir.path().join("inv.db");
        std::fs::write(&db, b"unchanged inventory").unwrap();

        assert!(
            run_restore(bundle, Some(db.clone()), OutputFormat::Json)
                .await
                .is_err()
        );
        assert_eq!(std::fs::read(db).unwrap(), b"unchanged inventory");
    }

    #[tokio::test]
    async fn run_snapshot_honors_backup_directory_override() {
        const CHILD: &str = "VPNCTL_BACKUP_CLI_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let dir = TempDir::new().unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "cmd::backup::tests::run_snapshot_honors_backup_directory_override",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .env("VPNCTLD_BACKUP_DIR", dir.path().join("custom backups"))
                .status()
                .unwrap();
            assert!(status.success());
            let snapshots = list_snapshots(&dir.path().join("custom backups")).unwrap();
            assert_eq!(snapshots.len(), 1, "child did not create its snapshot");
            return;
        }
        let dir = TempDir::new().unwrap();
        run(
            BackupCmd::Snapshot,
            Some(dir.path().join("inv.db")),
            OutputFormat::Json,
        )
        .await
        .unwrap();
        let snapshots = list_snapshots(&backup_dir_from_env()).unwrap();
        assert_eq!(snapshots.len(), 1);
        assert!(snapshots[0].path.exists());
    }

    #[tokio::test]
    async fn run_snapshot_and_restore_uses_resolved_db_path() {
        let dir = TempDir::new().unwrap();
        let db_path = dir.path().join("inv.db");
        let backup_dir = dir.path().join("backups");
        std::fs::create_dir_all(&backup_dir).unwrap();

        let inv = SqliteInventory::open(&db_path).await.unwrap();
        inv.add_user(&vpnctl_core::User {
            id: vpnctl_core::UserId("alice".into()),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        drop(inv);

        let snap = vpnctl_inventory::snapshot_now(
            &SqliteInventory::open(&db_path).await.unwrap(),
            &backup_dir,
        )
        .await
        .unwrap();
        assert!(snap.exists());

        let restored_db = dir.path().join("restored.db");
        run_restore(snap, Some(restored_db.clone()), OutputFormat::Json)
            .await
            .unwrap();
        assert!(restored_db.exists());

        let restored_inv = SqliteInventory::open(&restored_db).await.unwrap();
        let user = restored_inv
            .get_user(&vpnctl_core::UserId("alice".into()))
            .await
            .unwrap();
        assert!(user.is_some());
    }
}
