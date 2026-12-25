#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use chrono::{TimeZone, Utc};
use tempfile::TempDir;
use vpnctl_core::{Server, ServerId};
use vpnctl_inventory::{NodeHealthRow, SqliteInventory};

use super::diff::*;
use super::fingerprint_drift::*;
use super::poller::*;
use super::remediation::*;
use super::specialized_checks::*;

#[allow(clippy::too_many_arguments)]
fn row(
    mins_ago: i64,
    sb: Option<bool>,
    f2b: Option<bool>,
    disk_u: Option<u64>,
    disk_t: Option<u64>,
    mem_a: Option<u64>,
    mem_t: Option<u64>,
    log_b: Option<u64>,
) -> NodeHealthRow {
    NodeHealthRow {
        sample_seq: None,
        sample_id: None,
        ts: Utc.with_ymd_and_hms(2026, 5, 17, 22, 0, 0).unwrap()
            - chrono::Duration::minutes(mins_ago),
        server_id: ServerId("test".into()),
        sing_box_active: sb,
        fail2ban_active: f2b,
        disk_used_mib: disk_u,
        disk_total_mib: disk_t,
        mem_available_mib: mem_a,
        mem_total_mib: mem_t,
        load_1min_x100: None,
        listening_ports_json: None,
        sing_box_log_bytes: log_b,
        kernel_versions_json: None,
        nic_iface: None,
        nic_rx_bytes: None,
        nic_tx_bytes: None,
        sing_box_nrestarts: None,
    }
}

#[test]
fn diff_rows_singbox_down_fires_critical() {
    let prev = row(10, Some(true), None, None, None, None, None, None);
    let cur = row(0, Some(false), None, None, None, None, None, None);
    let evs = diff_rows(&prev, &cur);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].kind, "server.singbox.down");
    assert_eq!(evs[0].severity, "critical");
    assert!(evs[0].summary.contains("sing-box"));
}

async fn fresh_inv() -> (TempDir, SqliteInventory) {
    let dir = TempDir::new().unwrap();
    let inv = SqliteInventory::open(&dir.path().join("inv.db"))
        .await
        .unwrap();
    (dir, inv)
}

fn probeable_server(id: &str) -> Server {
    Server {
        id: ServerId(id.into()),
        address: "127.0.0.1".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![vpnctl_core::KernelId("sing-box".into())],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

async fn record_singbox_health(inv: &SqliteInventory, server_id: &ServerId, active: bool) {
    inv.record_node_health(
        server_id,
        Some(active),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
    .await
    .unwrap();
    tokio::time::sleep(Duration::from_millis(10)).await;
}

#[test]
fn pin_is_present_false_when_pinned_key_absent_from_partial_scan() {
    let pinned = "SHA256:Jl4XlKj9/e2igS3EoZmKshf5x6UqkWRjqoEavJaizp4";
    let served = vec!["SHA256:szQm1QS8dN6awI29eG1hLbKah/156RmJV1EpNFqlNwc".to_string()];
    assert!(!pin_is_present(pinned, &served));
}

#[test]
fn decide_drift_fires_when_pin_absent_from_every_successful_scan() {
    let pinned = "SHA256:OLDoldOLDoldOLDoldOLDoldOLDoldOLDoldOLDoldOL";
    let newkey = "SHA256:NEWnewNEWnewNEWnewNEWnewNEWnewNEWnewNEWnewNE";
    let attempts = vec![
        Some(vec![newkey.to_string()]),
        None,
        Some(vec![newkey.to_string()]),
    ];
    assert_eq!(
        decide_drift(pinned, &attempts),
        DriftDecision::Drift {
            observed: vec![newkey.to_string()]
        }
    );
}

#[test]
fn remediation_plan_is_fixed_and_only_covers_approved_conditions() {
    assert_eq!(
        Remediation::for_kind("server.singbox.down"),
        Some(Remediation::RestartSingbox)
    );
    assert_eq!(
        Remediation::for_kind("server.fail2ban.down"),
        Some(Remediation::StartFail2ban)
    );
    assert_eq!(
        Remediation::for_kind("server.disk.pressure"),
        Some(Remediation::CleanDisk)
    );
    assert_eq!(
        Remediation::for_kind("server.singbox.log.too_big"),
        Some(Remediation::RotateSingboxLog)
    );
    assert_eq!(Remediation::for_kind("server.mem.pressure"), None);

    let disk = Remediation::CleanDisk.command();
    assert!(disk.contains("logrotate -f /etc/logrotate.d/sing-box"));
    assert!(disk.contains("journalctl --vacuum-time=14d"));
    assert!(disk.contains("apt-get clean"));
    assert!(disk.contains(r#"[ "$pct" -lt 85 ]"#));
    assert!(!disk.contains("rm -"));
}

#[test]
fn remediation_requires_a_verified_healthy_probe() {
    let mut probe = crate::node_probe::Probe {
        sing_box_active: Some(true),
        fail2ban_active: Some(true),
        disk_used_mib: Some(84),
        disk_total_mib: Some(100),
        sing_box_log_bytes: Some(SINGBOX_LOG_TRIGGER_BYTES - 1),
        ..Default::default()
    };
    assert!(Remediation::RestartSingbox.verified_by(&probe));
    assert!(Remediation::StartFail2ban.verified_by(&probe));
    assert!(Remediation::CleanDisk.verified_by(&probe));
    assert!(Remediation::RotateSingboxLog.verified_by(&probe));

    probe.sing_box_active = Some(false);
    probe.fail2ban_active = None;
    probe.disk_used_mib = Some(85);
    probe.sing_box_log_bytes = Some(SINGBOX_LOG_TRIGGER_BYTES);
    assert!(!Remediation::RestartSingbox.verified_by(&probe));
    assert!(!Remediation::StartFail2ban.verified_by(&probe));
    assert!(!Remediation::CleanDisk.verified_by(&probe));
    assert!(!Remediation::RotateSingboxLog.verified_by(&probe));
}

#[tokio::test]
async fn remediation_holds_deploy_guard_and_uses_current_server() {
    let (_dir, inv) = fresh_inv().await;
    let server = probeable_server("remediation-current");
    inv.add_server(&server).await.unwrap();
    record_singbox_health(&inv, &server.id, false).await;
    inv.update_server_address(&server.id, "192.0.2.42", 2222, "admin")
        .await
        .unwrap();

    let (guard, current) = prepare_remediation(&inv, &server.id, Remediation::RestartSingbox)
        .await
        .expect("enabled kernel with a current failure is eligible");
    assert_eq!(current.address, "192.0.2.42");
    assert_eq!(current.ssh_port, 2222);
    assert_eq!(current.ssh_user, "admin");
    assert!(crate::wizard_bootstrap::DeployGuard::try_acquire(&server.id.0).is_none());
    assert!(
        vpnctl_inventory::NodeOperationLock::try_acquire(&server.id.0)
            .unwrap()
            .is_none()
    );
    drop(guard);
    assert!(crate::wizard_bootstrap::DeployGuard::try_acquire(&server.id.0).is_some());
}
