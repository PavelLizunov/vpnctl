use std::collections::HashSet;
use std::future::Future;
use std::time::Duration;

use vpnctl_core::{PinnedJumpRoute, Server, ServerId, SshTransport};
use vpnctl_inventory::SqliteInventory;

use super::{FailState, ProbeOutcome, UnreachableTransition};
use crate::alert_text::server_context::{ServerContext, TELEGRAM_GEO};
use crate::alert_text::{self, is_panel_only, row_payload, row_subject};
use crate::i18n::{Locale, tr};

const MAX_SECONDARY_VANTAGE_HOPS: usize = 2;
const SECONDARY_VANTAGE_TIMEOUT_SECS: u64 = 12;

#[derive(Debug, Clone, PartialEq, Eq)]
struct SecondaryVantage {
    reachable: bool,
    via_server_id: Option<String>,
    via_label: Option<String>,
    checked_hops: usize,
}

impl SecondaryVantage {
    fn to_json(&self) -> serde_json::Value {
        serde_json::json!({
            "reachable": self.reachable,
            "via_server_id": self.via_server_id,
            "via_label": self.via_label,
            "checked_hops": self.checked_hops,
        })
    }
}

fn select_secondary_vantage_candidates(
    server: &Server,
    all_servers: &[Server],
    unreachable_ids: &HashSet<ServerId>,
) -> Vec<(Server, PinnedJumpRoute)> {
    let mut candidates: Vec<&Server> = all_servers
        .iter()
        .filter(|cand| {
            cand.id != server.id
                && cand.address != server.address
                && Some(&cand.id) != server.jump_via.as_ref()
                && cand.jump_via.is_none()
                && !unreachable_ids.contains(&cand.id)
        })
        .collect();
    candidates.sort_by(|a, b| a.id.0.cmp(&b.id.0));

    let mut out = Vec::new();
    for cand in candidates {
        let mut probe_target = server.clone();
        probe_target.jump_via = Some(cand.id.clone());
        if let Ok(Some(route)) = vpnctl_inventory::resolve_jump_host(&probe_target, Some(cand)) {
            out.push((cand.clone(), route));
            if out.len() >= MAX_SECONDARY_VANTAGE_HOPS {
                break;
            }
        }
    }
    out
}

async fn verify_secondary_vantage_with_probe<F, Fut>(
    inv: &SqliteInventory,
    server: &Server,
    mut probe_hop: F,
) -> Option<SecondaryVantage>
where
    F: FnMut(&Server, PinnedJumpRoute) -> Fut,
    Fut: Future<Output = bool>,
{
    if inv.maintenance_paused(&server.id).await.ok()? {
        return None;
    }
    let all_servers = inv.list_scheduled_servers().await.ok()?;
    let mut unreachable_ids = HashSet::new();
    for cand in &all_servers {
        if cand.id != server.id
            && inv
                .has_unacked_alert("server.unreachable", Some(&cand.id))
                .await
                .unwrap_or(false)
        {
            unreachable_ids.insert(cand.id.clone());
        }
    }
    let candidates = select_secondary_vantage_candidates(server, &all_servers, &unreachable_ids);
    if candidates.is_empty() {
        return None;
    }

    let mut checked_hops = 0usize;
    for (hop, route) in candidates {
        checked_hops += 1;
        if probe_hop(&hop, route).await {
            let via_label =
                crate::handlers::admin::helpers::operator_server_title(&hop.address, &hop.hoster);
            tracing::info!(
                target = "vpnctld::node_probe",
                server = %server.id.0,
                via = %hop.id.0,
                "secondary-vantage SSH probe confirmed target is alive; suppressing immediate Telegram page"
            );
            return Some(SecondaryVantage {
                reachable: true,
                via_server_id: Some(hop.id.0),
                via_label: Some(via_label),
                checked_hops,
            });
        }
    }

    Some(SecondaryVantage {
        reachable: false,
        via_server_id: None,
        via_label: None,
        checked_hops,
    })
}

async fn verify_secondary_vantage(
    inv: &SqliteInventory,
    server: &Server,
) -> Option<SecondaryVantage> {
    let key_path = crate::app::deploy_key_path();
    if !key_path.exists() {
        return None;
    }
    verify_secondary_vantage_with_probe(inv, server, move |_hop, route| {
        let key_path = key_path.clone();
        let target = server.clone();
        async move {
            let ssh = crate::ssh_subprocess::SubprocessSshTransport::new(
                target.address,
                target.ssh_user,
                key_path,
            )
            .with_cancellable_monitoring()
            .port(target.ssh_port)
            .trusted_fingerprint(target.trusted_host_fingerprint)
            .with_jump(Some(route))
            .timeout(Duration::from_secs(SECONDARY_VANTAGE_TIMEOUT_SECS));
            ssh.exec("true").await.is_ok()
        }
    })
    .await
}

pub async fn dispatch_alerts(
    inv: &SqliteInventory,
    server: &vpnctl_core::Server,
    outcome: &ProbeOutcome,
    fail_state: &mut FailState,
) {
    dispatch_alerts_inner(inv, server, outcome, fail_state, None).await;
}

async fn dispatch_alerts_inner(
    inv: &SqliteInventory,
    server: &vpnctl_core::Server,
    outcome: &ProbeOutcome,
    fail_state: &mut FailState,
    secondary_override: Option<Option<SecondaryVantage>>,
) {
    let mut transition = fail_state.observe(&server.id, outcome);
    if matches!(outcome, ProbeOutcome::Ok(_)) {
        match inv
            .has_unacked_alert("server.unreachable", Some(&server.id))
            .await
        {
            Ok(true) => transition = UnreachableTransition::Recovered,
            Ok(false) => {}
            Err(e) => tracing::warn!(
                target = "vpnctld::node_probe",
                server = %server.id.0,
                error = %e,
                "could not read open server.unreachable alert"
            ),
        }
    }
    match transition {
        UnreachableTransition::BecameUnreachable {
            consecutive_failures,
            threshold,
        }
        | UnreachableTransition::StillUnreachable {
            consecutive_failures,
            threshold,
        } => {
            let already_open = inv
                .has_unacked_alert("server.unreachable", Some(&server.id))
                .await
                .unwrap_or(false);
            if already_open {
                return;
            }
            let reason = match outcome {
                ProbeOutcome::SshFailed(msg) => msg.as_str(),
                _ => "unknown",
            };
            let ssh_jump = match &server.jump_via {
                Some(id) => inv.get_server(id).await.ok().flatten().map(|hop| {
                    crate::handlers::admin::helpers::operator_server_title(
                        &hop.address,
                        &hop.hoster,
                    )
                }),
                None => None,
            };
            let secondary = match secondary_override {
                Some(v) => v,
                None => verify_secondary_vantage(inv, server).await,
            };
            let mut payload_val = serde_json::json!({
                "consecutive_failures": consecutive_failures,
                "threshold": threshold,
                "last_ssh_error": reason,
                "ssh_jump": ssh_jump,
                "ssh_user": server.ssh_user,
                "ssh_port": server.ssh_port,
                "ip": server.address,
            });
            if let (Some(sec), Some(map)) = (&secondary, payload_val.as_object_mut()) {
                map.insert("secondary_vantage".into(), sec.to_json());
            }
            let payload = payload_val.to_string();

            let summary = match &secondary {
                Some(sec) if sec.reachable => format!(
                    "{consecutive_failures} consecutive SSH probes failed on the configured route, but the server is reachable via {}.",
                    sec.via_label.as_deref().unwrap_or("a backup server")
                ),
                Some(sec) if sec.checked_hops > 0 => format!(
                    "{consecutive_failures} consecutive SSH probes failed on both the configured route and a backup vantage node."
                ),
                _ => format!(
                    "{consecutive_failures} consecutive SSH probes failed. VPN traffic may still be flowing."
                ),
            };
            match inv
                .insert_alert_if_no_unacked(
                    "server.unreachable",
                    Some(&server.id),
                    "warning",
                    &summary,
                    Some(&payload),
                )
                .await
            {
                Ok(Some(id)) => {
                    audit_alert_fire(inv, &server.id, id, "server.unreachable", &summary).await;
                    push_alert(
                        inv,
                        "server.unreachable",
                        "warning",
                        AlertSubject::Server(&server.id),
                        &payload_val,
                        Some(id),
                    )
                    .await;
                }
                Ok(None) => {}
                Err(e) => tracing::warn!(
                    target = "vpnctld::node_probe",
                    server = %server.id.0,
                    error = %e,
                    "insert server.unreachable alert failed"
                ),
            }
        }
        UnreachableTransition::Recovered => {
            recover_alert(
                inv,
                "server.unreachable",
                "server.unreachable",
                &serde_json::json!({ "ip": server.address }),
                &server.id,
                None,
            )
            .await;
            auto_ack(
                inv,
                &server.id,
                "server.unreachable",
                "probe succeeded after consecutive failures",
            )
            .await;
        }
        UnreachableTransition::NoChange => {}
    }

    if let ProbeOutcome::Ok(probe) = outcome {
        match probe.fail2ban_self_banned {
            Some(true) => {
                let banned_list = probe.fail2ban_banned_ips.clone().unwrap_or_default();
                let our_ip = probe.probe_source_ip.clone().unwrap_or_default();
                let ban_count_other = banned_list.len().saturating_sub(1);
                let payload_val = serde_json::json!({
                    "our_ip": our_ip,
                    "fail2ban_banned_ips": banned_list,
                    "ban_count_other": ban_count_other,
                });
                let payload = payload_val.to_string();

                let summary = format!(
                    "daemon's outbound IP {our_ip} is in fail2ban's banned list for sshd. \
                     Daemon can't self-recover — use the hoster's console / KVM to run \
                     `fail2ban-client set sshd unbanip {our_ip}` (the next probe \
                     auto-clears this alert)."
                );
                match inv
                    .insert_alert_if_no_unacked(
                        "server.fail2ban.banned_self",
                        Some(&server.id),
                        "critical",
                        &summary,
                        Some(&payload),
                    )
                    .await
                {
                    Ok(Some(id)) => {
                        audit_alert_fire(
                            inv,
                            &server.id,
                            id,
                            "server.fail2ban.banned_self",
                            &summary,
                        )
                        .await;
                        push_alert(
                            inv,
                            "server.fail2ban.banned_self",
                            "critical",
                            AlertSubject::Server(&server.id),
                            &payload_val,
                            Some(id),
                        )
                        .await;
                    }
                    Ok(None) => {}
                    Err(e) => tracing::warn!(
                        target = "vpnctld::node_probe",
                        server = %server.id.0,
                        error = %e,
                        "insert server.fail2ban.banned_self alert failed"
                    ),
                }
            }
            Some(false) => {
                auto_ack(
                    inv,
                    &server.id,
                    "server.fail2ban.banned_self",
                    "outbound IP no longer in fail2ban-client status sshd banned list",
                )
                .await;
            }
            None => {}
        }
    }
}

pub(crate) async fn audit_alert_fire(
    inv: &SqliteInventory,
    server_id: &ServerId,
    alert_id: i64,
    kind: &str,
    summary: &str,
) {
    if let Err(e) = inv
        .audit(
            "vpnctld",
            "alert.fire",
            Some(&server_id.0),
            Some(&serde_json::json!({
                "alert_id": alert_id,
                "kind": kind,
                "summary": summary,
            })),
        )
        .await
    {
        tracing::warn!(
            target = "vpnctld::node_probe",
            kind = kind,
            server = %server_id.0,
            error = %e,
            "audit_log row for alert.fire failed; alert row is still in admin_alerts"
        );
    }
}

#[derive(Clone, Copy)]
pub(crate) enum AlertSubject<'a> {
    Server(&'a ServerId),
    Text(&'a str),
}

async fn telegram_alert_text(
    inv: &SqliteInventory,
    kind: &str,
    severity: &str,
    subject: AlertSubject<'_>,
    payload: &serde_json::Value,
    loc: Locale,
    at: chrono::DateTime<chrono::Utc>,
) -> String {
    let rendered = match subject {
        AlertSubject::Server(id) => {
            let context = ServerContext::load(inv, &TELEGRAM_GEO, id).await;
            let title = context.event_title(payload, loc);
            let mut alert = alert_text::render_alert(kind, severity, &title, payload, loc);
            if kind == "server.unreachable" && severity == "warning" {
                let sec = payload.get("secondary_vantage");
                let sec_failed = sec
                    .and_then(|v| v.get("reachable"))
                    .and_then(|v| v.as_bool())
                    == Some(false)
                    && sec
                        .and_then(|v| v.get("checked_hops"))
                        .and_then(|v| v.as_u64())
                        .unwrap_or(0)
                        > 0;
                alert.body.push_str(tr(loc,
                    " No VPN bytes were recorded in the previous 15 minutes. The panel may have lost access to the counters.",
                    " За последние 15 минут панель не видела трафика VPN. Возможно, она потеряла доступ к счётчикам.",
                ));
                if !sec_failed {
                    alert.action = Some(tr(loc,
                        "Check the server in the provider console and test the VPN from another network before restarting anything.",
                        "Проверь состояние сервера у хостера и попробуй подключиться к VPN из другой сети.",
                    ).into());
                }
            }
            let details = context.telegram_details(&title, loc);
            if !details.is_empty() {
                alert.body = format!("{details}\n\n{}", alert.body);
            }
            alert
        }
        AlertSubject::Text(subject) => {
            alert_text::render_alert(kind, severity, subject, payload, loc)
        }
    };
    let time_local = crate::handlers::admin::format_local_with_pattern(at, "%d.%m %H:%M");
    alert_text::to_telegram_html(&rendered, loc, &time_local, false)
}

async fn telegram_locale(inv: &SqliteInventory) -> Locale {
    match inv.get_telegram_config().await {
        Ok(Some(cfg)) => Locale::from_lang_code(cfg.language.as_deref()),
        _ => Locale::En,
    }
}

pub(crate) async fn push_alert(
    inv: &SqliteInventory,
    kind: &str,
    severity: &str,
    subject: AlertSubject<'_>,
    payload: &serde_json::Value,
    alert_id: Option<i64>,
) {
    dispatch_immediate(
        inv,
        kind,
        severity,
        subject,
        payload,
        alert_id,
        Delivery::Send,
    )
    .await;
}

enum Delivery {
    Send,
    EditOnly(String),
    EditOrSend(String),
}

impl Delivery {
    fn recovery(resolves_kind: &str, message_id: Option<String>) -> Option<Self> {
        let edit_only = matches!(
            resolves_kind,
            "server.unreachable" | "server.quality.degraded"
        ) || resolves_kind.starts_with("protocol.assurance.failed.");
        match (message_id, edit_only) {
            (Some(id), true) => Some(Self::EditOnly(id)),
            (Some(id), false) => Some(Self::EditOrSend(id)),
            (None, true) => None,
            (None, false) => Some(Self::Send),
        }
    }
}

async fn dispatch_immediate(
    inv: &SqliteInventory,
    kind: &str,
    severity: &str,
    subject: AlertSubject<'_>,
    payload: &serde_json::Value,
    alert_id: Option<i64>,
    delivery: Delivery,
) {
    if is_panel_only(kind) {
        return;
    }
    let sink = match build_alert_sink(inv).await {
        Ok(Some(s)) => s,
        Ok(None) => return,
        Err(e) => {
            tracing::warn!(
                target = "vpnctld::alert_sink",
                error = %e,
                "build_alert_sink failed; skipping push for this alert"
            );
            return;
        }
    };

    if let Some(id) = alert_id {
        match inv
            .claim_alert_telegram_delivery(id, chrono::Utc::now(), false)
            .await
        {
            Ok(Some(_)) => {}
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target = "vpnctld::alert_sink", %error, "could not reserve alert delivery");
                return;
            }
        }
    }

    let loc = telegram_locale(inv).await;
    let text = telegram_alert_text(
        inv,
        kind,
        severity,
        subject,
        payload,
        loc,
        chrono::Utc::now(),
    )
    .await;
    let kind = kind.to_string();
    let severity = severity.to_string();
    let inv = inv.clone();
    tokio::spawn(async move {
        let sink_name = sink.name();
        let result = send_with_retry(
            sink.as_ref(),
            &kind,
            &severity,
            &text,
            &delivery,
            Duration::from_secs(30),
        )
        .await;
        if result.is_ok() {
            tracing::info!(target = "vpnctld::alert_sink", %kind, "delivered via {}", sink_name);
        }
        if let Some(aid) = alert_id {
            if let Err(error) =
                record_delivery_result(&inv, aid, 1, &result, chrono::Utc::now()).await
            {
                tracing::warn!(target = "vpnctld::alert_sink", %error, "failed to record alert delivery result");
            }
        } else if let Err(error) = result {
            tracing::warn!(target = "vpnctld::alert_sink", %kind, %error, "delivery via {} failed", sink_name);
        }
    });
}

fn telegram_retry_delay(attempts: i64) -> chrono::Duration {
    let exponent = attempts.saturating_sub(1).clamp(0, 6) as u32;
    chrono::Duration::seconds((60_i64 << exponent).min(3600))
}

async fn record_delivery_result(
    inv: &SqliteInventory,
    alert_id: i64,
    attempts: i64,
    result: &Result<Option<String>, crate::alert_sink::AlertSinkError>,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), vpnctl_inventory::SqliteInventoryError> {
    match result {
        Ok(message_id) => {
            inv.record_alert_telegram_delivery(alert_id, message_id.as_deref())
                .await
        }
        Err(error) => {
            tracing::warn!(target = "vpnctld::alert_sink", alert_id, %error, "alert delivery failed; retries depend on alert eligibility");
            inv.defer_alert_telegram_delivery(alert_id, now + telegram_retry_delay(attempts))
                .await
        }
    }
}

pub(crate) async fn retry_alert_deliveries(inv: &SqliteInventory) -> anyhow::Result<()> {
    let sink = build_alert_sink(inv).await?;
    retry_alert_deliveries_with_sink(inv, sink.as_deref(), chrono::Utc::now()).await
}

async fn retry_alert_deliveries_with_sink(
    inv: &SqliteInventory,
    sink: Option<&dyn crate::alert_sink::AlertSink>,
    now: chrono::DateTime<chrono::Utc>,
) -> anyhow::Result<()> {
    let Some(cfg) = inv
        .get_telegram_config()
        .await?
        .filter(|cfg| cfg.is_enabled())
    else {
        return Ok(());
    };
    let expired = inv.expire_alert_telegram_deliveries(now).await?;
    if expired > 0 {
        tracing::warn!(
            target = "vpnctld::alert_sink",
            expired,
            "gave up undelivered alerts after 24 hours"
        );
    }
    let Some(sink) = sink else {
        return Ok(());
    };
    let loc = crate::i18n::Locale::from_lang_code(cfg.language.as_deref());
    for alert in inv.pending_alert_telegram_deliveries(now).await? {
        let Some(attempts) = inv
            .claim_alert_telegram_delivery(alert.id, now, true)
            .await?
        else {
            continue;
        };
        let subject = match &alert.server_id {
            Some(id) => AlertSubject::Server(id),
            None => AlertSubject::Text(row_subject(&alert.kind)),
        };
        let text = telegram_alert_text(
            inv,
            &alert.kind,
            &alert.severity,
            subject,
            &row_payload(&alert),
            loc,
            alert.created_at,
        )
        .await;
        let result = sink
            .send_text(
                &alert.kind,
                &alert.severity,
                &text,
                crate::alert_text::is_silent(&alert.severity),
            )
            .await;
        record_delivery_result(inv, alert.id, attempts, &result, now).await?;
    }
    Ok(())
}

async fn send_with_retry(
    sink: &dyn crate::alert_sink::AlertSink,
    kind: &str,
    severity: &str,
    text: &str,
    delivery: &Delivery,
    retry_delay: Duration,
) -> Result<Option<String>, crate::alert_sink::AlertSinkError> {
    // Retry a failed fallback without re-editing or resending a successful
    // edit. Quiet incidents must never turn into standalone messages.
    if let Delivery::EditOrSend(mid) = delivery {
        match sink.edit_text(mid, text).await {
            Ok(()) => return Ok(Some(mid.clone())),
            Err(error) => tracing::warn!(
                target = "vpnctld::alert_sink",
                kind,
                %error,
                "recovery edit failed; sending a separate recovery"
            ),
        }
    }
    let mut retries_left = 2;
    loop {
        let result = if let Delivery::EditOnly(mid) = delivery {
            sink.edit_text(mid, text).await.map(|()| Some(mid.clone()))
        } else {
            sink.send_text(kind, severity, text, alert_text::is_silent(severity))
                .await
        };
        match result {
            Err(error) if retries_left > 0 => {
                retries_left -= 1;
                tracing::warn!(
                    target = "vpnctld::alert_sink",
                    kind,
                    retries_left,
                    %error,
                    "alert delivery failed; retrying after delay"
                );
                tokio::time::sleep(retry_delay).await;
            }
            result => return result,
        }
    }
}

/// Reconcile only the original Telegram message. Retry on a future healthy
/// sample after a transport error, a disabled sink or an interrupted receipt.
pub(crate) async fn edit_quality_recovery(
    inv: &SqliteInventory,
    server: &ServerId,
    message_id: &str,
    payload: &serde_json::Value,
) -> anyhow::Result<bool> {
    let Some(sink) = build_alert_sink(inv).await? else {
        return Ok(false);
    };
    let text = telegram_alert_text(
        inv,
        "server.quality.degraded",
        "info",
        AlertSubject::Server(server),
        payload,
        telegram_locale(inv).await,
        chrono::Utc::now(),
    )
    .await;
    sink.edit_text(message_id, &text).await?;
    Ok(true)
}

pub(crate) async fn recover_alert(
    inv: &SqliteInventory,
    recovery_kind: &str,
    resolves_kind: &str,
    payload: &serde_json::Value,
    server_id: &ServerId,
    fallback_alert_id: Option<i64>,
) {
    let message_id = match inv
        .latest_alert_message_id(resolves_kind, Some(server_id))
        .await
    {
        Ok(mid) => mid,
        Err(e) => {
            tracing::warn!(
                target = "vpnctld::alert_sink",
                resolves = %resolves_kind,
                error = %e,
                "latest_alert_message_id failed"
            );
            None
        }
    };

    let Some(delivery) = Delivery::recovery(resolves_kind, message_id) else {
        return;
    };
    dispatch_immediate(
        inv,
        recovery_kind,
        "info",
        AlertSubject::Server(server_id),
        payload,
        fallback_alert_id,
        delivery,
    )
    .await;
}

fn monitoring_label(alert: &vpnctl_inventory::AdminAlert, loc: Locale) -> Option<String> {
    if alert.severity != "warning" {
        return None;
    }
    match alert.kind.as_str() {
        "server.unreachable" => {
            let payload = row_payload(alert);
            if payload["secondary_vantage"]["reachable"].as_bool() == Some(true) {
                Some(
                    tr(
                        loc,
                        "SSH route (alive via backup)",
                        "маршрут SSH (сервер жив через резерв)",
                    )
                    .into(),
                )
            } else {
                Some(tr(loc, "SSH management", "управление по SSH").into())
            }
        }
        "server.quality.degraded" => Some(tr(loc, "connection quality", "качество связи").into()),
        kind if kind.starts_with("server.path.unavailable.") => {
            Some(tr(loc, "TCP access", "доступ по TCP").into())
        }
        kind if kind.starts_with("protocol.assurance.failed.") => {
            let payload = row_payload(alert);
            if payload["stage"] == "external_path"
                && payload["failure_code"] == "tcp_connect_failed"
            {
                kind.strip_prefix("protocol.assurance.failed.")
                    .map(alert_text::esc)
            } else {
                None
            }
        }
        _ => None,
    }
}

async fn traffic_note(inv: &SqliteInventory, id: &ServerId, loc: Locale) -> &'static str {
    let now = chrono::Utc::now();
    let mut seen = false;
    if let Ok(rows) = inv.recent_vpn_stats_for_server(id, 1).await {
        for row in rows {
            if row.ts > now || row.ts < now - chrono::Duration::minutes(15) {
                continue;
            }
            seen = true;
            if row.upload_bytes > 0 || row.download_bytes > 0 {
                return tr(
                    loc,
                    "VPN traffic recorded in the last 15 min. No restart suggested.",
                    "За 15 минут был трафик VPN. По этим проверкам перезагрузка не нужна.",
                );
            }
        }
    }
    if seen {
        tr(
            loc,
            "No VPN traffic recorded in 15 min. Test from another network.",
            "За 15 минут трафика не видно. Проверь подключение из другой сети.",
        )
    } else {
        tr(
            loc,
            "No recent samples. Check monitoring before assuming an outage.",
            "Свежих замеров нет. Сначала проверь связь панели с сервером.",
        )
    }
}

async fn digest_titles(
    inv: &SqliteInventory,
    geo: &crate::geoip::GeoLookup,
    loc: Locale,
) -> anyhow::Result<Vec<String>> {
    let alerts = inv.telegram_digest_alerts().await?;
    let contexts =
        ServerContext::load_many(inv, geo, alerts.iter().filter_map(|a| a.server_id.as_ref()))
            .await;
    let mut titles = Vec::new();
    let mut groups =
        std::collections::HashMap::<ServerId, std::collections::BTreeSet<String>>::new();
    let mut order = Vec::new();
    for a in &alerts {
        if let Some(id) = &a.server_id
            && let Some(label) = monitoring_label(a, loc)
        {
            let labels = groups.entry(id.clone()).or_default();
            if labels.is_empty() {
                order.push(id);
            }
            labels.insert(label);
            continue;
        }
        let context = a.server_id.as_ref().and_then(|id| contexts.get(id));
        let payload = row_payload(a);
        let title = a.server_id.as_ref().map(|id| {
            context.map_or_else(
                || crate::handlers::admin::helpers::operator_server_reference(id, loc),
                |ctx| ctx.event_title(&payload, loc),
            )
        });
        let subject = title.as_deref().unwrap_or_else(|| row_subject(&a.kind));
        let rendered = alert_text::render_alert(&a.kind, &a.severity, subject, &payload, loc);
        let mut line = format!("{} {}", rendered.icon, rendered.title);
        if let Some(context) = context {
            append_details(&mut line, context, subject, loc);
        }
        titles.push(line);
    }
    for id in order {
        let title = contexts.get(id).map_or_else(
            || crate::handlers::admin::helpers::operator_server_reference(id, loc),
            |ctx| ctx.operator_title(loc),
        );
        let mut line = format!("ℹ️ {}", alert_text::esc(&title));
        if let Some(ctx) = contexts.get(id) {
            append_details(&mut line, ctx, &title, loc);
        }
        let labels = groups
            .remove(id)
            .unwrap_or_default()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let scope = tr(loc, "Panel checks", "Сбои проверок из сети панели");
        let note = traffic_note(inv, id, loc).await;
        titles.push(format!("{line}\n  {scope} · {labels}. {note}"));
    }
    Ok(titles)
}

fn append_details(line: &mut String, context: &ServerContext, title: &str, loc: Locale) {
    let details = context.telegram_details(title, loc);
    if !details.is_empty() {
        line.push_str(" · ");
        line.push_str(&details);
    }
}

pub(crate) async fn send_digest(inv: &SqliteInventory, manual: bool) -> anyhow::Result<bool> {
    let Some(sink) = build_alert_sink(inv).await? else {
        return Ok(false);
    };
    let loc = match inv.get_telegram_config().await? {
        Some(cfg) => Locale::from_lang_code(cfg.language.as_deref()),
        None => Locale::En,
    };
    let titles = digest_titles(inv, &TELEGRAM_GEO, loc).await?;
    if !manual && titles.is_empty() {
        return Ok(false);
    }
    let servers = inv.list_servers().await?.len();
    let time_local =
        crate::handlers::admin::format_local_with_pattern(chrono::Utc::now(), "%d.%m %H:%M");
    let messages =
        crate::alert_text::digest::render_digest_messages(loc, servers, &titles, &time_local);
    for text in &messages {
        sink.send_text("digest", "info", text, true).await?;
    }
    tracing::info!(
        target = "vpnctld::alert_sink",
        open = titles.len(),
        "sent fleet digest"
    );
    Ok(true)
}

pub async fn build_alert_sink(
    inv: &SqliteInventory,
) -> Result<Option<Box<dyn crate::alert_sink::AlertSink>>, vpnctl_inventory::SqliteInventoryError> {
    use crate::alert_sink::TelegramSink;

    let cfg = match inv.get_telegram_config().await? {
        Some(c) if c.is_enabled() => c,
        _ => return Ok(None),
    };

    let (token, chat_id) = match (cfg.token, cfg.chat_id) {
        (Some(t), Some(c)) => (t, c),
        _ => return Ok(None),
    };

    let mut sink = match TelegramSink::from_env(token, chat_id) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(
                target = "vpnctld::alert_sink",
                error = %e,
                "TelegramSink construction failed despite is_enabled gate; transport disabled"
            );
            return Ok(None);
        }
    };

    if let Some(server_id_str) = cfg.proxy_via_server_id.as_deref() {
        let server_id = vpnctl_core::ServerId(server_id_str.to_string());
        match inv.list_servers().await {
            Ok(servers) => {
                if let Some(server) = servers.iter().find(|s| s.id == server_id) {
                    let jump = match inv.resolve_jump_host(server).await {
                        Ok(value) => value,
                        Err(error) => {
                            tracing::warn!(target = "vpnctld::alert_sink", %error, "Telegram proxy jump validation failed; transport disabled");
                            return Ok(None);
                        }
                    };
                    let key_path = crate::app::deploy_key_path();
                    let ssh = crate::ssh_subprocess::SubprocessSshTransport::new(
                        server.address.clone(),
                        server.ssh_user.clone(),
                        key_path,
                    )
                    .port(server.ssh_port)
                    .trusted_fingerprint(server.trusted_host_fingerprint.clone())
                    .with_jump(jump);
                    sink = sink.with_via_ssh(ssh);
                } else {
                    tracing::warn!(
                        target = "vpnctld::alert_sink",
                        server_id = %server_id_str,
                        "configured proxy_via_server_id no longer in inventory; \
                         transport DISABLED (operator must pick a different proxy \
                         server on /admin/settings or unset the field)"
                    );
                    return Ok(None);
                }
            }
            Err(e) => {
                tracing::warn!(
                    target = "vpnctld::alert_sink",
                    error = %e,
                    "list_servers failed while resolving proxy_via_server_id"
                );
                return Err(e);
            }
        }
    }

    Ok(Some(Box::new(sink)))
}

pub(crate) async fn auto_ack(
    inv: &SqliteInventory,
    server_id: &ServerId,
    kind: &str,
    reason: &str,
) {
    match inv.ack_open_alerts(kind, Some(server_id)).await {
        Ok(0) => {}
        Ok(n) => {
            if let Err(e) = inv
                .audit(
                    "vpnctld",
                    "alert.auto_ack",
                    Some(&server_id.0),
                    Some(&serde_json::json!({
                        "kind": kind,
                        "rows_acked": n,
                        "reason": reason,
                    })),
                )
                .await
            {
                tracing::warn!(
                    target = "vpnctld::node_probe",
                    kind = kind,
                    server = %server_id.0,
                    error = %e,
                    "audit for alert.auto_ack failed"
                );
            }
        }
        Err(e) => tracing::warn!(
            target = "vpnctld::node_probe",
            kind = kind,
            server = %server_id.0,
            error = %e,
            "ack_open_alerts failed"
        ),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[derive(Default)]
    struct FlakySink {
        calls: AtomicUsize,
        failures: usize,
        edits: AtomicUsize,
        edit_failures: usize,
    }

    #[async_trait::async_trait]
    impl crate::alert_sink::AlertSink for FlakySink {
        async fn send_text(
            &self,
            _kind: &str,
            severity: &str,
            _text: &str,
            silent: bool,
        ) -> Result<Option<String>, crate::alert_sink::AlertSinkError> {
            assert_eq!(silent, severity == "info");
            if self.calls.fetch_add(1, Ordering::SeqCst) < self.failures {
                Err(crate::alert_sink::AlertSinkError::Misconfigured)
            } else {
                Ok(Some("123".into()))
            }
        }

        async fn edit_text(
            &self,
            message_id: &str,
            text: &str,
        ) -> Result<(), crate::alert_sink::AlertSinkError> {
            assert_eq!((message_id, text), ("41", "recovered"));
            if self.edits.fetch_add(1, Ordering::SeqCst) < self.edit_failures {
                return Err(crate::alert_sink::AlertSinkError::Misconfigured);
            }
            Ok(())
        }

        fn name(&self) -> &'static str {
            "flaky"
        }
    }

    #[tokio::test]
    async fn failed_push_retries_and_returns_message_id() {
        for failures in 0..=2 {
            let sink = FlakySink {
                failures,
                ..Default::default()
            };
            let message_id = send_with_retry(
                &sink,
                "test",
                "warning",
                "test alert",
                &Delivery::Send,
                std::time::Duration::ZERO,
            )
            .await
            .unwrap();
            assert_eq!(message_id.as_deref(), Some("123"));
            assert_eq!(sink.calls.load(Ordering::SeqCst), failures + 1);
        }
    }

    #[tokio::test]
    async fn failed_push_stops_after_three_attempts() {
        let sink = FlakySink {
            failures: usize::MAX,
            ..Default::default()
        };
        assert!(
            send_with_retry(
                &sink,
                "test",
                "warning",
                "test alert",
                &Delivery::Send,
                std::time::Duration::ZERO,
            )
            .await
            .is_err()
        );
        assert_eq!(sink.calls.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn recovery_retries_only_the_allowed_operation_and_keeps_the_delivered_id() {
        for (opening_id, edit_failures, failures, edits, sends, delivered_id) in [
            (None, 0, 0, 0, 1, Some("123")),
            (Some("41"), 0, 0, 1, 0, Some("41")),
            (Some("41"), 1, 2, 1, 3, Some("123")),
            (Some("41"), 1, 3, 1, 3, None),
        ] {
            let sink = FlakySink {
                failures,
                edit_failures,
                ..Default::default()
            };
            let delivery =
                Delivery::recovery("server.singbox.down", opening_id.map(str::to_owned)).unwrap();
            let result = send_with_retry(
                &sink,
                "server.singbox.up",
                "info",
                "recovered",
                &delivery,
                Duration::ZERO,
            )
            .await;
            assert_eq!(result.is_ok(), delivered_id.is_some());
            assert_eq!(result.ok().flatten().as_deref(), delivered_id);
            assert_eq!(sink.edits.load(Ordering::SeqCst), edits);
            assert_eq!(sink.calls.load(Ordering::SeqCst), sends);
        }

        for kind in [
            "server.unreachable",
            "server.quality.degraded",
            "protocol.assurance.failed.fixture",
        ] {
            assert!(Delivery::recovery(kind, None).is_none());
            let delivery = Delivery::recovery(kind, Some("41".into())).unwrap();
            for edit_failures in [1, 3] {
                let sink = FlakySink {
                    edit_failures,
                    ..Default::default()
                };
                let result =
                    send_with_retry(&sink, kind, "info", "recovered", &delivery, Duration::ZERO)
                        .await;
                assert_eq!(result.is_ok(), edit_failures < 3);
                assert_eq!(
                    sink.edits.load(Ordering::SeqCst),
                    (edit_failures + 1).min(3)
                );
                assert_eq!(sink.calls.load(Ordering::SeqCst), 0);
            }
        }
    }

    async fn pending_delivery() -> (
        tempfile::TempDir,
        SqliteInventory,
        i64,
        chrono::DateTime<chrono::Utc>,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        inv.set_telegram_config(Some("test-token"), Some("42"), None)
            .await
            .unwrap();
        let id = inv
            .insert_alert("test", None, "warning", "test alert", None)
            .await
            .unwrap();
        let now = chrono::Utc::now();
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, now, false)
                .await
                .unwrap(),
            Some(1)
        );
        (dir, inv, id, now)
    }

    #[tokio::test]
    async fn telegram_server_context_tracks_renames_and_digest_skips_legacy_observations() {
        let (_dir, inv, _, now) = pending_delivery().await;
        let id = ServerId("demo-node".into());
        inv.add_server(&vpnctl_core::Server {
            id: id.clone(),
            address: "192.0.2.9".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "Demo & Host".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
        inv.set_server_display_name(&id, Some("Previous name"))
            .await
            .unwrap();
        let payload = serde_json::json!({"ip": "192.0.2.8"});
        let aid = inv
            .insert_alert(
                "server.unreachable",
                Some(&id),
                "warning",
                "old event",
                Some(&payload.to_string()),
            )
            .await
            .unwrap();

        let original = telegram_alert_text(
            &inv,
            "server.unreachable",
            "warning",
            AlertSubject::Server(&id),
            &payload,
            Locale::En,
            now,
        )
        .await;
        let operator_title = "Demo &amp; Host · 192.0.2.9";
        assert!(original.contains(&format!("<b>SSH monitoring failed — {operator_title}</b>")));
        assert_eq!(original.matches("Name in panel · Previous name").count(), 1);
        assert!(!original.contains("demo-node"));
        assert!(!original.contains("0.00"));
        let missing = telegram_alert_text(
            &inv,
            "server.unreachable",
            "warning",
            AlertSubject::Server(&ServerId("missing-node".into())),
            &payload,
            Locale::En,
            now,
        )
        .await;
        assert!(missing.contains("<b>SSH monitoring failed — 192.0.2.8</b>"));
        assert!(missing.contains("<code>192.0.2.8</code> over SSH"));
        assert!(!missing.contains("missing-node"));
        assert!(!missing.contains("Name in panel"));

        inv.set_server_display_name(&id, Some("Current <node>"))
            .await
            .unwrap();
        inv.set_server_billing(
            &id,
            &vpnctl_inventory::ServerBillingInput {
                due_date: "2030-01-01".into(),
                billing_cycle: vpnctl_inventory::BillingCycle::Quarterly,
                amount_cents: 0,
                currency: "USD".into(),
                auto_renew: false,
                billing_url: Some("https://billing.example.invalid/hidden".into()),
                notes: Some("private billing fixture".into()),
                initial_payments_count: None,
            },
        )
        .await
        .unwrap();

        #[derive(Default)]
        struct RecordingSink(std::sync::Mutex<Vec<String>>);
        #[async_trait::async_trait]
        impl crate::alert_sink::AlertSink for RecordingSink {
            async fn send_text(
                &self,
                _kind: &str,
                _severity: &str,
                text: &str,
                _silent: bool,
            ) -> Result<Option<String>, crate::alert_sink::AlertSinkError> {
                self.0.lock().unwrap().push(text.to_owned());
                Ok(Some("456".into()))
            }

            async fn edit_text(
                &self,
                _message_id: &str,
                _text: &str,
            ) -> Result<(), crate::alert_sink::AlertSinkError> {
                Ok(())
            }

            fn name(&self) -> &'static str {
                "recording"
            }
        }

        for n in 0..55 {
            let kind = format!("user.sub_no_traffic:user-{n}");
            inv.insert_alert(&kind, None, "warning", "legacy", None)
                .await
                .unwrap();
        }
        inv.insert_alert("user.sub_no_traffic", None, "warning", "legacy", None)
            .await
            .unwrap();
        inv.insert_alert(
            "user.sub_no_traffic_other:sibling",
            None,
            "warning",
            "different family",
            None,
        )
        .await
        .unwrap();

        for kind in [
            "server.path.unavailable.42",
            "protocol.assurance.failed.example",
        ] {
            inv.insert_alert(
                kind,
                Some(&id),
                "warning",
                "network",
                Some(r#"{"stage":"external_path","failure_code":"tcp_connect_failed"}"#),
            )
            .await
            .unwrap();
        }
        let sink = RecordingSink::default();
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::minutes(10))
            .await
            .unwrap();
        assert_eq!(
            inv.latest_alert_message_id("server.unreachable", Some(&id))
                .await
                .unwrap()
                .as_deref(),
            Some("456")
        );
        let retries = sink.0.into_inner().unwrap();
        assert_eq!(retries.len(), 3);
        let retry = retries
            .iter()
            .find(|msg| msg.contains(operator_title))
            .unwrap();
        let recovery = telegram_alert_text(
            &inv,
            "server.unreachable",
            "info",
            AlertSubject::Server(&id),
            &payload,
            Locale::En,
            now,
        )
        .await;
        assert!(recovery.contains("SSH monitoring restored"));
        let titles = digest_titles(&inv, &crate::geoip::GeoLookup::disabled(), Locale::En)
            .await
            .unwrap();
        assert_eq!(titles.len(), 3);
        let digest = titles
            .iter()
            .find(|line| line.contains(operator_title))
            .unwrap();
        assert!(digest.contains("No recent samples"));
        assert!(digest.contains("TCP access") && digest.contains("example"));
        assert!(retry.contains("No VPN bytes were recorded"));
        inv.record_vpn_stats(
            &id,
            &[vpnctl_inventory::VpnStatsDelta {
                user_id: None,
                upload_bytes: 100,
                download_bytes: 200,
                active_connections: 1,
            }],
        )
        .await
        .unwrap();
        let ru = digest_titles(&inv, &crate::geoip::GeoLookup::disabled(), Locale::Ru)
            .await
            .unwrap();
        assert_eq!(ru.len(), 3);
        assert_eq!(ru.iter().filter(|s| s.contains(operator_title)).count(), 1);
        let summary = ru.iter().find(|s| s.contains(operator_title)).unwrap();
        assert!(summary.contains("За 15 минут был трафик VPN"));
        assert!(summary.contains("управление по SSH") && summary.contains("доступ по TCP"));
        for rendered in [retry, &recovery, digest] {
            assert!(rendered.contains(operator_title));
            assert!(rendered.contains("Name in panel · Current &lt;node&gt;"));
            assert_eq!(rendered.matches("Current &lt;node&gt;").count(), 1);
            assert!(rendered.contains("0.00 USD / quarter"));
            assert!(!rendered.contains("demo-node"));
            assert!(!rendered.contains("Previous name"));
            assert!(!rendered.contains("billing.example.invalid"));
            assert!(!rendered.contains("private billing fixture"));
        }
        assert!(
            inv.claim_alert_telegram_delivery(aid, now, false)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn telegram_backoff_doubles_from_one_minute_and_caps_at_one_hour() {
        for (attempts, seconds) in [
            (1, 60),
            (2, 120),
            (3, 240),
            (4, 480),
            (5, 960),
            (6, 1920),
            (7, 3600),
            (8, 3600),
            (i64::MAX, 3600),
        ] {
            assert_eq!(telegram_retry_delay(attempts).num_seconds(), seconds);
        }
    }

    #[tokio::test]
    async fn failed_delivery_is_retried_after_reopen_and_marked_delivered() {
        let (dir, inv, id, now) = pending_delivery().await;
        let sink = FlakySink {
            failures: 3,
            ..Default::default()
        };
        let result = send_with_retry(
            &sink,
            "test",
            "warning",
            "test alert",
            &Delivery::Send,
            std::time::Duration::ZERO,
        )
        .await;
        assert!(result.is_err());
        record_delivery_result(&inv, id, 1, &result, now)
            .await
            .unwrap();
        assert!(
            inv.pending_alert_telegram_deliveries(now)
                .await
                .unwrap()
                .is_empty()
        );
        drop(inv);
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::seconds(59))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 3);
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::seconds(60))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 4);
        assert_eq!(
            inv.latest_alert_message_id("test", None)
                .await
                .unwrap()
                .as_deref(),
            Some("123")
        );
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::hours(2))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 4);
        assert!(
            inv.claim_alert_telegram_delivery(id, now, false)
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn failed_delivery_backs_off_and_gives_up_after_24_hours() {
        let (_dir, inv, id, now) = pending_delivery().await;
        let sink = FlakySink {
            failures: usize::MAX,
            ..Default::default()
        };
        let failure = Err(crate::alert_sink::AlertSinkError::Misconfigured);
        record_delivery_result(&inv, id, 1, &failure, now)
            .await
            .unwrap();
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::seconds(60))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 1);
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::seconds(179))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 1);
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::seconds(180))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 2);
        retry_alert_deliveries_with_sink(&inv, None, now + chrono::Duration::hours(24))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 2);
        assert!(
            inv.pending_alert_telegram_deliveries(now + chrono::Duration::hours(25))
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
        // Once recorded, expiry remains final even if wall-clock time moves backwards.
        assert!(
            inv.claim_alert_telegram_delivery(id, now + chrono::Duration::hours(1), true)
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(inv.unacked_alert_count().await.unwrap(), 1);
    }

    #[tokio::test]
    async fn disabled_telegram_does_not_send_or_change_pending_delivery() {
        let (_dir, inv, id, now) = pending_delivery().await;
        inv.defer_alert_telegram_delivery(id, now).await.unwrap();
        inv.set_telegram_config(None, None, None).await.unwrap();
        let sink = FlakySink::default();
        retry_alert_deliveries(&inv).await.unwrap();
        retry_alert_deliveries_with_sink(&inv, Some(&sink), now + chrono::Duration::hours(25))
            .await
            .unwrap();
        assert_eq!(sink.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            inv.pending_alert_telegram_deliveries(now)
                .await
                .unwrap()
                .len(),
            1
        );
        assert_eq!(
            inv.claim_alert_telegram_delivery(id, now, true)
                .await
                .unwrap(),
            Some(2)
        );
    }

    const TEST_FP_A: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const TEST_FP_B: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";
    const TEST_FP_C: &str = "SHA256:CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC";
    const TEST_FP_D: &str = "SHA256:DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD";

    fn test_server(
        id: &str,
        ip: &str,
        hoster: &str,
        fp: Option<&str>,
        jump_via: Option<&str>,
    ) -> Server {
        Server {
            id: ServerId(id.into()),
            address: ip.into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: fp.map(Into::into),
            hoster: hoster.into(),
            jump_via: jump_via.map(|j| ServerId(j.into())),
            usage_coefficient: 1.0,
        }
    }

    #[test]
    fn secondary_vantage_candidates_filter_self_current_jump_nested_unpinned_and_down() {
        let target = test_server(
            "target",
            "192.0.2.10",
            "Clouding",
            Some(TEST_FP_A),
            Some("cur"),
        );
        let cur = test_server("cur", "192.0.2.11", "CurHop", Some(TEST_FP_B), None);
        let nested = test_server(
            "nested",
            "192.0.2.12",
            "Nested",
            Some(TEST_FP_B),
            Some("hop1"),
        );
        let unpinned = test_server("unpinned", "192.0.2.13", "NoPin", None, None);
        let down = test_server("down", "192.0.2.14", "DownHop", Some(TEST_FP_B), None);
        let hop1 = test_server("hop1", "192.0.2.15", "BitFolk", Some(TEST_FP_B), None);
        let hop2 = test_server("hop2", "192.0.2.16", "TransIP", Some(TEST_FP_C), None);
        let hop3 = test_server("hop3", "192.0.2.17", "SkyByte", Some(TEST_FP_D), None);

        let all = vec![
            target.clone(),
            cur,
            nested,
            unpinned,
            down,
            hop3,
            hop2,
            hop1,
        ];
        let mut unreachable = HashSet::new();
        unreachable.insert(ServerId("down".into()));

        let selected = select_secondary_vantage_candidates(&target, &all, &unreachable);
        let ids: Vec<&str> = selected.iter().map(|(s, _)| s.id.0.as_str()).collect();
        assert_eq!(ids, vec!["hop1", "hop2"]);
        assert_eq!(selected[0].1.host, "192.0.2.15");
        assert_eq!(selected[1].1.host, "192.0.2.16");
    }

    #[tokio::test]
    async fn secondary_vantage_reachable_records_panel_alert_but_suppresses_telegram() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let target = test_server("target", "192.0.2.10", "Clouding", Some(TEST_FP_A), None);
        let hop = test_server("hop1", "192.0.2.15", "BitFolk", Some(TEST_FP_B), None);
        inv.add_server(&target).await.unwrap();
        inv.add_server(&hop).await.unwrap();

        let secondary = verify_secondary_vantage_with_probe(&inv, &target, |cand, route| {
            let ok = cand.id.0 == "hop1" && route.host == "192.0.2.15";
            async move { ok }
        })
        .await;
        let sec = secondary.unwrap();
        assert!(sec.reachable);
        assert_eq!(sec.via_server_id.as_deref(), Some("hop1"));
        assert_eq!(sec.checked_hops, 1);

        let mut fail_state = FailState::new();
        let fail = ProbeOutcome::SshFailed("connect timed out".into());
        for _ in 0..2 {
            dispatch_alerts_inner(&inv, &target, &fail, &mut fail_state, Some(None)).await;
        }
        dispatch_alerts_inner(&inv, &target, &fail, &mut fail_state, Some(Some(sec))).await;

        let open = inv.recent_alerts(10, false).await.unwrap();
        assert_eq!(open.len(), 1);
        assert_eq!(open[0].kind, "server.unreachable");
        let now = chrono::Utc::now();
        assert_eq!(
            inv.claim_alert_telegram_delivery(open[0].id, now, false)
                .await
                .unwrap(),
            None
        );
        assert!(
            inv.pending_alert_telegram_deliveries(now + chrono::Duration::minutes(20))
                .await
                .unwrap()
                .is_empty()
        );
        let titles = digest_titles(&inv, &crate::geoip::GeoLookup::disabled(), Locale::Ru)
            .await
            .unwrap();
        assert_eq!(titles.len(), 1);
        assert!(
            titles[0].contains("маршрут SSH (сервер жив через резерв)"),
            "unexpected digest line: {}",
            titles[0]
        );
    }

    #[tokio::test]
    async fn secondary_vantage_unreachable_allows_telegram_with_hoster_action() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let target = test_server("target", "192.0.2.10", "Clouding", Some(TEST_FP_A), None);
        let hop = test_server("hop1", "192.0.2.15", "BitFolk", Some(TEST_FP_B), None);
        inv.add_server(&target).await.unwrap();
        inv.add_server(&hop).await.unwrap();

        let secondary =
            verify_secondary_vantage_with_probe(&inv, &target, |_cand, _route| async { false })
                .await;
        let sec = secondary.unwrap();
        assert!(!sec.reachable);
        assert_eq!(sec.checked_hops, 1);

        let mut fail_state = FailState::new();
        let fail = ProbeOutcome::SshFailed("connect timed out".into());
        for _ in 0..2 {
            dispatch_alerts_inner(&inv, &target, &fail, &mut fail_state, Some(None)).await;
        }
        dispatch_alerts_inner(&inv, &target, &fail, &mut fail_state, Some(Some(sec))).await;

        let open = inv.recent_alerts(10, false).await.unwrap();
        assert_eq!(open.len(), 1);
        let now = chrono::Utc::now();
        assert_eq!(
            inv.claim_alert_telegram_delivery(open[0].id, now, false)
                .await
                .unwrap(),
            Some(1)
        );
        let text = telegram_alert_text(
            &inv,
            "server.unreachable",
            "warning",
            AlertSubject::Server(&target.id),
            &row_payload(&open[0]),
            Locale::Ru,
            now,
        )
        .await;
        assert!(
            text.contains("резервный узел тоже не достучался"),
            "got: {text}"
        );
        assert!(
            text.contains("Проверь состояние сервера в панели хостера."),
            "got: {text}"
        );
    }
}
