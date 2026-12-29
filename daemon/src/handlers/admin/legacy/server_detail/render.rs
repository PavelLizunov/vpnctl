use std::collections::{BTreeSet, HashMap, HashSet};

use crate::handlers::admin::icons::{icon, status};
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::activity::*;
use super::config::*;
use super::drift::*;
use super::telemetry::*;
use super::types::*;
use crate::AppState;
use crate::handlers::admin::helpers::{
    format_msk_iso, humanize_age, humanize_bytes, internal_error, not_found,
    operator_server_identity, ordered_kernel_ids, render_page, ssh_endpoint, theme_accent_lang,
};
use crate::handlers::admin::legacy::dashboard::{
    kernel_floor_rollup, server_detail_assurance_section, server_detail_kernel_inventory_section,
    server_detail_quality_section,
};
use crate::handlers::admin::legacy::user_sections::pick_vpn_sparkline_window;
use crate::handlers::admin::live_telemetry::{NodeTelemetry, Presence, source_status};
use crate::handlers::admin::server_actions::maintenance;
use crate::handlers::admin::servers::fp_short;
use crate::http_util::path_segment_encode;
use crate::i18n::tr;

pub(super) async fn server_detail_render(
    headers: HeaderMap,
    state: AppState,
    server_id_str: String,
    query: ServerDetailQuery,
    tab: ServerTab,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let sid = vpnctl_core::ServerId(server_id_str.clone());

    let server = match state.inv.get_server(&sid).await {
        Ok(Some(s)) => s,
        Ok(None) => {
            return Err(not_found(&format!("no such server '{server_id_str}'")));
        }
        Err(e) => return Err(internal_error(anyhow::Error::new(e))),
    };

    // Render saved data only, even on a direct link to live drift or a tab
    // that normally offers deployment, grant or protocol changes.
    if state
        .inv
        .maintenance_paused(&sid)
        .await
        .map_err(|e| internal_error(e.into()))?
    {
        let id = path_segment_encode(&sid.0);
        if query.deploy_status_fragment() {
            return Ok(html! {
                section id="deployment-status" data-deploy-state="paused" data-deploy-can-start="false" role="status" {
                    a href=(format!("/admin/servers/{id}/setup#maintenance")) { (maintenance::paused_label(lang)) }
                }
            });
        }
        let (display_name, users, audit) = tokio::try_join!(
            state.inv.server_display_name(&sid),
            state.inv.users_for_server(&sid),
            state.inv.audit_for_server(&sid.0, 20),
        )
        .map_err(|e| internal_error(e.into()))?;
        let section = maintenance::section(&state, &server, true, lang).await?;
        let body = html! {
            nav.ed-crumb {
                a href="/admin/servers" { (icon("arrow-left")) (tr(lang, "all servers", "все серверы")) }
            }
            h1.ed-sumbar__h {
                (operator_server_identity(&sid, display_name.as_deref(), &server.address, &server.hoster, lang))
            }
            (section)
            p.ed-detail-meta {
                (tr(lang, "Saved grants", "Сохранённые доступы")) " · " (users.len())
                @if !server.enabled_protocols.is_empty() {
                    " · " (tr(lang, "Hidden protocols", "Скрытые протоколы")) " · "
                    (server.enabled_protocols.iter().map(|p| p.0.as_str()).collect::<Vec<_>>().join(", "))
                }
            }
            (server_detail_audit_section(&audit, lang))
            a href=(format!("/admin/audit?target={id}")) { (tr(lang, "Full audit history", "Весь журнал сервера")) }
        };
        return Ok(render_page(&state, "servers", &theme, &accent, lang, body).await);
    }

    // Read-only status fragment used by every open tab. It deliberately skips
    // the heavy page data so concurrent viewers can poll without re-rendering
    // forms, focus or scroll.
    if query.deploy_status_fragment() {
        let pending_raw = state.inv.server_pending_deploy(&sid).await.ok();
        let operation = crate::wizard_bootstrap::autodeploy_status(&state.inv, &sid.0);
        let quality = state
            .inv
            .service_quality_measurement_for_server(&sid)
            .await
            .ok();
        let facts =
            super::deploy_panel::load(&state, &server, pending_raw, operation, quality.as_ref())
                .await;
        let view = super::deploy_panel::view(&facts, lang);
        return Ok(super::deploy_panel::render(&view, &server_id_str, lang));
    }

    let desktop_subscription_core = if tab == ServerTab::Setup {
        state
            .inv
            .desktop_subscription_core(&sid)
            .await
            .map_err(|error| internal_error(anyhow::Error::new(error)))?
    } else {
        None
    };
    let subscription_audience = if tab == ServerTab::Setup {
        Some(
            state
                .inv
                .get_server_subscription_audience(&sid)
                .await
                .map_err(|error| internal_error(anyhow::Error::new(error)))?,
        )
    } else {
        None
    };

    let users = state
        .inv
        .users_for_server(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let user_count = users.len();
    let drift_requested = tab == ServerTab::Protocols && query.drift_live();
    let all_users = if matches!(tab, ServerTab::Grants | ServerTab::Activity) || drift_requested {
        state
            .inv
            .list_users()
            .await
            .map_err(|e| internal_error(e.into()))?
    } else {
        Vec::new()
    };
    let ai_only = if tab == ServerTab::Grants {
        state
            .inv
            .ai_only_users()
            .await
            .map_err(|e| internal_error(e.into()))?
    } else {
        HashSet::new()
    };
    let granted_user_ids: HashSet<vpnctl_core::UserId> =
        users.iter().map(|u| u.id.clone()).collect();

    let latest = state
        .inv
        .latest_node_health(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;

    let health_now = chrono::Utc::now();
    let fresh_health = latest
        .as_ref()
        .filter(|h| crate::protocol_assurance_poller::node_health_is_fresh(h.ts, health_now));
    let ssh_access = state
        .inv
        .ssh_access_for_server(&sid, chrono::Utc::now(), crate::ssh_access::max_age_secs())
        .await
        .ok();
    let ssh_checking = crate::ssh_access::is_checking(&state.inv, &sid);

    let pending_deploy_raw = state.inv.server_pending_deploy(&sid).await.ok();
    let operation_status = crate::wizard_bootstrap::autodeploy_status(&state.inv, &sid.0);
    let quality_measurement = state
        .inv
        .service_quality_measurement_for_server(&sid)
        .await
        .ok();
    let deploy_facts = super::deploy_panel::load(
        &state,
        &server,
        pending_deploy_raw,
        operation_status,
        quality_measurement.as_ref(),
    )
    .await;
    let deploy_view = super::deploy_panel::view(&deploy_facts, lang);

    let server_role = state
        .inv
        .get_server_role(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let telemetry = NodeTelemetry::read(
        &state.snapshot_cache,
        &server,
        server_role == vpnctl_inventory::ServerRole::VpnExit,
    );
    let clash_ok = telemetry.snapshot.is_some();
    let grants_presence = if tab == ServerTab::Grants && telemetry.clash.is_some() {
        Presence::collect(&state.snapshot_cache, [&server])
    } else {
        Presence::default()
    };

    let (grant_dates, pending_users, pending_users_known, grants_traffic) =
        if tab == ServerTab::Grants {
            let dates: HashMap<vpnctl_core::UserId, Option<chrono::DateTime<chrono::Utc>>> = state
                .inv
                .grant_dates_for_server(&sid)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
            let pending_result = state.inv.users_pending_deploy_for_server(&sid).await;
            let pending_known = pending_result.is_ok() && deploy_facts.pending_raw.is_some();
            let pending: HashSet<vpnctl_core::UserId> =
                pending_result.unwrap_or_default().into_iter().collect();
            let traffic: HashMap<vpnctl_core::UserId, u64> = state
                .inv
                .top_users_by_traffic_for_server(&sid, 24, 1000)
                .await
                .unwrap_or_default()
                .into_iter()
                .collect();
            (dates, pending, pending_known, traffic)
        } else {
            Default::default()
        };

    let path_now = chrono::Utc::now();
    let (
        uptime_24h,
        uptime_7d,
        uptime_30d,
        quality_24h,
        quality_7d,
        quality_history,
        tcp_path,
        path_incidents,
        trend_rows,
    ) = if tab == ServerTab::Status {
        let uptime_24h = state.inv.uptime_for_server(&sid, 24).await.ok();
        let uptime_7d = state.inv.uptime_for_server(&sid, 24 * 7).await.ok();
        let uptime_30d = state.inv.uptime_for_server(&sid, 24 * 30).await.ok();
        let quality_24h = state
            .inv
            .provisioned_service_quality_for_server(&sid, 24, vpnctl_inventory::QUALITY_MIN_SAMPLES)
            .await
            .ok();
        let quality_7d = state
            .inv
            .provisioned_service_quality_for_server(
                &sid,
                24 * 7,
                vpnctl_inventory::QUALITY_MIN_SAMPLES,
            )
            .await
            .ok();
        let quality_history = state
            .inv
            .provisioned_service_quality_samples_for_server(&sid, 24)
            .await
            .unwrap_or_default();
        let tcp_path = state
            .inv
            .current_service_path(&sid, path_now, crate::quality_poller::path_max_age_secs())
            .await;
        let path_incidents = state.inv.service_path_incidents(&sid, 20).await.ok();
        let trend_rows = state
            .inv
            .recent_node_health_for_server(&sid, 24)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(
                    target = "vpnctld::admin",
                    server = %sid,
                    error = %e,
                    "recent_node_health_for_server (24h sparkline) failed"
                );
                Vec::new()
            });

        (
            uptime_24h,
            uptime_7d,
            uptime_30d,
            quality_24h,
            quality_7d,
            quality_history,
            tcp_path.ok().flatten(),
            path_incidents,
            trend_rows,
        )
    } else {
        Default::default()
    };
    let assurance_rows = state
        .inv
        .latest_protocol_assurance_for_server(&sid)
        .await
        .unwrap_or_default();
    let vpn_check = if tab == ServerTab::Status {
        crate::handlers::admin::vpn_check::load(&state, &server).await
    } else {
        None
    };
    let path_current = crate::handlers::admin::path_availability::with_observations(
        &server,
        &state.registry,
        tcp_path,
        &assurance_rows,
        path_now,
    );
    let dnstt_check_server = (state.dnstt_check_runner.is_some()
        && server.enabled_protocols.iter().any(|id| id.0 == "dnstt"))
    .then_some(&sid);

    let server_secrets = state
        .inv
        .list_server_secrets(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let (boosty_roster, onboarding_default) = if tab == ServerTab::Protocols
        && server.kernels.iter().any(|kernel| kernel.0 == "sing-box")
    {
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            crate::boosty_bandwidth::Roster::fetch(&state.boosty_roster_url),
        )
        .await
        .unwrap_or(Err(crate::boosty_bandwidth::RosterIssue::Unavailable));
        let roster = match result {
            Ok(roster) => Some(roster),
            Err(issue) => {
                tracing::warn!(target: "vpnctld::boosty_bandwidth", ?issue, "could not display Boosty tiers");
                None
            }
        };
        let onboarding_default = state
            .inv
            .get_new_server_bandwidth_default()
            .await
            .map_err(|error| internal_error(anyhow::Error::new(error)))?;
        (roster, onboarding_default)
    } else {
        (None, None)
    };

    let hidden_map = if matches!(tab, ServerTab::Protocols | ServerTab::Setup) {
        state
            .inv
            .list_server_protocols_with_hidden(&sid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        Default::default()
    };

    let routing_error = state
        .inv
        .resolve_jump_host(&server)
        .await
        .err()
        .map(|e| e.to_string());
    let grant_readiness =
        crate::handlers::admin::grant_targets::evaluate(&server, server_role, ssh_access.as_ref());
    let routing_candidates = state
        .inv
        .list_scheduled_servers()
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let names =
        crate::handlers::admin::helpers::server_names(&state.inv, &routing_candidates).await?;
    let topology =
        crate::handlers::admin::topology::Topology::load(&state.inv, &routing_candidates).await?;
    let client_detour_candidates = if tab == ServerTab::Setup {
        state
            .inv
            .list_scheduled_fleet_servers()
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        Vec::new()
    };

    let client_detour_via = if tab == ServerTab::Setup {
        state
            .inv
            .client_detour_via(&sid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        None
    };

    let pause_hint = |href: &str, text: &str| {
        html! {
            p.ed-form-hint id="maintenance" { a href=(href) { (text) } }
        }
    };
    let maintenance = if tab != ServerTab::Setup
        || server_role != vpnctl_inventory::ServerRole::VpnExit
    {
        html! {}
    } else if hidden_map.values().any(|&hidden| !hidden) {
        pause_hint(
            &format!(
                "/admin/servers/{}/protocols#enabled-protocols",
                path_segment_encode(&sid.0)
            ),
            tr(
                lang,
                "Hide all protocols before pausing checks and updates.",
                "Чтобы приостановить проверки и обновления, сначала скройте все протоколы.",
            ),
        )
    } else if server
        .trusted_host_fingerprint
        .as_deref()
        .and_then(vpnctl_host_fingerprint::canonicalize_sha256)
        .is_none()
    {
        pause_hint(
            "#host-fingerprint",
            tr(
                lang,
                "Save a verified server fingerprint before pausing checks and updates.",
                "Чтобы приостановить проверки и обновления, сохраните проверенный отпечаток ключа сервера.",
            ),
        )
    } else if routing_error.is_some() {
        pause_hint(
            "#routing-policy",
            tr(
                lang,
                "Fix the SSH route before pausing checks and updates.",
                "Чтобы приостановить проверки и обновления, проверьте маршрут SSH и ключ шлюза.",
            ),
        )
    } else if state
        .inv
        .maintenance_in_use(&sid)
        .await
        .map_err(|e| internal_error(e.into()))?
    {
        html! {
            p.ed-form-hint id="maintenance" {
                (tr(lang, "Pause is unavailable. Check server routes, Mobile and TURN relays, notifications, and replacement settings.",
                    "Пауза недоступна. Проверьте маршруты, входы Mobile, ретрансляторы TURN, уведомления и настройки замены сервера."))
            }
        }
    } else {
        maintenance::section(&state, &server, false, lang).await?
    };

    let reserved_ports = if tab == ServerTab::Protocols {
        state
            .inv
            .get_reserved_ports(&sid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        Default::default()
    };

    let display_name = state
        .inv
        .server_display_name(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let effective_name =
        crate::handlers::vpn_router::server_display_label(&server.id.0, display_name.as_deref());
    let legacy_subscription_label = if tab == ServerTab::Setup {
        let label = state
            .inv
            .server_subscription_display_name(&sid, false)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?;
        let label = crate::handlers::vpn_router::server_display_label(&sid.0, label.as_deref());
        (label != effective_name).then_some(label)
    } else {
        None
    };

    let (auto_suppress_optin, suppressed_at) = state
        .inv
        .server_auto_suppress_state(&sid)
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;

    let udp_pair_enabled = if tab == ServerTab::Protocols {
        state
            .inv
            .is_server_udp_pair_enabled(&sid)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        false
    };

    let (server_billing, metered_billing) = if tab == ServerTab::Setup {
        tokio::try_join!(
            state.inv.get_server_billing(&sid),
            state.inv.get_server_metered_billing(&sid),
        )
        .map_err(|e| internal_error(anyhow::Error::new(e)))?
    } else {
        (None, None)
    };

    let server_audit = if matches!(tab, ServerTab::Activity | ServerTab::Setup) {
        state.inv.audit_for_server(&sid.0, 20).await.unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "audit_for_server failed");
            Vec::new()
        })
    } else {
        Vec::new()
    };

    let server_kernel_versions: Vec<(vpnctl_core::ServerId, Option<String>)> = vec![(
        sid.clone(),
        latest.as_ref().and_then(|h| h.kernel_versions_json.clone()),
    )];

    let drift_live: Option<DriftLiveResult> = if drift_requested {
        match state.inv.resolve_jump_host(&server).await {
            Ok(jump) => Some(load_drift_live(&server, &users, &all_users, jump).await),
            Err(error) => {
                tracing::warn!(server = %server.id, %error, "live drift skipped: jump validation failed");
                None
            }
        }
    } else {
        None
    };

    let observed: BTreeSet<(String, u16)> = latest
        .as_ref()
        .and_then(|h| h.listening_ports_json.as_deref())
        .and_then(|j| serde_json::from_str::<Vec<String>>(j).ok())
        .map(|v| {
            v.into_iter()
                .filter_map(|s| {
                    let mut p = s.splitn(2, '/');
                    let proto = p.next()?.to_string();
                    let port: u16 = p.next()?.parse().ok()?;
                    Some((proto, port))
                })
                .collect()
        })
        .unwrap_or_default();

    let expected: BTreeSet<(String, u16)> = server
        .enabled_protocols
        .iter()
        .flat_map(|pid| expected_ports_for_protocol(&state.registry, pid, &server_secrets))
        .collect();

    let missing: Vec<_> = expected.difference(&observed).cloned().collect();
    let ssh_port = server.ssh_port;
    let extra: Vec<_> = observed
        .difference(&expected)
        .filter(|(proto, port)| !(proto == "tcp" && *port == ssh_port))
        .cloned()
        .collect();

    let activity = if tab == ServerTab::Activity {
        let live_activity = state
            .inv
            .server_live_activity(&sid, 24, crate::clash_poller::poll_interval_secs().saturating_mul(2))
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "server_live_activity failed");
                vpnctl_inventory::ServerLiveActivity::default()
            });

        let traffic_month = crate::server_traffic::ServerTraffic::load(
            &state.inv,
            &sid,
            chrono::Utc::now().timestamp(),
        )
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
        let now = chrono::Utc::now().timestamp();
        let daily_traffic = crate::handlers::admin::nic_traffic::NicWindow::load(
            &state.inv,
            std::slice::from_ref(&server),
            now,
            24,
        )
        .await
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
        let nic_day = daily_traffic.nodes.get(&sid);

        let traffic = state
            .inv
            .server_traffic_breakdown(&sid, 24)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "server_traffic_breakdown failed");
                vpnctl_inventory::TrafficBreakdown {
                    nic_total_bytes: 0,
                    nic_rx_bytes: 0,
                    nic_tx_bytes: 0,
                    attributed_bytes: 0,
                    gap_bytes: 0,
                    nic_samples: 0,
                    nic_iface: None,
                }
            });

        // Keep the legacy attribution reader's contract, but display NIC/GAP from
        // the same validated window used by the daily and monthly activity cards.
        let traffic = vpnctl_inventory::TrafficBreakdown {
            nic_total_bytes: nic_day.map_or(0, |u| u.total_bytes),
            nic_rx_bytes: nic_day.map_or(0, |u| u.rx_bytes),
            nic_tx_bytes: nic_day.map_or(0, |u| u.tx_bytes),
            attributed_bytes: traffic.attributed_bytes,
            gap_bytes: nic_day.map_or(0, |u| {
                u.total_bytes.saturating_sub(traffic.attributed_bytes)
            }),
            nic_samples: nic_day.map_or(0, |u| u.samples),
            nic_iface: traffic.nic_iface,
        };

        let last_server_snap = &telemetry.snapshot;
        let dns_ptr_map = if let Some(s) = last_server_snap.as_ref() {
            let mut dst_ips: HashSet<String> = HashSet::new();
            for c in &s.snapshot.connections {
                if c.metadata.host.is_empty() && !c.metadata.destination_ip.is_empty() {
                    dst_ips.insert(c.metadata.destination_ip.clone());
                }
            }
            let ips_vec: Vec<String> = dst_ips.into_iter().collect();
            state
                .inv
                .lookup_dns_ptr_bulk(&ips_vec)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "lookup_dns_ptr_bulk failed");
                    HashMap::new()
                })
        } else {
            HashMap::new()
        };

        let source_user_map = if let Some(s) = last_server_snap.as_ref() {
            let mut ips: HashSet<String> = HashSet::new();
            for c in &s.snapshot.connections {
                if !c.metadata.source_ip.is_empty() {
                    ips.insert(c.metadata.source_ip.clone());
                }
            }
            let ips_vec: Vec<String> = ips.into_iter().collect();
            state
                .inv
                .users_for_source_ips(&ips_vec, 7)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "users_for_source_ips failed");
                    HashMap::new()
                })
        } else {
            HashMap::new()
        };

        let traffic_window = pick_vpn_sparkline_window(query.vpn_window.as_deref());
        let top_users_hours = match traffic_window.slug {
            "7d" => 24 * 7,
            "30d" => 24 * 30,
            "all" => u32::MAX,
            _ => 24,
        };
        let top_users = state
            .inv
            .top_users_by_traffic_for_server(&sid, top_users_hours, 10)
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(target = "vpnctld::admin", server = %sid, error = %e, "top_users_by_traffic_for_server failed");
                Vec::new()
            });

        let selected_hours = crate::handlers::admin::nic_traffic::hours(traffic_window.slug);
        let traffic_chart = if selected_hours == 24 {
            None
        } else {
            Some(
                crate::handlers::admin::nic_traffic::NicWindow::load(
                    &state.inv,
                    std::slice::from_ref(&server),
                    now,
                    selected_hours,
                )
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?,
            )
        };

        let known_user_ids: HashSet<&str> =
            all_users.iter().map(|user| user.id.0.as_str()).collect();
        html! {
            @if let Some(last_deploy) = server_audit.iter().find(|e| e.action == "server.deploy") {
                div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin: 0 0 10px;" {
                    (crate::i18n::tr(lang, "last deploy ", "настройки применены "))
                    b { (format_msk_iso(last_deploy.ts)) }
                    " · " (crate::i18n::tr(lang, "by ", "запустил ")) (last_deploy.actor)
                    " · "
                    a href=(format!("/admin/audit?target={}", path_segment_encode(&sid.0))) style="color: var(--acc);" {
                        (icon("history")) (crate::i18n::tr(lang, "audit with this filter", "аудит с этим фильтром"))
                    }
                }
            }
            (server_detail_audit_section(&server_audit, lang))
            (server_detail_live_activity_section(&live_activity, &telemetry, nic_day, lang))
            (server_detail_gap_section(&traffic, lang))
            (crate::handlers::admin::traffic::server_section(&sid, &traffic_month, lang))
            (server_detail_live_connections_section(&telemetry, &known_user_ids, &source_user_map, &dns_ptr_map, lang))
            (server_detail_traffic_section(traffic_chart.as_ref().unwrap_or(&daily_traffic), traffic_window, &server.id, &telemetry, lang))
            (server_detail_top_users_section(&top_users, traffic_window, &server.id, lang))
            (server_detail_network_split_section(last_server_snap.as_deref(), lang))
        }
    } else {
        html! {}
    };

    let body = html! {
        nav.ed-crumb {
            a href="/admin/servers" style="color: var(--mute); text-decoration: none;" {
                (icon("arrow-left")) (crate::i18n::tr(lang, "all servers", "все серверы"))
            }
        }
        div.ed-headrow {
            h1.ed-sumbar__h {
                (operator_server_identity(&server.id, display_name.as_deref(), &server.address, &server.hoster, lang))
            }
            @if let Some(h) = latest.as_ref() {
                @if fresh_health.is_none() {
                    span.ed-stat.ed-stat--unknown {
                        (crate::i18n::tr(lang, "sing-box · no fresh data", "sing-box · нет свежих данных"))
                    }
                } @else if h.sing_box_active == Some(true) {
                    span.ed-stat.ed-stat--active {
                        (icon("circle"))
                        (crate::i18n::tr(lang, "sing-box running", "sing-box запущен"))
                        " · " (crate::i18n::tr(lang, "probe ", "проба "))
                        (humanize_age(health_now - h.ts, lang))
                    }
                } @else if h.sing_box_active == Some(false) {
                    span.ed-stat.ed-stat--failed {
                        (icon("circle-x"))
                        (crate::i18n::tr(lang, "sing-box stopped", "sing-box остановлен"))
                        " · " (crate::i18n::tr(lang, "probe ", "проба "))
                        (humanize_age(health_now - h.ts, lang))
                    }
                } @else {
                    span.ed-stat.ed-stat--unknown {
                        (icon("circle-dashed"))
                        (crate::i18n::tr(lang, "unknown", "неизвестно"))
                    }
                }
            }
            div.ed-headrow__actions {
                a.ed-abtn.ed-abtn--secondary.ed-abtn--sm
                    href=(crate::handlers::admin::server_security::path(&server.id)) {
                    (crate::handlers::admin::server_security::label(lang))
                }
                a.ed-abtn.ed-abtn--secondary.ed-abtn--sm
                    href=(format!("/admin/servers/{}/cheburcheck", path_segment_encode(&server.id.0))) {
                    "Cheburcheck"
                }
                button type="button"
                       data-sse-url=(format!("/admin/servers/{}/update-kernels/sse", path_segment_encode(&server.id.0)))
                       data-log="update-kernels-log"
                       data-busy-label=(crate::i18n::tr(lang, "updating kernels… (watch the log)", "обновляю ядра… (смотри лог)"))
                       data-retry-label=(crate::i18n::tr(lang, "retry update", "повторить обновление"))
                       title=(crate::i18n::tr(
                           lang,
                           "Upgrade the kernel binaries only: streamed live, this probes each declared kernel's version, upgrades the package (apt upgrade), restarts the service, then probes the version again. The running config is left untouched, so this is safe on an inventory-drift node.",
                           "Обновить только бинарники ядер: с живым логом — снять версию каждого ядра, обновить пакет (apt upgrade), перезапустить сервис и снять версию снова. Рабочий конфиг не меняется, поэтому действие безопасно при дрейфе инвентаря.",
                       ))
                       class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                    (icon("rotate-cw")) span data-icon-label { (crate::i18n::tr(lang, "update kernels", "обновить ядра")) }
                }
                @let deploy_busy = matches!(deploy_view.state, "running" | "queued");
                @let deploy_label = crate::i18n::tr(lang, "deploy →", "Применить настройки");
                @let deploy_failed = deploy_view.state == "failed";
                button id="deploy-button" type="button"
                       disabled[!deploy_view.can_start]
                       data-sse-url=(format!("/admin/servers/{}/deploy/sse", path_segment_encode(&server.id.0)))
                       data-log="deploy-log"
                       data-deploy-panel="deployment-status"
                       data-label-idle=(deploy_label)
                       data-label-busy=(crate::i18n::tr(lang, "Applying settings…", "Применение настроек…"))
                       data-label-retry=(crate::i18n::tr(lang, "retry deploy", "повторить применение настроек"))
                       data-label-unknown=(crate::i18n::tr(lang, "status unknown — check status", "статус неизвестен — проверь статус"))
                       data-label-done=(crate::i18n::tr(lang, "done — status updated", "готово — статус обновлён"))
                       title=(crate::i18n::tr(
                           lang,
                           "Applies saved settings and user access, installs required software, and restarts VPN services. Follow the result in the status panel and log.",
                           "Применяет сохранённые настройки и доступы, устанавливает необходимое ПО и перезапускает сервисы VPN. Результат появится в панели состояния и журнале.",
                       ))
                       class={"ed-abtn ed-abtn--recovery ed-abtn--sm" (if deploy_busy { " is-loading" } else { "" })} {
                    @if deploy_busy {
                        (icon("rotate-cw")) span data-icon-label { (crate::i18n::tr(lang, "Applying settings…", "Применение настроек…")) }
                    } @else if deploy_failed {
                        (icon("rotate-cw")) span data-icon-label { (crate::i18n::tr(lang, "retry deploy", "повторить применение настроек")) }
                    } @else {
                        (icon("rocket")) span data-icon-label { (deploy_label) }
                    }
                }
                noscript {
                    form method="post"
                         action=(format!("/admin/servers/{}/deploy", path_segment_encode(&server.id.0)))
                         style="display: inline;" {
                        button type="submit" class="ed-abtn ed-abtn--recovery ed-abtn--sm" {
                            (icon("rocket")) span data-icon-label { (deploy_label) }
                        }
                    }
                }
            }
        }
        div.ed-detail-meta {
            (ssh_endpoint(&server))
            " · " (crate::i18n::tr(lang, "ssh as ", "ssh как ")) (server.ssh_user)
            " · "
            @if server.kernels.is_empty() {
                span style="color: var(--red);" { (crate::i18n::tr(lang, "no kernel assigned", "ядро не назначено")) }
            } @else {
                @if server.kernels.len() == 1 { (crate::i18n::tr(lang, "kernel ", "ядро ")) }
                @else { (crate::i18n::tr(lang, "kernels ", "ядра ")) }
                (ordered_kernel_ids(&server).iter().map(|k| k.0.clone()).collect::<Vec<_>>().join("+"))
            }
            (topology.badges(&sid, &names, lang))
        }

        (super::deploy_panel::render(&deploy_view, &server.id.0, lang))
        pre id="deploy-log" hidden
            style="margin: 0 0 12px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; height: min(12rem, 24vh); overflow-y: auto; white-space: pre-wrap;" {}
        pre id="update-kernels-log" hidden
            style="margin: 0 0 12px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 320px; overflow-y: auto; white-space: pre-wrap;" {}

        @let tab_base = format!("/admin/servers/{}", path_segment_encode(&server.id.0));
        @let protocols_tab_label = if latest.is_none() || (missing.is_empty() && extra.is_empty()) {
            crate::i18n::tr(lang, "Protocols", "Протоколы").to_string()
        } else {
            format!("{} ⚠", crate::i18n::tr(lang, "Protocols", "Протоколы"))
        };
        @let grants_tab_label = format!("{} · {}", crate::i18n::tr(lang, "Grants", "Доступы"), user_count);
        (detail_tabs(&tab_base, tab.slug(), &[
            ("status", crate::i18n::tr(lang, "Status", "Статус")),
            ("activity", crate::i18n::tr(lang, "Activity", "Активность")),
            ("protocols", protocols_tab_label.as_str()),
            ("grants", grants_tab_label.as_str()),
            ("setup", crate::i18n::tr(lang, "Setup", "Настройка")),
        ], lang))

        @if tab != ServerTab::Protocols {
            section id="external-readiness" class="ed-alert" {
                b { (crate::i18n::tr(lang, "External VPN readiness: ", "Внешняя готовность VPN: ")) }
                @let external_checks = assurance_rows.iter().filter(|row| {
                    server.enabled_protocols.contains(&row.protocol_id) && matches!(row.stage,
                        vpnctl_inventory::AssuranceStage::ExternalPath |
                        vpnctl_inventory::AssuranceStage::Handshake |
                        vpnctl_inventory::AssuranceStage::Transfer)
                }).collect::<Vec<_>>();
                @if external_checks.is_empty() {
                    (crate::i18n::tr(lang, "not checked — no external protocol test results. Configuration application and TCP probes do not prove VPN connectivity.", "не проверено — результатов внешней протокольной проверки нет. Применение конфигурации и TCP-пробы не доказывают работу VPN."))
                } @else {
                    (crate::i18n::tr(lang, "per-protocol evidence only; check stage and age below, not an overall readiness guarantee.", "только результаты отдельных протоколов; учитывай этап и время проверки, это не гарантия общей готовности."))
                    ul {
                        @for row in external_checks {
                            li {
                                (row.protocol_id.0) " · " (row.stage.as_str()) " · " (row.state.as_str()) " · "
                                time datetime=(row.ts.to_rfc3339()) { (row.ts.to_rfc3339()) }
                            }
                        }
                    }
                }
            }
            (server_detail_hero(&latest, &server, lang))
        }

        @if tab == ServerTab::Status {
            (crate::handlers::admin::vpn_check::editor(&server, vpn_check.as_ref(), lang))
            (crate::handlers::admin::ssh_access::detail_section(&server, ssh_access.as_ref(), ssh_checking, lang))
            (crate::handlers::admin::path_availability::detail_section(Some(&path_current), path_incidents.as_deref(), !assurance_rows.is_empty(), dnstt_check_server, lang))
            div.ed-detail-grid {
                div {
                    (server_detail_uptime_section(
                        uptime_24h.as_ref(),
                        uptime_7d.as_ref(),
                        uptime_30d.as_ref(),
                        lang,
                    ))
                    (server_detail_drift_summary(&missing, &extra, latest.is_some(), &tab_base, lang))
                }
                div {
                    (server_detail_resource_trend_section(&trend_rows, lang))
                }
            }
            (server_detail_kernel_inventory_section(&server, &state.registry, latest.as_ref(), lang))
            p id="quality-measurement-period" class="ed-grid__mut" {
                @match quality_measurement.as_ref() {
                    Some(measurement) if measurement.provisioned_at.is_none() => {
                        (crate::i18n::tr(lang, "Quality not measured until the first successful deployment.", "Измерения качества появятся после первого успешного применения настроек."))
                    }
                    Some(measurement) => {
                        @match measurement.measurement_started_at {
                            Some(started) => { (crate::i18n::tr(lang, "Current target-set measurements since ", "Измерения текущего набора целей с ")) time datetime=(started.to_rfc3339()) { (started.to_rfc3339()) } }
                            None => { (crate::i18n::tr(lang, "Provisioned; awaiting measurements for the current target set.", "Сервер настроен; ожидаются измерения текущего набора целей.")) }
                        }
                    }
                    None => { (crate::i18n::tr(lang, "Measurement period unknown.", "Период измерений неизвестен.")) }
                }
            }
            (server_detail_quality_section(
                quality_24h.as_ref(),
                quality_7d.as_ref(),
                &quality_history,
                lang,
            ))
            (server_detail_assurance_section(&assurance_rows, lang))
        }

        (activity)

        @if tab == ServerTab::Protocols {
            (server_detail_protocols_section(&server, &state.registry, &hidden_map, lang))
            (kernel_floor_rollup(&server_kernel_versions, lang))
            div data-protocol-setting="ports" {
                (server_detail_drift_section(&server, &state.registry, &server_secrets, &observed, &missing, &extra, latest.is_some(), lang))
            }
            (server_detail_kernels_section(&server, &state.registry, lang))
            div data-protocol-setting="naive" {
                (server_detail_naive_config_section(&server, &server_secrets, lang))
            }
            div data-protocol-setting="vless-ws" {
                (server_detail_vlessws_config_section(&server, &server_secrets, lang))
            }
            (server_detail_vmess_section(&server, &server_secrets, lang))
            div data-protocol-setting="vless+grpc" {
                (server_detail_vlessgrpc_section(&server, &server_secrets, lang))
            }
            @if server.kernels.iter().any(|kernel| kernel.0 == "sing-box") {
                div data-protocol-setting="trusttunnel" {
                    (server_detail_trusttunnel_section(&server, &server_secrets, lang))
                }
                div data-protocol-setting="mieru" {
                    (server_detail_mieru_section(&server, &server_secrets, lang))
                }
            }
            div data-protocol-setting="vless+reality" {
                (server_detail_reality_config_section(&server, &server_secrets, lang))
            }
            div data-protocol-setting="hysteria2" {
                (server_detail_hysteria2_obfs_section(&server, lang))
            }
            div data-protocol-setting="quic-tls" {
                (server_detail_quic_tls_section(&server, &server_secrets, lang))
            }
            (server_detail_user_bandwidth_section(&server, &server_secrets, boosty_roster.as_ref(), onboarding_default.as_ref(), lang))
            div data-protocol-setting="shadowsocks-2022" {
                (server_detail_ss2022_mode_section(&server, &server_secrets, lang))
            }
            div data-protocol-setting="dnstt" {
                (server_detail_dnstt_section(&server, &server_secrets, latest.as_ref(), lang))
            }
            div data-protocol-setting="turnrelay" {
                (server_detail_turnrelay_section(&server, &server_secrets, latest.as_ref(), (&routing_candidates, &names), lang))
            }
            div data-protocol-setting="turnrelay-relay" {
                (server_detail_turnrelay_relay_section(&server, &server_secrets, topology.relay_exits.get(&sid), &names, lang))
            }
            @if udp_pair_enabled { (server_detail_udp_pair_section(lang)) }
            (server_detail_reserved_ports_section(&server, &reserved_ports, lang))
            (server_detail_drift_detail_section(&server, drift_live.as_ref(), query.drift_live(), lang))
        }

        @if tab == ServerTab::Grants {
            @let deployed_count = user_count.saturating_sub(pending_users.len());
            div.ed-headrow {
                div.ed-art-eyebrow style="margin: 0;" {
                    (crate::i18n::tr(lang, "Grants", "Выданные доступы")) " "
                    span.ed-tip title=(crate::i18n::tr(
                        lang,
                        "Access is saved in the panel before it is applied on the server. The status is based on the last recorded deployment.",
                        "Доступ сохраняется в панели, а затем применяется на сервере. Статус берётся из журнала применения настроек.",
                    )) { (status("info", lang, "Information", "Информация")) }
                }
                span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    (user_count) (crate::i18n::tr(lang, " of ", " из ")) (all_users.len())
                    " "
                    (crate::i18n::noun_for(lang, all_users.len() as u64, "user granted", "users granted", "пользователя с доступом", "пользователей с доступом", "пользователей с доступом"))
                    " · "
                    @if pending_users_known {
                        (crate::i18n::tr(lang, "applied grants per audit: ", "подтверждено журналом: ")) (deployed_count)
                    } @else {
                        (crate::i18n::tr(lang, "application status unknown", "статус применения неизвестен"))
                    }
                }
            }
            @if !ai_only.is_empty() {
                p.ed-grid__mut {
                    (crate::i18n::tr(lang,"Excluded from VPN grants (AI only) — ", "Пропускаем при выдаче VPN по тарифу «Только AI» — ")) (ai_only.len())
                }
            }
            @if !pending_users.is_empty() {
                div style="display: flex; align-items: center; gap: 10px; flex-wrap: wrap; border: 1px solid var(--warm); border-left-width: 3px; background: color-mix(in oklab, var(--warm) 9%, var(--paper)); padding: 9px 12px; margin: 10px 0;" {
                    span style="font-family: var(--mono); font-size: 11px; color: var(--warm);" {
                        (icon("triangle-alert")) b {
                            (pending_users.len())
                            (crate::i18n::tr(lang, " grants awaiting confirmation at page load: ", " — доступы без подтверждения на момент открытия страницы: "))
                        }
                        (pending_users.iter().map(|u| u.0.as_str()).collect::<Vec<_>>().join(", "))
                    }
                    div style="margin-left: auto;" {
                        a href="#deployment-status" class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                            (icon("activity")) (crate::i18n::tr(lang, "Deployment status", "Статус применения настроек"))
                        }
                    }
                }
            }
        @let grant_ready = grant_readiness.is_eligible();
        @if server_role == vpnctl_inventory::ServerRole::WorkloadOnly {
            div class="ed-alert ed-alert--warn" {
                (crate::i18n::tr(lang, "This server is reserved for internal workloads. It cannot be assigned to users.", "Этот сервер предназначен для внутренних задач. Выдача доступа пользователям отключена."))
            }
        } @else if all_users.is_empty() {
            p style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 8px 0;" {
                (crate::i18n::tr(lang, "There are no users yet. ", "Пользователей пока нет. "))
                a href="/admin/users#new-user-id" style="color: var(--ink);" { (crate::i18n::tr(lang, "Create a user", "Создать пользователя")) }
                (crate::i18n::tr(lang, " and return here to grant access.", " и вернитесь сюда, чтобы выдать доступ."))
            }
        } @else {
            @let sid_enc_b = path_segment_encode(&server.id.0);
            @let ungranted = all_users.iter().filter(|u| !u.disabled && !ai_only.contains(&u.id) && !granted_user_ids.contains(&u.id)).collect::<Vec<_>>();
            @let granted_count = granted_user_ids.len();
            @if !grant_ready {
                div style="border: 1px solid var(--warm); border-left-width: 3px; background: color-mix(in oklab, var(--warm) 8%, var(--paper)); padding: 9px 12px; margin: 0 0 10px; font-family: var(--serif); font-size: 12px; line-height: 1.55; color: var(--ink);" {
                    (icon("triangle-alert"))
                    " "
                    b { (crate::i18n::tr(lang, "New grants are paused. ", "Выдача доступа приостановлена. ")) }
                    (crate::i18n::tr(
                        lang,
                        "The deploy key has not been verified on the SSH route vpnctld will use. Existing grants and revokes remain available. ",
                        "Вход по SSH-ключу панели ещё не подтверждён. Ранее выданные доступы остаются в списке, их можно отозвать. ",
                    ))
                    span.ed-mono title=(grant_readiness.reason(lang)) { (grant_readiness.reason(lang)) }
                    " · "
                    a href=(crate::handlers::admin::grant_targets::GrantReadiness::check_href(&server.id)) style="color: var(--acc);" {
                        (crate::i18n::tr(lang, "check SSH access", "проверить SSH-доступ"))
                    }
                    " · "
                    a href=(crate::handlers::admin::grant_targets::GrantReadiness::push_key_href(&server.id)) style="color: var(--acc);" {
                        (crate::i18n::tr(lang, "install SSH key", "установить SSH-ключ"))
                    }
                }
            }
            div.ed-inbar {
                span.ed-inbar__label { (crate::i18n::tr(lang, "grant access", "выдать доступ")) }
                @if grant_ready {
                    form method="post" action=(format!("/admin/servers/{sid_enc_b}/grants"))
                         style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center;" {
                        input type="text" name="user_id" required="required"
                              aria-label=(crate::i18n::tr(lang, "User ID", "ID пользователя"))
                              placeholder=(crate::i18n::tr(lang, "user id…", "id пользователя…"))
                              style="width: 150px;";
                        button type="submit" class="ed-abtn ed-abtn--primary ed-abtn--sm" {
                            (icon("plus")) (crate::i18n::tr(lang, "grant", "выдать"))
                        }
                    }
                } @else {
                    span.ed-grid__mut {
                        (crate::i18n::tr(lang, "manual grant paused until SSH access is verified", "ручная выдача приостановлена до проверки SSH-доступа"))
                    }
                }
                span.ed-tip title=(crate::i18n::tr(
                    lang,
                    "Saving access starts a background update for this server. Check the deployment status before sharing the user’s subscription.",
                    "После выдачи доступа панель запускает обновление сервера. Перед отправкой подписки проверьте статус применения настроек.",
                )) { (status("info", lang, "Information", "Информация")) }
                div style="margin-left: auto; display: flex; flex-wrap: wrap; align-items: flex-start; gap: 8px;" {
                    @if grant_ready && !ungranted.is_empty() {
                        form method="post"
                             action=(format!("/admin/servers/{sid_enc_b}/grants/_grant-all"))
                             style="margin: 0; padding: 0;" {
                            button type="submit"
                                   title=(crate::i18n::tr(
                                       lang,
                                       "Grant to active VPN and VPN + AI accounts without access.",
                                       "Выдать доступ активным пользователям с тарифами VPN и VPN + AI.",
                                   ))
                                   class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                                (icon("plus")) (crate::i18n::tr(lang, "grant all VPN plans ", "Выдать всем с тарифом VPN "))
                                "(" (ungranted.len()) ")"
                            }
                        }
                    }
                    @if granted_count > 0 {
                        details {
                            summary.ed-abtn.ed-abtn--secondary.ed-abtn--sm {
                                (icon("unlink")) (crate::i18n::tr(lang, "revoke all ", "отозвать все "))
                                "(" (granted_count) ")…"
                            }
                            form method="post"
                                 action=(format!("/admin/servers/{sid_enc_b}/grants/_revoke-all"))
                                 style="display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin-top: 8px;" {
                                @let confirm_pattern = {
                                    let mut pattern = String::with_capacity(server.id.0.len());
                                    for ch in server.id.0.chars() {
                                        if matches!(ch, '\\' | '.' | '+' | '*' | '?' | '(' | ')' | '[' | ']' | '{' | '}' | '|' | '^' | '$' | '/') {
                                            pattern.push('\\');
                                        }
                                        pattern.push(ch);
                                    }
                                    pattern
                                };
                                @let confirm_label = crate::i18n::tr(lang, "Type the server ID", "Введи ID сервера");
                                label for="bulk-revoke-confirm" { (confirm_label) " " code { (&server.id.0) } }
                                input id="bulk-revoke-confirm" type="text" name="confirm" required
                                      pattern=(confirm_pattern) title=(format!("{confirm_label} {}", server.id.0))
                                      autocomplete="off" autocapitalize="none" spellcheck="false"
                                      style="width: min(100%, 16rem);";
                                button type="submit" class="ed-abtn ed-abtn--danger ed-abtn--sm" {
                                    (crate::i18n::tr(lang, "revoke access", "отозвать доступ"))
                                }
                            }
                        }
                    }
                }
            }
            @let grant_sort = query.grant_sort.as_deref().unwrap_or("id");
            @let sort_href = |kind: &str| -> String {
                format!("/admin/servers/{}/grants?grant_sort={kind}", path_segment_encode(&server.id.0))
            };
            div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin: 2px 0 6px;" {
                (crate::i18n::tr(lang, "sort: ", "сортировка: "))
                @for (kind, label) in [("id", "id"), ("presence", crate::i18n::tr(lang, "online", "онлайн")), ("traffic", crate::i18n::tr(lang, "traffic", "трафик"))] {
                    @let direction = if kind == "id" { "arrow-up" } else { "arrow-down" };
                    @let sort_name = if kind == "id" { crate::i18n::tr(lang, "Ascending", "По возрастанию") } else { crate::i18n::tr(lang, "Descending", "По убыванию") };
                    @if grant_sort == kind {
                        span style="color: var(--ink); text-decoration: underline; margin-right: 8px;" { (label) span role="img" aria-label=(sort_name) { (icon(direction)) } }
                    } @else {
                        a href=(sort_href(kind)) style="color: var(--mute); margin-right: 8px;" { (label) span role="img" aria-label=(sort_name) { (icon(direction)) } }
                    }
                }
            }
            @let granted_rows = {
                let mut v = all_users.iter().filter(|u| granted_user_ids.contains(&u.id)).collect::<Vec<_>>();
                v.sort_by(|a, b| {
                    let pa = pending_users.contains(&a.id);
                    let pb = pending_users.contains(&b.id);
                    let ca = grants_presence.count(&a.id);
                    let cb = grants_presence.count(&b.id);
                    let ta = grants_traffic.get(&a.id).copied().unwrap_or(0);
                    let tb = grants_traffic.get(&b.id).copied().unwrap_or(0);
                    let by_metric = match grant_sort {
                        "presence" => cb.cmp(&ca).then(tb.cmp(&ta)),
                        "traffic" => tb.cmp(&ta).then(cb.cmp(&ca)),
                        _ => std::cmp::Ordering::Equal,
                    };
                    pb.cmp(&pa).then(by_metric).then(a.id.0.cmp(&b.id.0))
                });
                v
            };
            table.ed-grid tabindex="0" aria-label=(crate::i18n::tr(lang, "Granted users", "Пользователи с доступом")) style="margin-top: 4px;" {
                thead {
                    tr {
                        th style="width: 34px;" { "№" }
                        th { (crate::i18n::tr(lang, "user", "пользователь")) }
                        th { (crate::i18n::tr(lang, "presence", "присутствие")) }
                        th.num { (crate::i18n::tr(lang, "weighted traffic 24h", "взвеш. трафик 24ч")) }
                        th { (crate::i18n::tr(lang, "keys on node", "ключи на ноде")) }
                        th style="width: 130px;" { (crate::i18n::tr(lang, "granted", "выдан")) }
                        th style="width: 110px;" {}
                    }
                }
                tbody {
                    @for (idx, u) in granted_rows.iter().enumerate() {
                        @let uid_enc = path_segment_encode(&u.id.0);
                        @let conns = grants_presence.count(&u.id);
                        @let bytes = grants_traffic.get(&u.id).copied().unwrap_or(0);
                        @let is_pending = pending_users.contains(&u.id);
                        tr class=(if is_pending { "on-warn" } else if conns > 0 { "on-green" } else { "" }) {
                            td.ed-grid__mut { (format!("{:02}", idx + 1)) }
                            td { a.ed-grid__id href=(format!("/admin/users/{uid_enc}")) { (u.id.0) } }
                            td.ed-grid__sm { (grants_presence.badge(&u.id, lang)) }
                            td.num {
                                @if bytes > 0 { (humanize_bytes(bytes)) }
                                @else { span.ed-grid__mut { "—" } }
                            }
                            td.ed-grid__sm {
                                @if !pending_users_known {
                                    span.ed-grid__mut { (crate::i18n::tr(lang, "application unknown", "применение неизвестно")) }
                                } @else if is_pending {
                                    span.ed-grid__flag { (icon("triangle-alert")) (crate::i18n::tr(lang, "pending deploy", "ожидает применения")) }
                                } @else {
                                    span { (icon("check")) (crate::i18n::tr(lang, "applied per audit", "применён по журналу")) }
                                }
                            }
                            td.ed-grid__mut.ed-grid__sm {
                                @match grant_dates.get(&u.id).copied().flatten() {
                                    Some(ts) => (format_msk_iso(ts)),
                                    None => span title=(crate::i18n::tr(
                                        lang,
                                        "Grant is older than grant-date tracking; its date was not recorded.",
                                        "Доступ был выдан до того, как панель начала сохранять дату выдачи.",
                                    )) { "—" },
                                }
                            }
                            td.num {
                                form method="post"
                                     action=(format!("/admin/servers/{sid_enc_b}/grants/{uid_enc}/revoke"))
                                     data-confirm=(crate::i18n::tr(lang, "Revoke this user's access to the server? Access ends after the next deploy.", "Отозвать доступ пользователя к серверу? Доступ прекратится после применения настроек на сервере."))
                                     style="margin: 0; padding: 0; display: inline;" {
                                    button type="submit"
                                           title=(match lang {
                                               crate::i18n::Locale::En => format!("Revoke {}'s access on {}", u.id.0, server.id.0),
                                               crate::i18n::Locale::Ru => format!("Отозвать доступ {} на {}", u.id.0, server.id.0),
                                           })
                                           class="ed-abtn ed-abtn--warning ed-abtn--sm" {
                                        (icon("unlink")) (crate::i18n::tr(lang, "revoke", "отозвать"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if !ungranted.is_empty() {
                div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap; font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 8px;" {
                    (crate::i18n::tr(lang, "not granted: ", "без доступа: "))
                    b style="color: var(--ink);" { (ungranted.len()) }
                    @if grant_ready {
                        @for u in &ungranted {
                            form method="post"
                                 action=(format!("/admin/servers/{sid_enc_b}/grants/{}", path_segment_encode(&u.id.0)))
                                 style="margin: 0; padding: 0; display: inline;" {
                                button type="submit"
                                       title=(match lang {
                                           crate::i18n::Locale::En => format!("Grant {} access on {}", u.id.0, server.id.0),
                                           crate::i18n::Locale::Ru => format!("Выдать {} доступ на {}", u.id.0, server.id.0),
                                       })
                                       class="ed-grant-chip off" style="cursor: pointer;" {
                                    (icon("plus")) (u.id.0) " — " (crate::i18n::tr(lang, "grant", "выдать"))
                                }
                            }
                        }
                    } @else {
                        span style="color: var(--warm);" {
                            (crate::i18n::tr(lang, "new grants paused until SSH access is verified", "выдача доступа приостановлена до проверки SSH-подключения"))
                        }
                    }
                }
            }
        }
        }


        @if tab == ServerTab::Setup {
            (maintenance)
            div.ed-art-eyebrow {
                (crate::i18n::tr(lang, "Node setup · verified at last probe", "Настройка ноды · сверено последней пробой")) " "
                span.ed-tip title=(crate::i18n::tr(
                    lang,
                    "Each row is re-checked on every probe. A ⚠ here means the node drifted from its bootstrapped state.",
                    "Каждая строка перепроверяется каждой пробой. ⚠ значит, что нода уехала от состояния после bootstrap.",
                )) { (status("info", lang, "Information", "Информация")) }
            }
            @let ok = |b: bool| -> Markup {
                if b { html! { span style="color: var(--green);" { (status("check", lang, "Verified", "Проверено")) } } }
                else { html! { span style="color: var(--warm);" { (status("triangle-alert", lang, "Not verified", "Не проверено")) } } }
            };
            @let observation_icon = |value: Option<bool>| -> Markup {
                value.map_or_else(
                    || status("circle-dashed", lang, "No observation", "Нет замера"),
                    ok,
                )
            };
            @let kernels_reported = latest.as_ref()
                .and_then(|h| h.kernel_versions_json.as_deref())
                .and_then(|j| serde_json::from_str::<serde_json::Value>(j).ok())
                .and_then(|v| v.as_object().map(|o| {
                    let mut parts: Vec<String> = o.iter()
                        .map(|(k, ver)| format!("{k} {}", ver.as_str().unwrap_or("?")))
                        .collect();
                    parts.sort();
                    parts.join(" · ")
                }));
            table.ed-feed style="margin: 8px 0 16px;" {
                tbody {
                    tr {
                        td style="width: 20px;" { (ok(latest.is_some())) }
                        td { b { (crate::i18n::tr(lang, "deploy key installed", "SSH-ключ панели установлен")) } }
                        td.num.ed-grid__mut.ed-grid__sm {
                            @if latest.is_some() { (crate::i18n::tr(lang, "probe reaches the node over it", "проба ходит на ноду по нему")) }
                            @else { (crate::i18n::tr(lang, "no probe yet — key unverified", "проб ещё нет — ключ не проверен")) }
                        }
                    }
                    tr {
                        td { (ok(kernels_reported.is_some())) }
                        td { b { (crate::i18n::tr(lang, "kernels installed", "ядра установлены")) } }
                        td.num.ed-grid__mut.ed-grid__sm {
                            @match &kernels_reported {
                                Some(k) => (k),
                                None => (crate::i18n::tr(lang, "no version report yet", "версий ещё нет")),
                            }
                        }
                    }
                    tr {
                        td { (observation_icon(fresh_health.and_then(|h| h.sing_box_active))) }
                        td { b { "sing-box " (crate::i18n::tr(lang, "service active", "сервис активен")) } }
                        td.num.ed-grid__mut.ed-grid__sm {
                            (service_probe_label(fresh_health.and_then(|h| h.sing_box_active), lang))
                        }
                    }
                    tr {
                        td { (observation_icon(fresh_health.and_then(|h| h.fail2ban_active))) }
                        td { b { "fail2ban " (crate::i18n::tr(lang, "active · sshd jail", "активен · sshd jail")) } }
                        td.num.ed-grid__mut.ed-grid__sm {
                            (service_probe_label(fresh_health.and_then(|h| h.fail2ban_active), lang))
                        }
                    }
                    tr {
                        td { (ok(server.trusted_host_fingerprint.is_some())) }
                        td { b { (crate::i18n::tr(lang, "host fingerprint pinned", "отпечаток хоста запинен")) } }
                        td.num.ed-grid__mut.ed-grid__sm title=(server.trusted_host_fingerprint.as_deref().unwrap_or("")) {
                            @match server.trusted_host_fingerprint.as_deref() {
                                Some(fp) => (fp_short(fp)),
                                None => (crate::i18n::tr(lang, "pin below", "запинь ниже")),
                            }
                        }
                    }
                    tr {
                        td { (ok(clash_ok)) }
                        td { b { (crate::i18n::tr(lang, "Clash · sing-box flows", "Clash · потоки sing-box")) } }
                        td.ed-grid__mut.ed-grid__sm { (source_status(telemetry.clash, lang)) }
                    }
                    tr {
                        td { (ok(matches!(telemetry.stats, Some(crate::snapshot_cache::ObservationStatus::Fresh(_))))) }
                        td { b { (crate::i18n::tr(lang, "Stats · sing-box bytes", "Stats · байты sing-box")) } }
                        td.ed-grid__mut.ed-grid__sm { (source_status(telemetry.stats, lang)) }
                    }
                    tr {
                        @let log_bytes = latest.as_ref().and_then(|h| h.sing_box_log_bytes);
                        @let log_ok = log_bytes.map(|b| b <= 500 * 1024 * 1024);
                        td { (observation_icon(log_ok)) }
                        td { b { "sing-box.log " (crate::i18n::tr(lang, "under the 500 MiB alert", "меньше алертных 500 MiB")) } }
                        td.num.ed-grid__mut.ed-grid__sm {
                            @match log_bytes {
                                Some(b) => { (humanize_bytes(b)) @if log_ok == Some(false) { " — " (crate::i18n::tr(lang, "above the alert threshold", "выше порога оповещения")) } },
                                None => (service_probe_label(None, lang)),
                            }
                        }
                    }
                }
            }
            @let bootstrap_row = server_audit.iter().find(|e| e.action.starts_with("server.bootstrap") || e.action == "bootstrap");
            div style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin: 0 0 16px;" {
                (crate::i18n::tr(lang, "bootstrap record: ", "запись bootstrap: "))
                @match bootstrap_row {
                    Some(e) => { b { (format_msk_iso(e.ts)) } " · " (crate::i18n::tr(lang, "by ", "запустил ")) (e.actor) },
                    None => (crate::i18n::tr(lang, "none in the audit window (imported or pre-wizard node)", "нет в окне аудита (импорт или до-мастерная нода)")),
                }
            }

            (server_detail_fingerprint_section(&server, lang))
            (server_detail_routing_policy_section(&server, server_role, &routing_candidates, &names, routing_error.as_deref(), lang))
            (server_detail_client_detour_section(&server, client_detour_via.as_ref(), &client_detour_candidates, &names, lang))
            @if server_role == vpnctl_inventory::ServerRole::VpnExit {
                @for profile in [vpnctl_inventory::sqlite::direct_ipv6::Profile::Reality, vpnctl_inventory::sqlite::direct_ipv6::Profile::Grpc] {
                    @if client_detour_via.is_none() || profile == vpnctl_inventory::sqlite::direct_ipv6::Profile::Reality {
                        @let visible = hidden_map.get(&vpnctl_core::ProtocolId(profile.protocol().into())) == Some(&false);
                        (server_detail_direct_ipv6_section(&server, client_detour_via.as_ref(), profile, &server_secrets, visible, lang))
                    }
                }
                @if let Some(audience) = &subscription_audience {
                    (server_detail_subscription_audience_section(&server, audience, &users, lang))
                }
            }
            (server_detail_desktop_subscription_section(&server, desktop_subscription_core.as_deref(), lang))
            (server_detail_display_name_section(&server, display_name.as_deref(), legacy_subscription_label.as_deref(), lang))
            (server_detail_billing_section(&server, server_billing.as_ref(), metered_billing.as_ref(), lang))
            (server_detail_auto_suppress_section(&server, auto_suppress_optin, suppressed_at.as_deref(), lang))
            (server_detail_push_deploy_key_section(&server, lang))

            @if let Some(provider) = crate::serverscamp::Provider::from_hoster(&server.hoster) {
                div.ed-rule {}
                a.ed-abtn.ed-abtn--secondary href=(crate::serverscamp::web::path(&server.id)) {
                    (crate::serverscamp::web::title(lang, Some(provider)))
                }
                @if provider == crate::serverscamp::Provider::Clouding && server.jump_via.is_some() {
                    p.ed-form-hint {
                        (crate::i18n::tr(lang, "Clouding replacement uses the SSH gateway for the original VPS. Automatic starts require a direct client route and zero recent VPN traffic, and recheck the gateway and source pins before every paid order. The replacement must pass direct checks from vpnctld before the gateway is removed from the node's settings.",
                            "При замене Clouding исходный VPS проверяется через SSH-шлюз. Для автозапуска нужны прямой клиентский маршрут и шесть минут без VPN-трафика и подключений. Перед каждым платным заказом vpnctl заново сверяет ключи шлюза и сервера. Шлюз будет убран из настроек узла после проверки прямого доступа к новому VPS из vpnctld."))
                    }
                }
            }

            div.ed-rule {}
            div style="margin: 18px 0 8px;" {
                a href=(format!("/admin/servers/{}/delete-confirm", path_segment_encode(&server.id.0)))
                  title=(crate::i18n::tr(
                      lang,
                      "Remove this server from the inventory (grants + secrets + protocols cascade). Opens a retype-to-confirm page.",
                      "Удалить сервер из панели вместе с настройками протоколов, ключами и доступами. На следующем шаге потребуется подтвердить ID сервера.",
                  ))
                  class="ed-abtn ed-abtn--danger" {
                    (icon("trash-2")) (crate::i18n::tr(lang, "delete this server…", "удалить этот сервер…"))
                }
            }
        }
    };
    Ok(render_page(&state, "servers", &theme, &accent, lang, body).await)
}

fn service_probe_label(active: Option<bool>, lang: crate::i18n::Locale) -> &'static str {
    match active {
        Some(true) => tr(lang, "Active", "Активен"),
        Some(false) => tr(lang, "Inactive", "Неактивен"),
        None => tr(lang, "No observation", "Нет замера"),
    }
}
