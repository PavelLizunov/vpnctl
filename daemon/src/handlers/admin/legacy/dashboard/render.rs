use std::collections::{HashMap, HashSet};

use crate::handlers::admin::icons::{icon, status};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::abuse::{dashboard_abuse_summary, load_likely_shared, sharing_review};
use super::fleet::{
    dashboard_fleet_table, dashboard_fleet_uptime, dashboard_health_feed,
    dashboard_quality_ranking, kernel_floor_rollup,
};
use super::telemetry::dashboard_heavy_users;
use crate::AppState;
use crate::handlers::admin::helpers::{internal_error, render_page, theme_accent_lang};
use crate::handlers::admin::legacy::server_detail::detail_tabs;
use crate::handlers::admin::legacy::user_sections::{
    pick_vpn_sparkline_window, window_picker_section,
};

struct DashboardStats {
    servers: i64,
    users: i64,
    disabled_users: i64,
    grants_by_server: HashMap<vpnctl_core::ServerId, i64>,
    distinct_protocols: usize,
}

async fn collect_dashboard_data(
    state: &AppState,
) -> anyhow::Result<(DashboardStats, Vec<vpnctl_core::Server>)> {
    let (servers_count, users_count, disabled_users_count, grants_by_server, server_list) = tokio::try_join!(
        state.inv.count_servers(),
        state.inv.count_users(),
        state.inv.count_disabled_users(),
        state.inv.users_count_per_server(),
        state.inv.list_scheduled_servers(),
    )?;
    let distinct_protocols: HashSet<_> = server_list
        .iter()
        .flat_map(|s| s.enabled_protocols.iter().map(|p| p.0.as_str()))
        .collect();
    Ok((
        DashboardStats {
            servers: servers_count,
            users: users_count,
            disabled_users: disabled_users_count,
            grants_by_server,
            distinct_protocols: distinct_protocols.len(),
        },
        server_list,
    ))
}

fn dashboard_summary_bar(
    stats: &DashboardStats,
    flows: &Markup,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let grants = stats.grants_by_server.values().sum::<i64>();
    let tip = tr(
        lang,
        "Server, user and access counts are updated whenever you open or refresh this page.",
        "Количество серверов, пользователей и выданных доступов обновляется при открытии или обновлении страницы.",
    );
    html! {
        div.ed-sumbar {
            h1.ed-sumbar__h {
                (tr(lang, "fleet ", "VPN "))
                em { (tr(lang, "at a glance", "одним взглядом")) }
            }
            span.ed-tip title=(tip) { (status("info", lang, "Information", "Информация")) }
            span.ed-sumbar__stat {
                b { (stats.servers) } " "
                (crate::i18n::noun_for(lang, stats.servers as u64, "server", "servers", "сервер", "сервера", "серверов"))
            }
            span.ed-sumbar__stat {
                b { (stats.users) } " "
                (crate::i18n::noun_for(lang, stats.users as u64, "user", "users", "пользователь", "пользователя", "пользователей"))
                @if stats.disabled_users > 0 {
                    " · "
                    a.ed-sumbar__warn href="/admin/users"
                      title=(tr(
                          lang,
                          "Open the user list to review paused accounts.",
                          "Откройте список пользователей, чтобы посмотреть, чьи учётные записи приостановлены.",
                      )) {
                        b { (stats.disabled_users) } (tr(lang, " paused", " на паузе"))
                    }
                }
            }
            span.ed-sumbar__stat {
                b { (grants) } " "
                (crate::i18n::noun_for(lang, grants as u64, "grant", "grants", "доступ", "доступа", "доступов"))
            }
            span.ed-sumbar__stat {
                b { (stats.distinct_protocols) } " "
                (crate::i18n::noun_for(lang, stats.distinct_protocols as u64, "protocol", "protocols", "протокол", "протокола", "протоколов"))
            }
            span.ed-sumbar__stat { (flows) }
            span.ed-sumbar__live {
                (icon("circle"))
                "vpnctld " b { (vpnctl_core::build_version()) } " "
                em { (tr(lang, "live", "активен")) }
            }
        }
    }
}

#[derive(serde::Deserialize, Default)]
pub(crate) struct DashboardQuery {
    pub vpn_window: Option<String>,
    pub q: Option<String>,
    pub level: Option<String>,
    pub min_score: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum DashboardTab {
    Overview,
    Activity,
    Sharing,
}

impl DashboardTab {
    fn slug(self) -> &'static str {
        match self {
            DashboardTab::Overview => "overview",
            DashboardTab::Activity => "activity",
            DashboardTab::Sharing => "sharing",
        }
    }
}

pub(crate) async fn dashboard(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<DashboardQuery>,
) -> Result<Markup, Response> {
    dashboard_render(headers, state, query, DashboardTab::Overview).await
}

pub(crate) async fn dashboard_activity(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<DashboardQuery>,
) -> Result<Markup, Response> {
    dashboard_render(headers, state, query, DashboardTab::Activity).await
}

pub(crate) async fn sharing(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<DashboardQuery>,
) -> Result<Markup, Response> {
    dashboard_render(headers, state, query, DashboardTab::Sharing).await
}

async fn dashboard_render(
    headers: HeaderMap,
    state: AppState,
    query: DashboardQuery,
    tab: DashboardTab,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let window = pick_vpn_sparkline_window(query.vpn_window.as_deref());
    let since_hours = if window.slug == "all" {
        u32::MAX
    } else {
        window.cells * window.bucket_hours
    };
    let (stats, server_list_fleet) = collect_dashboard_data(&state)
        .await
        .map_err(internal_error)?;

    // The ranking uses the same rolling hours and raw-plus-daily merge as the
    // linked user Traffic tab. Daily rows contribute only the remainder a
    // partially retained raw day does not cover.
    let heavy_users = async {
        state
        .inv
        .top_users_by_traffic(since_hours, 5)
        .await
        .unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", error = %e, "top users traffic query failed");
            Vec::new()
        })
    };
    let names =
        crate::handlers::admin::helpers::server_names(&state.inv, &server_list_fleet).await?;
    let topology =
        crate::handlers::admin::topology::Topology::load(&state.inv, &server_list_fleet).await?;
    let auto_replacement_servers: HashSet<_> = state
        .inv
        .serverscamp_auto_policies()
        .await
        .map_err(|error| internal_error(error.into()))?
        .into_iter()
        .map(|policy| policy.server_id)
        .collect();
    let mut current_paths = std::collections::HashMap::new();
    let path_now = chrono::Utc::now();
    for server in &server_list_fleet {
        let path = crate::handlers::admin::path_availability::load(&state, server, path_now).await;
        current_paths.insert(server.id.clone(), path);
    }

    let fleet_uptime = async {
        let mut set = tokio::task::JoinSet::new();
        for s in &server_list_fleet {
            let inv = state.inv.clone();
            let sid = s.id.clone();
            set.spawn(async move {
                let (u24h, u7d, u30d) = tokio::join!(
                    inv.uptime_for_server(&sid, 24),
                    inv.uptime_for_server(&sid, 24 * 7),
                    inv.uptime_for_server(&sid, 24 * 30),
                );
                (sid, [u24h.ok(), u7d.ok(), u30d.ok()])
            });
        }
        let mut results = std::collections::HashMap::new();
        while let Some(res) = set.join_next().await {
            if let Ok((sid, stats)) = res {
                results.insert(sid, stats);
            }
        }
        server_list_fleet
            .iter()
            .map(|s| {
                (
                    s.id.clone(),
                    results.remove(&s.id).unwrap_or([None, None, None]),
                )
            })
            .collect::<Vec<_>>()
    };

    let fleet_quality = async {
        let mut set = tokio::task::JoinSet::new();
        for s in &server_list_fleet {
            let inv = state.inv.clone();
            let sid = s.id.clone();
            set.spawn(async move {
                let (q24_res, q7_res) = tokio::join!(
                    inv.provisioned_service_quality_for_server(
                        &sid,
                        24,
                        vpnctl_inventory::QUALITY_MIN_SAMPLES
                    ),
                    inv.provisioned_service_quality_for_server(
                        &sid,
                        24 * 7,
                        vpnctl_inventory::QUALITY_MIN_SAMPLES
                    ),
                );
                let q24 = q24_res.unwrap_or_else(|_| {
                    vpnctl_inventory::score_samples(&[], 24, vpnctl_inventory::QUALITY_MIN_SAMPLES)
                });
                let q7 = q7_res.unwrap_or_else(|_| {
                    vpnctl_inventory::score_samples(
                        &[],
                        24 * 7,
                        vpnctl_inventory::QUALITY_MIN_SAMPLES,
                    )
                });
                (sid, q24, q7)
            });
        }
        let mut results = std::collections::HashMap::new();
        while let Some(res) = set.join_next().await {
            if let Ok((sid, q24, q7)) = res {
                results.insert(sid, (q24, q7));
            }
        }
        server_list_fleet
            .iter()
            .map(|s| {
                let (q24, q7) = results.remove(&s.id).unwrap_or_else(|| {
                    (
                        vpnctl_inventory::score_samples(
                            &[],
                            24,
                            vpnctl_inventory::QUALITY_MIN_SAMPLES,
                        ),
                        vpnctl_inventory::score_samples(
                            &[],
                            24 * 7,
                            vpnctl_inventory::QUALITY_MIN_SAMPLES,
                        ),
                    )
                });
                (s, q24, q7)
            })
            .collect::<Vec<_>>()
    };

    let kernel_versions = state.inv.kernel_versions_fleet().await.unwrap_or_else(|e| {
        tracing::warn!(target = "vpnctld::admin", error = %e, "kernel_versions_fleet failed");
        Vec::new()
    });

    let latest_health_per_server: Vec<(
        vpnctl_core::ServerId,
        Option<vpnctl_inventory::NodeHealthRow>,
    )> = {
        let health_map = state
            .inv
            .latest_node_health_fleet()
            .await
            .unwrap_or_else(|e| {
                tracing::warn!(target = "vpnctld::admin", error = %e, "latest_node_health_fleet failed");
                std::collections::HashMap::new()
            });
        server_list_fleet
            .iter()
            .map(|s| (s.id.clone(), health_map.get(&s.id).cloned()))
            .collect()
    };

    let vpn_exits: std::collections::HashSet<_> = state
        .inv
        .list_scheduled_fleet_servers()
        .await
        .map_err(|error| internal_error(error.into()))?
        .into_iter()
        .map(|server| server.id)
        .collect();
    let active_conns_now: std::collections::HashMap<_, _> = server_list_fleet
        .iter()
        .map(|server| {
            (
                server.id.clone(),
                crate::handlers::admin::live_telemetry::NodeTelemetry::read(
                    &state.snapshot_cache,
                    server,
                    vpn_exits.contains(&server.id),
                ),
            )
        })
        .collect();
    let overview_alerts = async {
        let recent_alerts = state.inv.recent_alerts(5, false).await.unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", error = %e, "recent_alerts failed");
            Vec::new()
        });
        let unacked_total = state.inv.unacked_alert_count().await.unwrap_or_else(|e| {
            tracing::warn!(target = "vpnctld::admin", error = %e, "unacked_alert_count failed");
            recent_alerts.len() as u64
        });

        (recent_alerts, unacked_total)
    };

    let traffic_now = chrono::Utc::now().timestamp();
    let nic_day = crate::handlers::admin::nic_traffic::NicWindow::load(
        &state.inv,
        &server_list_fleet,
        traffic_now,
        24,
    )
    .await
    .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let idle_servers: HashSet<_> = nic_day
        .nodes
        .iter()
        .filter(|(id, usage)| {
            usage.complete
                && usage.total_bytes == 0
                && stats.grants_by_server.get(*id).copied().unwrap_or(0) == 0
                && active_conns_now
                    .get(*id)
                    .and_then(|node| node.count())
                    .unwrap_or(0)
                    == 0
        })
        .map(|(id, _)| id)
        .collect();
    let selected_hours = crate::handlers::admin::nic_traffic::hours(window.slug);
    let activity_data = if tab == DashboardTab::Activity {
        let (heavy_users, fleet_uptime) = tokio::join!(heavy_users, fleet_uptime);
        let nic_selected = if selected_hours == 24 {
            None
        } else {
            Some(
                crate::handlers::admin::nic_traffic::NicWindow::load(
                    &state.inv,
                    &server_list_fleet,
                    traffic_now,
                    selected_hours,
                )
                .await
                .map_err(|e| internal_error(anyhow::Error::new(e)))?,
            )
        };
        Some((heavy_users, fleet_uptime, nic_selected))
    } else {
        None
    };
    let overview_data = if tab == DashboardTab::Overview {
        Some(tokio::join!(fleet_quality, overview_alerts))
    } else {
        None
    };
    let likely_shared = if tab != DashboardTab::Activity {
        load_likely_shared(&state.inv).await
    } else {
        None
    };

    let flows = crate::handlers::admin::live_telemetry::flow_total(active_conns_now.values(), lang);

    let body = html! {
        div.ed-art-eyebrow { (crate::i18n::t(lang, crate::i18n::K::PageDashboard)) }
        (dashboard_summary_bar(&stats, &flows, lang))
        (dashboard_tabs(tab.slug(), lang))

        @if let Some((heavy_users, _, _)) = &activity_data {
            (window_picker_section("/admin/activity", window.slug, lang))
            (dashboard_heavy_users(heavy_users, window, lang))
        }

        (crate::handlers::admin::path_availability::fleet_summary(&server_list_fleet, &current_paths, &names, lang))
        (dashboard_fleet_table(&server_list_fleet, &latest_health_per_server, &active_conns_now, &nic_day, &kernel_versions, &current_paths, &names, &topology, &auto_replacement_servers, &stats.grants_by_server, &idle_servers, lang))

        @if let Some((fleet_quality, (recent_alerts, unacked_total))) = overview_data {
            (super::probe_reports::panel(state.vpnrouter_probes.rows(), &server_list_fleet, &names, lang))
            (super::quality_reports::panel(state.vpnrouter_quality.rows(), &server_list_fleet, &names, lang))
            (dashboard_quality_ranking(&fleet_quality, &names, &stats.grants_by_server, &idle_servers, lang))
            div.ed-dash-cols {
                (dashboard_abuse_summary(likely_shared.as_deref(), lang))
                (dashboard_health_feed(&recent_alerts, unacked_total, lang))
            }
            div style="margin-top: 14px;" {
                a href="/admin/activity#vpn-traffic"
                  style="display: inline-block; font-family: var(--mono); font-size: 12px; color: var(--mute); text-decoration: none; border: 1px solid var(--rule); border-radius: 3px; padding: 4px 10px;" {
                    (icon("history"))
                    (crate::i18n::tr(
                        lang,
                        "Traffic history · 1 / 7 / 30 days",
                        "История трафика · 1 / 7 / 30 дней",
                    ))
                }
            }
        }

        @if let Some((_, fleet_uptime, nic_selected)) = &activity_data {
            (dashboard_fleet_uptime(fleet_uptime, lang))
            div id="vpn-traffic" style="margin-top:24px;" {
                (crate::handlers::admin::nic_traffic::panel(nic_selected.as_ref().unwrap_or(&nic_day), &active_conns_now, lang))
            }
            (kernel_floor_rollup(&kernel_versions, lang))
        }

        @if tab == DashboardTab::Sharing {
            (sharing_review(likely_shared.as_deref(), &query, lang))
        }
    };
    Ok(render_page(&state, "dashboard", &theme, &accent, lang, body).await)
}

pub(super) fn dashboard_tabs(active: &str, lang: crate::i18n::Locale) -> Markup {
    detail_tabs(
        "/admin",
        active,
        &[
            ("overview", crate::i18n::tr(lang, "Overview", "Обзор")),
            (
                "live",
                crate::i18n::tr(lang, "Live servers", "Серверы сейчас"),
            ),
            ("activity", crate::i18n::tr(lang, "Activity", "Активность")),
            (
                "sharing",
                crate::i18n::tr(lang, "Sharing risk", "Риск расшаривания"),
            ),
        ],
        lang,
    )
}
