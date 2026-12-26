use crate::handlers::admin::icons::{icon, status};
use maud::{Markup, html};
use std::collections::{HashMap, HashSet};

use super::telemetry::humanize_age;
use crate::handlers::admin::helpers::{
    ServerNames, fleet_majority_version, format_msk_iso, humanize_bytes, kernel_observations_of,
    kernel_versions_inline, operator_server_identity, ordered_kernel_ids, sing_box_version_of,
};
use crate::http_util::path_segment_encode;

const PROBE_STALE_SECONDS: i64 = 20 * 60;

fn parse_version_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let trimmed = raw.trim().trim_start_matches('v');
    if trimmed.is_empty() {
        return None;
    }
    let mut parts = trimmed.split('.');
    let numeric_prefix = |s: &str| -> Option<u64> {
        let n: String = s.chars().take_while(char::is_ascii_digit).collect();
        (!n.is_empty()).then_some(n)?.parse().ok()
    };
    let major = numeric_prefix(parts.next()?)?;
    let minor = parts.next().and_then(numeric_prefix).unwrap_or(0);
    let patch = parts.next().and_then(numeric_prefix).unwrap_or(0);
    Some((major, minor, patch))
}

fn kernel_version_is_current(
    observed: &str,
    requirement: vpnctl_core::KernelVersionRequirement,
) -> bool {
    match requirement.policy {
        vpnctl_core::KernelVersionPolicy::Floor => {
            match (
                parse_version_tuple(observed),
                parse_version_tuple(requirement.value),
            ) {
                (Some(observed), Some(floor)) => observed >= floor,
                _ => false,
            }
        }
        vpnctl_core::KernelVersionPolicy::Pin => {
            observed.trim().trim_start_matches('v')
                == requirement.value.trim().trim_start_matches('v')
        }
    }
}

pub(in crate::handlers::admin::legacy) fn server_detail_kernel_inventory_section(
    server: &vpnctl_core::Server,
    registry: &vpnctl_core::Registry,
    latest: Option<&vpnctl_inventory::NodeHealthRow>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let observations =
        kernel_observations_of(latest.and_then(|row| row.kernel_versions_json.as_deref()));
    let kernels = ordered_kernel_ids(server);
    let probe_age = latest.map(|row| chrono::Utc::now() - row.ts);
    let probe_stale = probe_age.is_some_and(|age| age.num_seconds() > PROBE_STALE_SECONDS);
    html! {
        section id="kernel-version-inventory" style="margin-top: 28px;" {
            div.ed-art-eyebrow { (tr(lang, "Kernel versions", "Версии ядер")) }
            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 12px;" {
                (tr(
                    lang,
                    "Every declared kernel, its installed build and the managed floor or pin. Probe state older than 20 minutes is marked stale.",
                    "Каждое объявленное ядро, установленная сборка и управляемый floor или pin. Проверка старше 20 минут помечается как устаревшая.",
                ))
                @if let Some(age) = probe_age {
                    " · " (tr(lang, "measured ", "измерено ")) (humanize_age(age, lang))
                }
            }
            table tabindex="0" aria-label=(tr(lang, "Kernel versions", "Версии ядер"))
                  style="width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 11px;" {
                thead { tr style="border-bottom: 1px solid var(--ink);" {
                    th style="text-align:left;padding:5px 8px;" { (tr(lang, "declared kernel", "объявленное ядро")) }
                    th style="text-align:left;padding:5px 8px;" { (tr(lang, "installed", "установлено")) }
                    th style="text-align:left;padding:5px 8px;" { (tr(lang, "managed target", "целевая версия")) }
                    th style="text-align:left;padding:5px 8px;" { (tr(lang, "runtime", "сервис")) }
                    th style="text-align:left;padding:5px 8px;" { (tr(lang, "version state", "состояние версии")) }
                } }
                tbody {
                    @for kid in kernels {
                        @let requirement = registry.kernel(kid).and_then(|k| k.version_requirement());
                        @let observation = observations.get(&kid.0);
                        @let installed = observation.and_then(|o| o.version.as_deref());
                        @let current = installed.zip(requirement).map(|(v, r)| kernel_version_is_current(v, r));
                        tr data-kernel-version=(kid.0) style="border-bottom: 1px dotted var(--rule);" {
                            td style="padding:5px 8px;" { b { (kid.0) } }
                            td style="padding:5px 8px;" { (installed.unwrap_or(tr(lang, "unknown", "неизвестно"))) }
                            td style="padding:5px 8px;" {
                                @if let Some(req) = requirement {
                                    (match req.policy {
                                        vpnctl_core::KernelVersionPolicy::Floor => "floor",
                                        vpnctl_core::KernelVersionPolicy::Pin => "pin",
                                    })
                                    " " (req.value)
                                } @else { "unmanaged" }
                            }
                            td style="padding:5px 8px;" {
                                @if probe_stale {
                                    span style="color:#e6a23c;" { (tr(lang, "stale", "устарело")) }
                                } @else {
                                    @match observation.and_then(|o| o.active) {
                                        Some(true) => span style="color:#2e7d32;" { (tr(lang, "active", "активно")) },
                                        Some(false) => span style="color:#c62828;" { (tr(lang, "inactive", "неактивно")) },
                                        None => span style="color:var(--mute);" { (tr(lang, "unknown", "неизвестно")) },
                                    }
                                }
                            }
                            td style="padding:5px 8px;" {
                                @if probe_stale {
                                    span style="color:#e6a23c;" { (tr(lang, "stale probe", "устаревшая проверка")) }
                                } @else {
                                    @match current {
                                        Some(true) => span style="color:#2e7d32;" { (tr(lang, "current", "актуально")) },
                                        Some(false) => span style="color:#c62828;" { (tr(lang, "stale", "устарело")) },
                                        None => span style="color:var(--mute);" { (tr(lang, "unknown", "неизвестно")) },
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(in crate::handlers::admin::legacy) fn kernel_floor_rollup(
    kernel_versions: &[(vpnctl_core::ServerId, Option<String>)],
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::{K, t, tr};
    let mut versioned: Vec<(u64, u64, u64)> = Vec::new();
    for (_, json) in kernel_versions {
        if let Some(v) = sing_box_version_of(json.as_deref())
            && let Some(tuple) = parse_version_tuple(&v)
        {
            versioned.push(tuple);
        }
    }
    let reporting = versioned.len();
    let Some(floor) = versioned.iter().copied().max() else {
        return html! {
            section id="kernel-rollup" style="margin-top: 28px;" {
                div.ed-art-eyebrow { (t(lang, K::EyebrowKernelRollup)) }
                p style="font-family: var(--serif); font-style: italic; color: var(--mute); margin: 6px 0 0;" {
                    (t(lang, K::KernelRollupNoData))
                }
            }
        };
    };
    let at_floor = versioned.iter().filter(|v| **v == floor).count();
    let stale = reporting.saturating_sub(at_floor);
    let floor_str = format!("{}.{}.{}", floor.0, floor.1, floor.2);
    let all_current = stale == 0;

    html! {
        section id="kernel-rollup" style="margin-top: 28px;" {
            div.ed-art-eyebrow { (t(lang, K::EyebrowKernelRollup)) }
            p style="font-family: var(--serif); font-size: 14px; margin: 8px 0 0;" {
                "sing-box "
                b { (at_floor) "/" (reporting) }
                " @ "
                span.ed-mono { (floor_str) }
                " "
                @if all_current {
                    span style="color: #2e7d32;" {
                        (icon("check")) (t(lang, K::KernelRollupOnTarget))
                    }
                } @else {
                    span style="color: var(--acc);" {
                        "· " (stale) " " (t(lang, K::KernelRollupStale)) (icon("triangle-alert"))
                    }
                }
            }
            @if !all_current {
                p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 0;" {
                    (tr(
                        lang,
                        "Some nodes trail the newest sing-box on the fleet. Roll the binary forward from ",
                        "Часть нод отстаёт от самой свежей sing-box во флоте. Раскатать бинарь можно из раздела ",
                    ))
                    a href="/admin/servers" style="color: var(--ink);" {
                        (tr(lang, "Servers", "Серверы"))
                    }
                    (tr(
                        lang,
                        " — the «update all kernels» action upgrades binaries without touching config.",
                        " — действие «обновить все ядра» обновляет бинарники без правки конфига.",
                    ))
                }
            }
        }
    }
}

fn fleet_server_assignment(count: i64, idle: bool, lang: crate::i18n::Locale) -> Markup {
    use crate::i18n::{noun_for, tr};
    html! {
        div.ed-grid__assignment data-server-grant-count=(count) {
            (tr(lang, "Granted to ", "Выдан ")) b { (count) } " "
            (noun_for(lang, count as u64, "user", "users", "пользователю", "пользователям", "пользователям"))
        }
        @if idle {
            div.ed-grid__idle-label { (tr(lang, "0 B traffic in 24 h", "0 Б трафика за 24 ч")) }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::handlers::admin::legacy) fn dashboard_fleet_table(
    servers: &[vpnctl_core::Server],
    latest_health: &[(
        vpnctl_core::ServerId,
        Option<vpnctl_inventory::NodeHealthRow>,
    )],
    active_conns: &std::collections::HashMap<
        vpnctl_core::ServerId,
        crate::handlers::admin::live_telemetry::NodeTelemetry,
    >,
    traffic_24h: &crate::handlers::admin::nic_traffic::NicWindow,
    kernel_versions: &[(vpnctl_core::ServerId, Option<String>)],
    current_paths: &std::collections::HashMap<
        vpnctl_core::ServerId,
        crate::handlers::admin::path_availability::Availability,
    >,
    names: &crate::handlers::admin::helpers::ServerNames,
    topology: &crate::handlers::admin::topology::Topology,
    auto_replacement_servers: &std::collections::HashSet<vpnctl_core::ServerId>,
    grants_by_server: &HashMap<vpnctl_core::ServerId, i64>,
    idle_servers: &HashSet<&vpnctl_core::ServerId>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    if servers.is_empty() {
        return html! {};
    }
    let now = chrono::Utc::now();
    let dash = "—";
    let max_traffic = traffic_24h
        .nodes
        .values()
        .map(|u| u.total_bytes)
        .max()
        .unwrap_or(0);
    let majority_version = fleet_majority_version(kernel_versions);
    html! {
            section id="fleet-at-a-glance" style="margin-top: 18px;" {
                div.ed-art-eyebrow {
                    (tr(lang, "Fleet", "Флот")) " "
                    span.ed-tip title=(tr(
                        lang,
                        "One row per server — sing-box state, disk/memory pressure (warm cell above 70%), live connections, full observed NIC RX+TX traffic over 24h including GAP, without billing coefficients, with each node's share of the busiest, the on-node sing-box version (≠ marks drift from the fleet majority) and probe freshness. Open a server for the full drill-in.",
                        "Одна строка на сервер — состояние sing-box, нагрузка диска/памяти (тёплая ячейка выше 70%), живые подключения, полный расход NIC RX+TX за 24ч, включая ГЭП и без тарифных коэффициентов, с долей от самой нагруженной ноды, версия sing-box на ноде (≠ помечает дрейф от большинства флота) и свежесть пробы. Открой сервер для деталей.",
                    )) { (status("info", lang, "Information", "Информация")) }
                }
                div.ed-grid-wrap {
                    table.ed-grid style="margin-top: 8px;" {
                    thead {
                        tr {
                            th { (tr(lang, "server", "сервер")) }
                            th { "sing-box" }
                            th { (tr(lang, "Availability", "Доступность")) }
                            th.num { (tr(lang, "disk", "диск")) }
                            th.num { (tr(lang, "mem", "память")) }
                            th { (tr(lang, "sing-box flows", "Потоки sing-box")) }
                            th.num { (tr(lang, "traffic 24h", "трафик 24ч")) }
                            th { (tr(lang, "share of traffic", "доля трафика")) }
                            th { (tr(lang, "kernel versions", "версии ядер")) }
                            th.num { (tr(lang, "probe", "проба")) }
                        }
                    }
                    tbody {
                        @for s in servers {
                            @let health = latest_health
                                .iter()
                                .find(|(id, _)| *id == s.id)
                                .and_then(|(_, h)| h.as_ref());
                            @let probe_age = health.map(|h| now - h.ts);
                            @let probe_stale = health.is_some_and(|h| !crate::protocol_assurance_poller::node_health_is_fresh(h.ts, now));
                            @let kv_json = kernel_versions
                                .iter()
                                .find(|(id, _)| *id == s.id)
                                .and_then(|(_, j)| j.as_deref());
                            @let observation = traffic_24h.nodes.get(&s.id);
                            @let traffic = observation.map(|u| u.total_bytes);
                            @let busiest = max_traffic > 0 && traffic == Some(max_traffic);
                            @let disk_pct = health.and_then(pct_disk);
                            @let mem_pct = health.and_then(pct_mem);
                            @let idle = idle_servers.contains(&s.id);
                            tr data-server-idle[idle] {
                                td {
                                    a.ed-grid__id href=(format!("/admin/servers/{}", path_segment_encode(&s.id.0))) {
                                        (operator_server_identity(&s.id, names.configured(&s.id), &s.address, &s.hoster, lang))
                                    }
                                    (fleet_server_assignment(grants_by_server.get(&s.id).copied().unwrap_or(0), idle, lang))
                                    div.ed-role-badges {
                                        @if crate::serverscamp::Provider::from_hoster(&s.hoster).is_some() {
                                            a.ed-role-peer href=(crate::serverscamp::web::path(&s.id)) {
                                                @if auto_replacement_servers.contains(&s.id) {
                                                    (tr(lang, "Auto-replacement enabled", "Автопересоздание включено"))
                                                } @else {
                                                    (tr(lang, "Auto-replacement off", "Автопересоздание выключено"))
                                                }
                                            }
                                        } @else {
                                            span.ed-role-peer {
                                                (tr(lang, "Auto-replacement unavailable", "Автопересоздание недоступно"))
                                            }
                                        }
                                    }
                                    (topology.badges(&s.id, names, lang))
                                }
                                td.ed-grid__sm {
                                    @match health.and_then(|h| h.sing_box_active) {
                                        Some(_) if probe_stale => span.ed-stat.ed-stat--pending { (icon("triangle-alert")) (tr(lang, "stale", "устарело")) },
                                        Some(true) => span.ed-stat.ed-stat--active { (icon("circle")) (tr(lang, "up", "работает")) },
                                        Some(false) => span.ed-stat.ed-stat--failed { (icon("circle-x")) (tr(lang, "down", "не работает")) },
                                        None => span.ed-grid__mut { (dash) },
                                    }
                                }
                                td.ed-grid__sm {
                                    a href=(format!("/admin/servers/{}/status#current-path-availability", path_segment_encode(&s.id.0))) {
                                        (crate::handlers::admin::path_availability::status_badge(current_paths.get(&s.id), lang))
                                    }
                                }
                                td class=(if disk_pct.is_some_and(|p| p > 70) { "num warn" } else { "num" }) {
                                    @match disk_pct {
                                        Some(p) => { (p) "%" @if p > 70 { (status("triangle-alert", lang, "High usage", "Высокая нагрузка")) } },
                                        None => span.ed-grid__mut { (dash) },
                                    }
                                }
                                td class=(if mem_pct.is_some_and(|p| p > 70) { "num warn" } else { "num" }) {
                                    @match mem_pct {
                                        Some(p) => { (p) "%" @if p > 70 { (status("triangle-alert", lang, "High usage", "Высокая нагрузка")) } },
                                        None => span.ed-grid__mut { (dash) },
                                    }
                                }
                                td {
                                    @if let Some(telemetry) = active_conns.get(&s.id) { (telemetry.cell(lang)) }
                                }
                                td.num {
                                    @match traffic {
                                        Some(b) => @if busiest { b { (humanize_bytes(b)) } } @else { (humanize_bytes(b)) },
                                        None => span.ed-grid__mut { (dash) },
                                    }
                                    @if let Some(u) = observation {
                                        div.ed-grid__mut.ed-grid__sm { (crate::handlers::admin::nic_traffic::quality(u, traffic_24h.now, lang)) }
                                    }
                                }
                                td {
                                    @if let Some(b) = traffic {
                                        @let share = (u128::from(b) * 100).checked_div(u128::from(max_traffic)).unwrap_or(0);
                                        div.ed-hist__bar title=(format!("{share}%")) { div style=(format!("width: {share}%;")) {} };
                                    } @else {
                                        span.ed-grid__mut { (dash) }
                                    }
                                }
                                td.ed-grid__sm {
                                    (kernel_versions_inline(s, kv_json, majority_version.as_deref()))
                                }
                                td.num.ed-grid__mut.ed-grid__sm {
                                    @match probe_age {
                                        Some(age) => (humanize_age(age, lang)),
                                        None => (dash),
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

fn pct_disk(h: &vpnctl_inventory::NodeHealthRow) -> Option<u8> {
    let (used, total) = (h.disk_used_mib?, h.disk_total_mib?);
    if total == 0 {
        return None;
    }
    Some(((used.saturating_mul(100)) / total).min(100) as u8)
}

fn pct_mem(h: &vpnctl_inventory::NodeHealthRow) -> Option<u8> {
    let (avail, total) = (h.mem_available_mib?, h.mem_total_mib?);
    if total == 0 {
        return None;
    }
    let free_pct = ((avail.saturating_mul(100)) / total).min(100) as u8;
    Some(100u8.saturating_sub(free_pct))
}

pub(in crate::handlers::admin::legacy) fn dashboard_health_feed(
    alerts: &[vpnctl_inventory::AdminAlert],
    unacked_total: u64,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    if alerts.is_empty() {
        return html! {};
    }
    let now = chrono::Utc::now();
    html! {
        div {
            div.ed-art-eyebrow {
                (tr(lang, "Health feed", "Поток здоровья"))
                " · " (tr(lang, "open", "открыто")) " " (unacked_total)
            }
            table.ed-feed style="margin-top: 8px;" {
                tbody {
                    @for a in alerts {
                        @let (kind_base, kind_subject) = match a.kind.split_once(':') {
                            Some((k, s)) => (k, Some(s)),
                            None => (a.kind.as_str(), None),
                        };
                        tr {
                            td style="width: 20px;" {
                                @if a.severity.eq_ignore_ascii_case("critical") {
                                    span style="color: var(--red);" title=(a.severity) { (status("circle-x", lang, "Critical", "Критично")) }
                                } @else {
                                    span style="color: var(--warm);" title=(a.severity) { (status("triangle-alert", lang, "Warning", "Предупреждение")) }
                                }
                            }
                            td.ed-grid__mut.ed-grid__sm title=(a.summary) { (kind_base) }
                            td {
                                @match (&a.server_id, kind_subject) {
                                    (Some(sid), _) => {
                                        a href=(format!("/admin/servers/{}", path_segment_encode(&sid.0))) { (sid.0) }
                                    },
                                    (None, Some(subject)) => {
                                        a href=(format!("/admin/users/{}", path_segment_encode(subject))) { (subject) }
                                    },
                                    (None, None) => span.ed-grid__mut { "—" },
                                }
                            }
                            td.num.ed-grid__mut.ed-grid__sm { (humanize_age(now - a.created_at, lang)) }
                        }
                    }
                }
            }
            div style="margin-top: 6px;" {
                a href="/admin/alerts" style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--acc); text-decoration: none;" {
                    (icon("arrow-right")) (tr(lang, "full feed", "весь поток"))
                }
            }
        }
    }
}

fn quality_score_color(score: Option<u8>) -> &'static str {
    match score {
        Some(80..=100) => "#2e7d32",
        Some(60..=79) => "#e6a23c",
        Some(_) => "#c62828",
        None => "var(--mute)",
    }
}

fn quality_source_label(source: &str, lang: crate::i18n::Locale) -> &str {
    use crate::i18n::tr;
    match source {
        "vpnctld control host" => tr(lang, "VPN controller", "Контроллер VPN"),
        "mixed measurement points" => tr(lang, "Multiple sources", "Несколько источников"),
        _ => source,
    }
}

pub(in crate::handlers::admin::legacy) fn dashboard_quality_ranking(
    quality: &[(
        &vpnctl_core::Server,
        vpnctl_inventory::ServiceQualityScore,
        vpnctl_inventory::ServiceQualityScore,
    )],
    names: &ServerNames,
    grants_by_server: &HashMap<vpnctl_core::ServerId, i64>,
    idle_servers: &HashSet<&vpnctl_core::ServerId>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    if quality.is_empty() {
        return html! {};
    }
    let mut rows: Vec<_> = quality
        .iter()
        .map(|(server, q24, q7)| {
            let source = q24
                .vantage
                .as_deref()
                .or(q7.vantage.as_deref())
                .map(str::trim)
                .filter(|label| !label.is_empty());
            (server, q24, q7, source)
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        b.1.score
            .cmp(&a.1.score)
            .then_with(|| a.0.id.0.cmp(&b.0.id.0))
    });
    let mut sources = rows.iter().filter_map(|row| row.3);
    let shared_source = sources
        .next()
        .filter(|first| sources.all(|source| source == *first));
    let now = chrono::Utc::now();
    html! {
        section id="fleet-quality-ranking" {
            h2.ed-art-eyebrow id="fleet-quality-heading" { (tr(lang, "Server quality ranking", "Рейтинг качества серверов")) }
            p.ed-quality-note {
                (tr(
                    lang,
                    "Scores use TCP connection attempts to the current service ports. The TCP failure rate is the share of unsuccessful attempts. SSH is scored separately.",
                    "Оценки основаны на TCP-проверках текущих портов сервиса. Отказы показывают долю неудачных TCP-подключений. SSH оценивается отдельно.",
                ))
                @if let Some(source) = shared_source {
                    " " (tr(lang, "Measurement source", "Источник замеров")) " · "
                    span translate="no" { (quality_source_label(source, lang)) } "."
                }
            }
            div.ed-grid-wrap role="region" aria-labelledby="fleet-quality-heading" tabindex="0" {
                table.ed-grid.ed-quality-grid aria-labelledby="fleet-quality-heading" {
                    thead { tr {
                        th scope="col" { (tr(lang, "Server", "Сервер")) }
                        th.num scope="col" aria-sort="descending" { (tr(lang, "Score · 24 h", "Оценка · 24 ч")) }
                        th.num scope="col" { (tr(lang, "Score · 7 d", "Оценка · 7 д")) }
                        th.num scope="col" { (tr(lang, "Port availability", "Доступность портов")) " " small { (tr(lang, "24 h", "24 ч")) } }
                        th.num scope="col" { (tr(lang, "TCP failures", "Отказы TCP")) " " small { (tr(lang, "24 h", "24 ч")) } }
                        th.num scope="col" { (tr(lang, "Latency p95", "Задержка p95")) " " small { (tr(lang, "24 h", "24 ч")) } }
                        th.num scope="col" { (tr(lang, "SSH score", "Оценка SSH")) " " small { (tr(lang, "24 h", "24 ч")) } }
                    } }
                    tbody {
                        @for (server, q24, q7, source) in rows {
                            @let idle = idle_servers.contains(&server.id);
                            tr data-quality-server=(server.id.0) data-server-idle[idle] {
                                th scope="row" {
                                    a.ed-grid__id translate="no" href=(format!("/admin/servers/{}", path_segment_encode(&server.id.0))) {
                                        (operator_server_identity(&server.id, names.configured(&server.id), &server.address, &server.hoster, lang))
                                    }
                                    (fleet_server_assignment(grants_by_server.get(&server.id).copied().unwrap_or(0), idle, lang))
                                    div.ed-quality-checked {
                                        @match q24.last_sample_at.or(q7.last_sample_at) {
                                            Some(ts) => {
                                                (tr(lang, "Last check ", "Последняя проверка "))
                                                time datetime=(ts.to_rfc3339()) title=(format_msk_iso(ts)) { (humanize_age(now - ts, lang)) }
                                                @if shared_source.is_none() && let Some(source) = source {
                                                    " · " span translate="no" { (quality_source_label(source, lang)) }
                                                }
                                            }
                                            None => { (tr(lang, "No measurements", "Нет замеров")) }
                                        }
                                    }
                                }
                                td.num style=(format!("color:color-mix(in oklab, {} 45%, var(--ink));", quality_score_color(q24.score))) { strong { (q24.score.map_or_else(|| "—".into(), |v| format!("{v}/100"))) } }
                                td.num style=(format!("color:color-mix(in oklab, {} 45%, var(--ink));", quality_score_color(q7.score))) { (q7.score.map_or_else(|| "—".into(), |v| format!("{v}/100"))) }
                                td.num { (q24.availability_pct.map_or_else(|| "—".into(), |v| format!("{v:.1}%"))) }
                                td.num { (q24.packet_loss_pct.map_or_else(|| "—".into(), |v| format!("{v:.1}%"))) }
                                td.num { (q24.p95_rtt_ms.map_or_else(|| "—".into(), |v| format!("{v} ms"))) }
                                td.num { (q24.control_score.map_or_else(|| "—".into(), |v| format!("{v}/100"))) }
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(in crate::handlers::admin::legacy) fn server_detail_quality_section(
    q24: Option<&vpnctl_inventory::ServiceQualityScore>,
    q7: Option<&vpnctl_inventory::ServiceQualityScore>,
    history: &[vpnctl_inventory::ServiceQualitySample],
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let Some(q24) = q24 else {
        return html! {
            section id="server-quality" {
                p { (tr(lang, "Quality unknown: measurements could not be read.", "Качество неизвестно: не удалось прочитать измерения.")) }
            }
        };
    };
    html! {
        section id="server-quality" style="margin-top:18px;" {
            div.ed-art-eyebrow { (tr(lang, "Quality · service path", "Качество · service path")) }
            p style="font-family:var(--serif);font-style:italic;font-size:12px;color:var(--mute);margin:4px 0 12px;" {
                (tr(lang, "TCP checks of the configured service ports", "TCP-проверки настроенных портов сервиса"))
                @if let Some(source) = q24.vantage.as_deref().map(str::trim).filter(|label| !label.is_empty()) {
                    " · " span.ed-mono translate="no" { (quality_source_label(source, lang)) }
                }
                " · " (history.len()) " " (tr(lang, "samples in 24h", "замеров за 24ч"))
                " · " (tr(lang, "last checked: ", "последняя проверка: "))
                @match history.last() {
                    Some(sample) => { time datetime=(sample.ts.to_rfc3339()) { (format_msk_iso(sample.ts)) } }
                    None => { (tr(lang, "no measurements", "измерений нет")) }
                }
            }
            p class="ed-grid__mut" {
                (tr(lang, "Only the current measured target set after provisioning is included. Historical samples are retained. TCP results do not verify VPN authentication or data transfer.", "Учтён только текущий измеряемый набор целей после ввода в работу. Исторические замеры сохранены. TCP-результаты не подтверждают VPN-аутентификацию или передачу данных."))
            }
            div style="display:flex;gap:10px;flex-wrap:wrap;font-family:var(--mono);font-size:11px;" {
                span { "24h " b style=(format!("color:{};", quality_score_color(q24.score))) { (q24.score.map_or_else(|| "—".into(), |v| format!("{v}/100"))) } }
                span { "7d " b style=(format!("color:{};", quality_score_color(q7.and_then(|q| q.score)))) { (q7.and_then(|q| q.score).map_or_else(|| "—".into(), |v| format!("{v}/100"))) } }
                span { (tr(lang, "availability ", "доступность ")) (q24.availability_pct.map_or_else(|| "—".into(), |v| format!("{v:.1}%"))) }
                span { (tr(lang, "TCP connection failures · 24h ", "Неудачные TCP-подключения · 24ч ")) (q24.packet_loss_pct.map_or_else(|| "—".into(), |v| format!("{v:.1}%"))) }
                span { "p95 " (q24.p95_rtt_ms.map_or_else(|| "—".into(), |v| format!("{v} ms"))) }
                span { "control " (q24.control_score.map_or_else(|| "—".into(), |v| format!("{v}/100"))) }
            }
        }
    }
}

pub(in crate::handlers::admin::legacy) fn server_detail_assurance_section(
    rows: &[vpnctl_inventory::ProtocolAssuranceSample],
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    if rows.is_empty() {
        return html! {};
    }
    html! {
        section id="protocol-assurance" style="margin-top:18px;" {
            div.ed-art-eyebrow { (tr(lang, "Protocol assurance", "Проверка протоколов")) }
            p style="font-family:var(--serif);font-style:italic;font-size:12px;color:var(--mute);margin:4px 0 12px;" {
                (tr(lang,
                    "Latest render, listener, external-path or client-handshake result. Unknown means no protocol-aware external runner is configured.",
                    "Последний результат render/listener/external-path или клиентского handshake. Unknown означает, что внешний protocol-aware runner не настроен."))
            }
            table.ed-table {
                thead { tr { th { "Protocol" } th { "Client" } th { "Stage" } th { "State" } th { "Failure" } th { "Latency" } th { "Checked" } } }
                tbody {
                    @for row in rows {
                        @let state = row.state.as_str();
                        @let color = match row.state {
                            vpnctl_inventory::AssuranceState::Verified => "var(--green)",
                            vpnctl_inventory::AssuranceState::Unknown => "var(--mute)",
                            vpnctl_inventory::AssuranceState::Degraded => "var(--warm)",
                            vpnctl_inventory::AssuranceState::Blocked => "var(--red)",
                        };
                        tr {
                            td.ed-mono { (&row.protocol_id.0) }
                            td.ed-mono { (&row.client_kind) }
                            td.ed-mono { (row.stage.as_str()) }
                            td style=(format!("color:{color};font-weight:600;")) { (state) }
                            td.ed-mono { (row.failure_code.as_deref().unwrap_or("—")) }
                            td.ed-mono { (row.latency_ms.map_or_else(|| "—".into(), |v| format!("{v} ms"))) }
                            td.ed-mono { (row.ts.format("%Y-%m-%d %H:%MZ")) }
                        }
                    }
                }
            }
        }
    }
}

pub(in crate::handlers::admin::legacy) fn pct_color(pct: Option<u8>) -> &'static str {
    match pct {
        Some(p) if p >= 99 => "#2e7d32",
        Some(p) if p >= 95 => "#e6a23c",
        Some(_) => "#c62828",
        None => "var(--mute)",
    }
}

pub(in crate::handlers::admin::legacy) fn pct_label(
    pct: Option<u8>,
    lang: crate::i18n::Locale,
) -> String {
    match pct {
        Some(p) => format!("{p}%"),
        None => crate::i18n::tr(lang, "— no data", "— нет данных").to_string(),
    }
}

pub(in crate::handlers::admin::legacy) fn dashboard_fleet_uptime(
    rows: &[(
        vpnctl_core::ServerId,
        [Option<vpnctl_inventory::UptimeStat>; 3],
    )],
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;

    let agg = |window_idx: usize| -> (u64, u64, usize) {
        let mut up: u64 = 0;
        let mut decidable: u64 = 0;
        let mut polled_servers: usize = 0;
        for (_, windows) in rows {
            if let Some(stat) = windows[window_idx].as_ref() {
                let dec = stat.total_rows.saturating_sub(stat.unknown_rows);
                if dec > 0 {
                    up = up.saturating_add(stat.up_rows);
                    decidable = decidable.saturating_add(dec);
                    polled_servers += 1;
                }
            }
        }
        (up, decidable, polled_servers)
    };

    let totals: [(u64, u64, usize); 3] = [agg(0), agg(1), agg(2)];
    let total_servers = rows.len();

    if totals.iter().all(|(_, dec, _)| *dec == 0) {
        return html! {};
    }

    let pct_for = |up: u64, dec: u64| -> Option<u8> {
        if dec == 0 {
            None
        } else {
            let p = ((u128::from(up) * 100) / u128::from(dec)) as u64;
            Some(p.min(100) as u8)
        }
    };

    let chip = |label: &str, totals: (u64, u64, usize)| -> Markup {
        let (up, dec, polled) = totals;
        let pct = pct_for(up, dec);
        let color = pct_color(pct);
        let pct_text = pct_label(pct, lang);
        let pct_attr = pct.map(|p| p.to_string()).unwrap_or_else(|| "none".into());
        html! {
            div data-fleet-uptime-pct=(pct_attr)
                style="display: flex; flex-direction: column; gap: 4px; padding: 12px 16px; border: 1px solid var(--rule); background: var(--paper); min-width: 120px;" {
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); letter-spacing: 0.10em; text-transform: uppercase;" {
                    (label)
                }
                div style=(format!("font-family: var(--serif); font-weight: 500; color: {color}; font-size: 22px; line-height: 1;")) {
                    (pct_text)
                }
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute);" {
                    (dec) " " (crate::i18n::noun_for(lang, dec, "probe", "probes", "проба", "пробы", "проб"))
                    " · " (polled) "/" (total_servers) " " (tr(lang, "polled", "опрош."))
                }
            }
        }
    };

    html! {
        section id="fleet-uptime" style="margin-top: 28px;" {
            div.ed-art-eyebrow {
                (tr(lang, "Fleet uptime · sing-box services", "Аптайм флота · сервисы sing-box"))
            }
            p style="font-family: var(--serif); font-style: italic; color: var(--mute); margin: 4px 0 12px 0;" {
                (tr(
                    lang,
                    "Probe-weighted average across all polled servers. Drill into a server detail page for per-window breakdown + last outage.",
                    "Среднее взвешенное по пробам со всех опрошенных серверов. На странице сервера — детальный разбор по окнам и время последнего инцидента.",
                ))
            }
            div style="display: flex; gap: 12px; flex-wrap: wrap;" {
                (chip(tr(lang, "last 24h", "24 часа"), totals[0]))
                (chip(tr(lang, "last 7d",  "7 дней"),  totals[1]))
                (chip(tr(lang, "last 30d", "30 дней"), totals[2]))
            }
        }
    }
}
