use std::cmp::Reverse;

use axum::{extract::State, http::HeaderMap, response::Response};
use chrono::{DateTime, Utc};
use maud::{Markup, html};
use vpnctl_core::Server;
use vpnctl_inventory::{FleetVpnNode, NodeHealthRow};

use crate::AppState;
use crate::handlers::admin::{
    helpers::{
        format_local_with_pattern, humanize_bytes, internal_error, render_page, server_names,
        theme_accent_lang,
    },
    live_telemetry::{NodeTelemetry, observation_label},
    path_availability::live_direct,
    servers::configured_hoster,
};
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use crate::snapshot_cache::{MobileDistribution, MobileExits, ObservationStatus};

pub(crate) async fn dashboard_live(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let initial = snapshot(&state, lang).await?;
    let body = html! {
        h1.lf-title { (tr(lang,"Live servers","Серверы сейчас")) }
        (super::render::dashboard_tabs("live",lang))
        section.lf id="live-fleet" {
            div.lf-tools {
                div.lf-switch role="group" aria-label=(tr(lang,"Table view","Вид таблицы")) {
                    button type="button" data-view="load" aria-pressed="true" { (tr(lang,"Load","Нагрузка")) }
                    button type="button" data-view="paths" aria-pressed="false" { (tr(lang,"Direct and via hop","Напрямую и через хоп")) }
                }
                span { (tr(lang,"Updates every minute","Обновление раз в минуту")) }
                button type="button" id="lf-refresh" { (tr(lang,"Refresh","Обновить")) }
            }
            (initial)
            noscript { (tr(lang,"Reload this page to update.","Для обновления перезагрузите страницу.")) }
        }
    };
    Ok(render_page(&state, "dashboard", &theme, &accent, lang, body).await)
}

pub(crate) async fn live_snapshot(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Markup, Response> {
    snapshot(&state, theme_accent_lang(&headers).2).await
}

struct Row<'a> {
    server: &'a Server,
    name: &'a str,
    stats: &'a FleetVpnNode,
    telemetry: NodeTelemetry,
    health: Option<&'a NodeHealthRow>,
    direct: Markup,
    mobile: Option<MobileExits>,
}

impl Row<'_> {
    fn is_entry(&self) -> bool {
        self.name.ends_with(" Mobile")
    }

    fn flows(&self) -> Option<usize> {
        self.telemetry
            .snapshot
            .as_ref()
            .filter(|s| s.observed_at >= self.stats.changed)
            .map(|s| s.snapshot.connections.len())
    }

    fn fresh(&self, now: DateTime<Utc>) -> bool {
        matches!(self.telemetry.stats, Some(ObservationStatus::Fresh(_)))
            && self.stats.last_sample.is_some_and(|at| {
                at >= self.stats.changed && now - at < chrono::Duration::minutes(15)
            })
    }

    fn provider(&self, lang: Locale) -> &str {
        configured_hoster(&self.server.hoster).unwrap_or(tr(
            lang,
            "Provider unknown",
            "Хостер не указан",
        ))
    }

    fn identity(&self, lang: Locale) -> Markup {
        html! {
            a href=(format!("/admin/servers/{}/status#current-path-availability",path_segment_encode(&self.server.id.0))) { (self.name) }
            small { (self.provider(lang)) }
        }
    }

    fn service(&self, now: DateTime<Utc>, lang: Locale) -> Markup {
        let health = self.health.filter(|h| {
            h.ts >= self.stats.changed && h.ts <= now && now - h.ts <= chrono::Duration::minutes(20)
        });
        let (tone, label) = match health.and_then(|h| h.sing_box_active) {
            Some(true) => ("ok", tr(lang, "Running", "Запущен")),
            Some(false) => ("bad", tr(lang, "Stopped", "Остановлен")),
            None => ("unknown", tr(lang, "Unknown", "Нет данных")),
        };
        html! { span data-tone=(tone) { (label) } @if let Some(h)=health { small { (clock(h.ts)) } } }
    }
}

fn clock(at: DateTime<Utc>) -> String {
    format_local_with_pattern(at, "%H:%M:%S")
}

async fn snapshot(state: &AppState, lang: Locale) -> Result<Markup, Response> {
    let now = Utc::now();
    let read = || async {
        tokio::try_join!(
            state.inv.list_scheduled_fleet_servers(),
            state.inv.fleet_vpn_activity(now),
            state.inv.latest_node_health_fleet()
        )
        .map_err(|e| internal_error(e.into()))
    };
    let (mut servers, mut activity, mut health) = read().await?;
    // The operator may have added or removed a node between independent reads.
    // Retry once, preserving the previous display if the fleet is still changing.
    if servers.len() != activity.nodes.len()
        || servers.iter().any(|s| !activity.nodes.contains_key(&s.id))
    {
        (servers, activity, health) = read().await?;
    }
    if servers.len() != activity.nodes.len() {
        return Err(internal_error(anyhow::anyhow!(
            "fleet changed during refresh"
        )));
    }
    let names = server_names(&state.inv, &servers).await?;
    let mut rows = Vec::new();
    for server in &servers {
        let Some(stats) = activity.nodes.get(&server.id) else {
            return Err(internal_error(anyhow::anyhow!(
                "fleet changed during refresh"
            )));
        };
        let full = names
            .get(&server.id)
            .map_or(server.id.0.as_str(), String::as_str);
        let name = full.split_once(" ·").map_or(full, |(n, _)| n).trim();
        let direct = if name.ends_with(" Mobile") {
            html! { (tr(lang,"Mobile ingress","Мобильный вход")) small { (tr(lang,"Client path untested","Вход не проверен")) } }
        } else if stats.via.is_some() {
            html! { (tr(lang,"Not configured","Не настроено")) }
        } else {
            let mut checks = state
                .inv
                .latest_protocol_assurance_for_server(&server.id)
                .await
                .map_err(|e| internal_error(e.into()))?;
            checks.retain(|check| check.ts >= stats.changed);
            live_direct(server, &checks, now, lang)
        };
        rows.push(Row {
            server,
            name,
            stats,
            health: health.get(&server.id),
            direct,
            telemetry: NodeTelemetry::read(&state.snapshot_cache, server, true),
            mobile: state
                .snapshot_cache
                .mobile_exits(server, Utc::now())
                .filter(|report| report.checked_at >= stats.changed),
        });
    }
    rows.sort_by_key(|r| Reverse(r.flows()));
    Ok(html! {
        div id="lf-snapshot" {
            p.lf-error role="alert" hidden { (tr(lang,"Refresh failed. Showing the previous snapshot. Retry now or wait a minute.","Не удалось обновить данные. Показан прошлый замер. Повторите сейчас или подождите минуту.")) }
            @if rows.is_empty(){ p { (tr(lang,"No VPN servers yet.","Пока нет VPN-серверов.")) } }
            @else {
                (summary(&rows,activity.accounts_15m,now,lang))
                (load_table(&rows,now,lang))
                (path_table(&rows,now,lang))
            }
        }
    })
}

fn summary(rows: &[Row<'_>], accounts: u64, now: DateTime<Utc>, lang: Locale) -> Markup {
    let counts = rows.iter().filter_map(Row::flows);
    let flows = counts.clone().count();
    let fresh = rows.iter().filter(|r| r.fresh(now)).count();
    let any = rows.iter().any(|r| r.stats.last_sample.is_some());
    let recent = rows.iter().any(|r| {
        r.stats
            .last_sample
            .is_some_and(|at| now - at < chrono::Duration::minutes(15))
    });
    let metrics = [
        (
            tr(lang, "Open connections", "Открытые соединения"),
            (flows > 0).then(|| counts.sum::<usize>().to_string()),
        ),
        (
            tr(lang, "Accounts · 15 min", "Аккаунты · 15 мин"),
            recent.then(|| accounts.to_string()),
        ),
        (
            tr(lang, "VPN · 15 min", "VPN · 15 мин"),
            recent.then(|| humanize_bytes(rows.iter().map(|r| r.stats.bytes_15m).sum())),
        ),
        (
            tr(lang, "VPN · 24 h", "VPN · 24 ч"),
            any.then(|| humanize_bytes(rows.iter().map(|r| r.stats.bytes_24h).sum())),
        ),
    ];
    html! {
        dl.lf-metrics {
            @for (label,value) in metrics { div { dt { (label) } dd { (value.as_deref().unwrap_or("—")) } } }
        }
        p.lf-meta {
            (tr(lang,"As of ","Сводка на ")) (clock(now))
            " · " (tr(lang,"Fresh connection counts ","Свежие данные о соединениях ")) (flows) "/" (rows.len())
            " · " (tr(lang,"Traffic ","Трафик ")) (fresh) "/" (rows.len())
            @if fresh<rows.len() || flows<rows.len() { strong { (tr(lang," · Partial totals"," · Суммы неполные")) } }
        }
    }
}

fn load_table(rows: &[Row<'_>], now: DateTime<Utc>, lang: Locale) -> Markup {
    let peak = rows.iter().filter_map(Row::flows).max().unwrap_or(0).max(1);
    html! {
        div.lf-load {
            table {
                thead { tr {
                    @for title in [tr(lang,"Server","Сервер"),tr(lang,"Connections","Соединения"),tr(lang,"Accounts · 15 min","Аккаунты · 15 мин"),tr(lang,"VPN · 15 min","VPN · 15 мин"),tr(lang,"VPN · 24 h","VPN · 24 ч"),tr(lang,"Counters","Счётчики")] {
                        th scope="col" { (title) }
                    }
                } }
                tbody {
                    @for row in rows {
                        @let s=row.stats;
                        @let recent=s.last_sample.is_some_and(|at|now-at<chrono::Duration::minutes(15));
                        tr {
                            th scope="row" { (row.identity(lang)) }
                            td data-label=(tr(lang,"Connections","Соединения")) {
                                @if let Some(count)=row.flows() {
                                    div.lf-bar { progress aria-hidden="true" value=(count) max=(peak) {} b { (count) } }
                                } @else if row.telemetry.snapshot.is_some() { (tr(lang,"Awaiting new sample","Ожидаем новый замер")) } @else { (observation_label(row.telemetry.clash,lang)) }
                            }
                            td data-label=(tr(lang,"Accounts · 15 min","Аккаунты · 15 мин")) { @if recent { (s.accounts_15m) } @else { "—" } }
                            td data-label=(tr(lang,"VPN · 15 min","VPN · 15 мин")) { @if recent { (humanize_bytes(s.bytes_15m)) } @else { "—" } }
                            td data-label=(tr(lang,"VPN · 24 h","VPN · 24 ч")) { @if s.last_sample.is_some() { (humanize_bytes(s.bytes_24h)) } @else { "—" } }
                            td data-label=(tr(lang,"Counters","Счётчики")) {
                                @if !row.fresh(now) { small data-tone="bad" { (tr(lang,"No fresh data","Нет свежих данных")) } }
                                @if let Some(at)=s.last_sample { (clock(at)) }
                            }
                        }
                    }
                }
            }
            p { (tr(lang,"Connections are sing-box flows. Accounts with traffic are counted once across the fleet. Traffic includes both directions on each server. A relay can count the same bytes twice.","Соединения — потоки sing-box. Каждый аккаунт с трафиком в общем итоге учтён один раз. Трафик складывается по узлам в обе стороны. При подключении через хоп одни и те же байты могут учитываться дважды.")) }
        }
    }
}

fn matches_exit(rows: &[Row<'_>], name: &str) -> bool {
    rows.iter().filter(|r| r.name == name).count() == 1
}

fn confirmed_exit<'a, 'b>(
    rows: &'a [Row<'b>],
    name: &str,
    checked_at: DateTime<Utc>,
) -> Option<&'a Row<'b>> {
    if !matches_exit(rows, name) {
        return None;
    }
    rows.iter()
        .find(|r| r.name == name && !r.is_entry() && checked_at >= r.stats.changed)
}

fn balanced_hop(
    rows: &[Row<'_>],
    report: &MobileExits,
    distribution: &MobileDistribution,
    lang: Locale,
) -> Markup {
    let mut confirmed = Vec::new();
    let mut unconfirmed = 0u64;
    for share in &distribution.exits {
        if let Some(exit) = confirmed_exit(rows, &share.name, report.checked_at) {
            confirmed.push((exit, share));
        } else {
            unconfirmed = unconfirmed.saturating_add(share.assigned);
        }
    }
    html! {
        @if confirmed.is_empty() {
            @if unconfirmed > 0 {
                span data-tone="bad" { (tr(lang,"Exit unconfirmed","Выход не подтверждён")) }
                small {
                    (tr(lang,"Unconfirmed profiles · ","Неподтверждённых профилей · ")) (unconfirmed)
                    " · " (clock(report.checked_at))
                }
            } @else {
                (tr(lang,"No profiles assigned","Профили не назначены"))
                small { (clock(report.checked_at)) }
            }
        } @else {
            @for (exit, share) in confirmed {
                div {
                    span { (exit.name) " · " (exit.provider(lang)) }
                    small {
                        (tr(lang,"Assigned profiles · ","Профилей · ")) (share.assigned)
                        (tr(lang," · Online accounts · "," · Онлайн · "))
                        @if let Some(connected) = share.connected { (connected) }
                        @else { (tr(lang,"unknown","неизвестно")) }
                    }
                }
            }
            @if unconfirmed > 0 {
                small data-tone="bad" {
                    (tr(lang,"Unconfirmed profiles · ","Неподтверждённых профилей · ")) (unconfirmed)
                }
            }
            small { (tr(lang,"Checked ","Проверено ")) (clock(report.checked_at)) }
        }
    }
}

fn hop(row: &Row<'_>, rows: &[Row<'_>], lang: Locale) -> Markup {
    let unique = matches_exit(rows, row.name);
    let mut passed = rows
        .iter()
        .filter(|e| e.is_entry())
        .filter_map(|e| {
            let report = e.mobile.as_ref()?;
            (unique
                && report.checked_at >= row.stats.changed
                && report.passed.iter().any(|name| name == row.name))
            .then_some((e, report.checked_at))
        })
        .peekable();
    let no_hop = passed.peek().is_none() && row.stats.via.is_none();
    html! {
        @if row.is_entry() {
            @if let Some(report)=&row.mobile {
                @if let Some(distribution)=&report.distribution {
                    (balanced_hop(rows,report,distribution,lang))
                } @else {
                    @if let Some(exit)=report.active.as_deref()
                        .and_then(|active|confirmed_exit(rows,active,report.checked_at)) {
                        (tr(lang,"Exit via ","Выход через ")) (exit.name) " · " (exit.provider(lang))
                    } @else { (tr(lang,"Exit unconfirmed","Выход не подтверждён")) }
                    small { (tr(lang,"Verified routes · ","Проверено маршрутов · ")) (report.passed.len()) " · " (clock(report.checked_at)) }
                }
            } @else { (tr(lang,"No fresh exit report","Нет свежего отчёта о выходе")) }
        } @else {
            @if let Some(via)=&row.stats.via {
                (tr(lang,"Profile via ","В профиле через "))
                @if let Some(peer)=rows.iter().find(|r|r.server.id==*via) { (peer.name) " · " (peer.provider(lang)) }
                @else { (tr(lang,"unknown node","неизвестный узел")) }
                small { (tr(lang,"Full path untested","Нет проверки всей цепочки")) }
            }
            @for (entry,at) in passed {
                div { span data-tone="ok" { (tr(lang,"From ","От ")) (entry.name) " · " (entry.provider(lang)) }
                    small { (tr(lang,"Exit verified · ","Выход проверен · ")) (clock(at)) }
                }
            }
            @if no_hop { (tr(lang,"No verified hop","Хоп не подтверждён")) }
        }
    }
}

fn path_table(rows: &[Row<'_>], now: DateTime<Utc>, lang: Locale) -> Markup {
    html! {
        div.lf-paths {
            table {
                thead { tr { @for label in [tr(lang,"Server","Сервер"),tr(lang,"Direct","Напрямую"),tr(lang,"Via hop","Через хоп"),"sing-box"] { th scope="col" { (label) } } } }
                tbody { @for row in rows { tr {
                    th scope="row" { (row.identity(lang)) }
                    td data-label=(tr(lang,"Direct","Напрямую")) { div { (row.direct) } }
                    td data-label=(tr(lang,"Via hop","Через хоп")) { div { (hop(row,rows,lang)) } }
                    td data-label="sing-box" { div { (row.service(now,lang)) } }
                } } }
            }
            p { (tr(lang,"Direct tests use one client network. A Mobile check starts at the ingress and confirms only the onward path. It cannot confirm that your device reaches the ingress.","Прямое соединение проверяется из одной клиентской сети. Проверка Mobile начинается на входном сервере и подтверждает только путь от него до выхода. Доступ с вашего устройства до входа этот замер не показывает.")) }
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::snapshot_cache::{MobileExitShare, SnapshotCache};

    fn server(id: &str, hoster: &str) -> vpnctl_core::Server {
        vpnctl_core::Server {
            id: vpnctl_core::ServerId(id.into()),
            address: "203.0.113.20".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![vpnctl_core::KernelId("sing-box".into())],
            enabled_protocols: Vec::new(),
            trusted_host_fingerprint: None,
            hoster: hoster.into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn stats(changed: DateTime<Utc>) -> vpnctl_inventory::FleetVpnNode {
        FleetVpnNode {
            changed,
            ..FleetVpnNode::default()
        }
    }

    fn row<'a>(
        server: &'a vpnctl_core::Server,
        name: &'a str,
        stats: &'a vpnctl_inventory::FleetVpnNode,
        cache: &SnapshotCache,
        mobile: Option<MobileExits>,
    ) -> Row<'a> {
        Row {
            server,
            name,
            stats,
            telemetry: crate::handlers::admin::live_telemetry::NodeTelemetry::read(
                cache, server, true,
            ),
            health: None,
            direct: maud::html! {},
            mobile,
        }
    }

    fn share(name: &str, assigned: u64, connected: Option<u64>) -> MobileExitShare {
        MobileExitShare {
            name: name.into(),
            assigned,
            connected,
        }
    }

    fn report(exits: Vec<MobileExitShare>, now: DateTime<Utc>) -> MobileExits {
        let passed = exits.iter().map(|share| share.name.clone()).collect();
        MobileExits {
            checked_at: now,
            active: None,
            passed,
            distribution: Some(MobileDistribution { exits }),
        }
    }

    #[test]
    fn old_mobile_report_keeps_existing_hop_rendering() {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let entry = server("entry", "Example Host");
        let exit = server("exit", "Provider A");
        let entry_stats = stats(now);
        let exit_stats = stats(now);
        let cache = SnapshotCache::new();
        let old = MobileExits {
            checked_at: now,
            active: Some("Exit One".into()),
            passed: vec!["Exit One".into()],
            distribution: None,
        };
        let rows = vec![
            row(&entry, "North Mobile", &entry_stats, &cache, Some(old)),
            row(&exit, "Exit One", &exit_stats, &cache, None),
        ];
        let markup = hop(&rows[0], &rows, Locale::En).into_string();
        assert!(markup.contains("Exit via Exit One · Provider A"));
        assert!(markup.contains("Verified routes · 1"));
        let ru = hop(&rows[0], &rows, Locale::Ru).into_string();
        assert!(ru.contains("Выход через Exit One · Provider A"));
        assert!(ru.contains("Проверено маршрутов · 1"));
    }

    #[test]
    fn balanced_hop_shows_confirmed_exit_counts_and_keeps_unknown_connected() {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let entry = server("entry", "Example Host");
        let exit_one = server("exit-one", "Provider A");
        let exit_two = server("exit-two", "Provider B");
        let duplicate_a = server("duplicate-a", "Provider C");
        let duplicate_b = server("duplicate-b", "Provider C");
        let stale = server("stale", "Provider D");
        let entry_stats = stats(now);
        let exit_one_stats = stats(now);
        let exit_two_stats = stats(now);
        let duplicate_a_stats = stats(now);
        let duplicate_b_stats = stats(now);
        let stale_stats = stats(now + chrono::Duration::seconds(1));
        let cache = SnapshotCache::new();
        let balanced = report(
            vec![
                share("Exit One", 15, Some(5)),
                share("Exit Two", 5, Some(0)),
                share("Duplicate", 2, Some(0)),
                share("Stale", 3, Some(0)),
                share("Missing", 4, Some(1)),
                share("North Mobile", 1, Some(0)),
            ],
            now,
        );
        let rows = vec![
            row(&entry, "North Mobile", &entry_stats, &cache, Some(balanced)),
            row(&exit_one, "Exit One", &exit_one_stats, &cache, None),
            row(&exit_two, "Exit Two", &exit_two_stats, &cache, None),
            row(&duplicate_a, "Duplicate", &duplicate_a_stats, &cache, None),
            row(&duplicate_b, "Duplicate", &duplicate_b_stats, &cache, None),
            row(&stale, "Stale", &stale_stats, &cache, None),
        ];
        let en = hop(&rows[0], &rows, Locale::En).into_string();
        assert!(en.contains("Exit One · Provider A"));
        assert!(en.contains("Exit Two · Provider B"));
        assert!(en.contains("Assigned profiles · 15"));
        assert!(en.contains("Online accounts · 5"));
        assert!(en.contains("Assigned profiles · 5"));
        assert!(en.contains("Online accounts · 0"));
        assert!(en.contains("Unconfirmed profiles · 10"));
        for hidden in ["Duplicate", "Stale", "Missing"] {
            assert!(!en.contains(hidden), "{hidden}");
        }
        let ru = hop(&rows[0], &rows, Locale::Ru).into_string();
        assert!(ru.contains("Профилей · 15"));
        assert!(ru.contains("Онлайн · 5"));
        assert!(ru.contains("Неподтверждённых профилей · 10"));

        let unknown_connected = report(vec![share("Exit One", 12, None)], now);
        let rows_without_connection_count = vec![
            row(
                &entry,
                "North Mobile",
                &entry_stats,
                &cache,
                Some(unknown_connected),
            ),
            row(&exit_one, "Exit One", &exit_one_stats, &cache, None),
        ];
        let en_unknown = hop(
            &rows_without_connection_count[0],
            &rows_without_connection_count,
            Locale::En,
        )
        .into_string();
        assert!(en_unknown.contains("Online accounts · unknown"));
        assert!(!en_unknown.contains("Online accounts · 0"));
        let ru_unknown = hop(
            &rows_without_connection_count[0],
            &rows_without_connection_count,
            Locale::Ru,
        )
        .into_string();
        assert!(ru_unknown.contains("Онлайн · неизвестно"));
    }

    #[test]
    fn balanced_hop_does_not_turn_zero_or_unconfirmed_assignments_into_success() {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        let entry = server("entry", "Example Host");
        let entry_stats = stats(now);
        let cache = SnapshotCache::new();
        let zero = report(Vec::new(), now);
        let rows = vec![row(
            &entry,
            "North Mobile",
            &entry_stats,
            &cache,
            Some(zero),
        )];
        let en = hop(&rows[0], &rows, Locale::En).into_string();
        assert!(en.contains("No profiles assigned"));
        assert!(!en.contains("Assigned profiles"));
        assert!(!en.contains("Exit unconfirmed"));
        let ru = hop(&rows[0], &rows, Locale::Ru).into_string();
        assert!(ru.contains("Профили не назначены"));

        let unconfirmed = report(vec![share("Missing", 4, Some(0))], now);
        let rows = vec![row(
            &entry,
            "North Mobile",
            &entry_stats,
            &cache,
            Some(unconfirmed),
        )];
        let en = hop(&rows[0], &rows, Locale::En).into_string();
        assert!(en.contains("Exit unconfirmed"));
        assert!(en.contains("Unconfirmed profiles · 4"));
        assert!(!en.contains("Assigned profiles"));
        assert!(!en.contains("Missing"));
        let ru = hop(&rows[0], &rows, Locale::Ru).into_string();
        assert!(ru.contains("Выход не подтверждён"));
        assert!(ru.contains("Неподтверждённых профилей · 4"));
    }
}
