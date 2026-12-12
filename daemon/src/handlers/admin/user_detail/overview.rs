use crate::handlers::admin::icons::{icon, status};
use maud::{Markup, html};

use crate::handlers::admin::helpers::{format_msk_iso, humanize_bytes};
use crate::handlers::admin::legacy::user_is_likely_shared;
use crate::handlers::admin::traffic::{ChargedTotal, aggregate_user_traffic};
use crate::http_util::path_segment_encode;
use vpnctl_core::{ServerId, UserId};

pub(super) struct OverviewTraffic {
    server: ServerId,
    weighted_upload: u64,
    weighted_download: u64,
    weighted_total: f64,
    fractional_coefficient: bool,
}

fn traffic_share_percent(charge: f64, total: f64, fractional_weighting: bool) -> u64 {
    // A fractional multiplier can round an individual charge down by one
    // floating-point step even when the combined total is a multiple of 100.
    let boundary = (charge / total * 100.0).round();
    let unit = total / 100.0;
    let threshold = unit * boundary;
    let tolerance = if fractional_weighting || unit.fract() != 0.0 {
        threshold * (2.0 * f64::EPSILON)
    } else {
        0.0
    };
    if charge < threshold - tolerance {
        (boundary - 1.0) as u64
    } else {
        boundary as u64
    }
}

pub(super) async fn overview_traffic(
    state: &crate::AppState,
    user: &UserId,
) -> Option<Vec<OverviewTraffic>> {
    let rows = state
        .inv
        .recent_vpn_stats_for_user(user, 24)
        .await
        .inspect_err(|error| tracing::warn!(%error, "could not read user overview traffic"))
        .ok()?;
    let totals = aggregate_user_traffic(&rows);
    let server_ids: Vec<_> = totals
        .iter()
        .filter(|(_, sample)| sample.bytes.is_some())
        .map(|(id, _)| ServerId(id.clone()))
        .collect();
    let coefficients: std::collections::HashMap<_, _> = state
        .inv
        .get_servers_batch(&server_ids)
        .await
        .inspect_err(
            |error| tracing::warn!(%error, "could not read user overview traffic coefficients"),
        )
        .ok()?
        .into_iter()
        .map(|server| (server.id.0, server.usage_coefficient))
        .collect();
    let mut traffic: Vec<_> = totals
        .into_iter()
        .filter_map(|(server, sample)| sample.bytes.map(|bytes| (server, bytes)))
        .map(|(server, bytes)| {
            let coefficient = coefficients
                .get(&server)
                .copied()
                .filter(|c| c.is_finite())?;
            Some(OverviewTraffic {
                server: ServerId(server),
                weighted_upload: (bytes.upload as f64 * coefficient) as u64,
                weighted_download: (bytes.download as f64 * coefficient) as u64,
                weighted_total: bytes.weighted(coefficient),
                fractional_coefficient: coefficient.fract() != 0.0,
            })
        })
        .collect::<Option<_>>()?;
    traffic.sort_by(|a, b| {
        b.weighted_total
            .total_cmp(&a.weighted_total)
            .then_with(|| a.server.0.cmp(&b.server.0))
    });
    Some(traffic)
}

type OverviewFacts<'a> = (
    Option<&'a vpnctl_inventory::UserLifecycle>,
    vpnctl_inventory::sqlite::Result<Option<chrono::DateTime<chrono::Utc>>>,
    &'a vpnctl_inventory::SubAccessAggregates,
    &'a [vpnctl_inventory::UaCluster],
);

pub(super) fn user_overview_summary(
    user: &vpnctl_core::User,
    facts: OverviewFacts<'_>,
    traffic: Option<&[OverviewTraffic]>,
    inventory: (
        &[vpnctl_core::Server],
        &std::collections::HashSet<vpnctl_core::ServerId>,
        &crate::handlers::admin::helpers::ServerNames,
    ),
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let (lifecycle, last_seen, aggregates, ua_clusters) = facts;
    if let Err(error) = &last_seen {
        tracing::warn!(%error, "could not read last user activity");
    }
    let (all_servers, granted_ids, names) = inventory;
    let likely_shared = user_is_likely_shared(aggregates, ua_clusters);
    let mut charges = ChargedTotal::default();
    let mut fractional_weighting = false;
    for row in traffic.unwrap_or_default() {
        charges.add(row.weighted_total);
        fractional_weighting |= row.fractional_coefficient;
    }
    let traffic_total = charges.value();

    html! {
        div.ed-fact-grid aria-label=(tr(lang, "Lifecycle and sharing summary", "Жизненный цикл и sharing summary")) {
            div.ed-fact title=(tr(lang, "Heuristic over the 30-day subscription-access window; cross-check Activity before acting.", "Эвристика по 30-дневному окну обращений к подписке; перед действием сверься с Activity.")) {
                div.ed-fact__k { (tr(lang, "Sharing verdict", "Вердикт по расшариванию")) " " (icon("info")) }
                div.ed-fact__v style=(if likely_shared { "color: var(--warm); font-weight: 600;" } else { "color: var(--green);" }) {
                    @if likely_shared { (tr(lang, "likely shared", "вероятно расшарен")) }
                    @else { (tr(lang, "single-user", "один пользователь")) }
                    " · " (aggregates.distinct_ips) " IP · "
                    (crate::i18n::n_of(lang, aggregates.distinct_asns, "ASN", "ASNs", "ASN", "ASN", "ASN"))
                    " · "
                    (crate::i18n::n_of(lang, aggregates.distinct_countries, "country", "countries", "страна", "страны", "стран"))
                }
            }
            div.ed-fact title=(tr(lang, "When this inventory row was created.", "Когда создана запись в инвентаре.")) {
                div.ed-fact__k { (tr(lang, "created", "создан")) }
                div.ed-fact__v {
                    @if let Some(lifecycle) = lifecycle {
                        (format_msk_iso(lifecycle.created_at)) " · " (lifecycle.age_days) (tr(lang, "d", "д"))
                    } @else {
                        (tr(lang, "Unavailable", "Недоступно"))
                    }
                }
            }
            div.ed-fact title=(tr(lang, "Most recent recorded subscription request, attributed VPN traffic, or VPN session observation across all servers.", "Последнее записанное обращение к подписке, учтённый VPN-трафик или наблюдение VPN-сеанса по всем серверам.")) {
                div.ed-fact__k { (tr(lang, "last recorded activity", "последняя учтённая активность")) }
                div.ed-fact__v {
                    @match last_seen {
                        Ok(Some(ts)) => (format_msk_iso(ts)),
                        Ok(None) => (tr(lang, "No activity recorded", "Активность не зафиксирована")),
                        Err(_) => (tr(lang, "Unavailable", "Недоступно")),
                    }
                }
            }
            div.ed-fact title=(tr(lang, "Most recent logged subscription request outside VPN egress, across retained history.", "Последнее записанное обращение к подписке вне выходов VPN за всю сохранённую историю.")) {
                div.ed-fact__k { (tr(lang, "last fetch outside VPN egress", "последний запрос вне выходов VPN")) }
                div.ed-fact__v {
                    @match lifecycle.map(|row| row.last_sub_fetch) {
                        Some(Some(ts)) => (format_msk_iso(ts)),
                        Some(None) => (tr(lang, "No request recorded", "Запросы не зафиксированы")),
                        None => (tr(lang, "Unavailable", "Недоступно")),
                    }
                }
            }
        }

        section style="margin-top: 18px;" {
            div.ed-art-eyebrow {
                (tr(lang, "Charged traffic by server · 24h", "Начисленный трафик по серверам · 24ч")) " "
                span.ed-tip title=(tr(
                    lang,
                    "Recorded per-user upload and download multiplied by each server’s usage coefficient. The combined total is rounded down separately. Open a total for the corresponding measured traffic.",
                    "Учтённые отправленные и полученные данные пользователя с коэффициентом сервера. Общий итог округляется вниз отдельно. Нажмите на итог, чтобы посмотреть измеренный трафик.",
                )) { (icon("info")) }
            }
            @if traffic.is_none() {
                p.ed-grid__mut { (tr(lang, "Traffic totals unavailable. Reload to retry.", "Итоги трафика недоступны. Обновите страницу.")) }
            } @else if traffic.unwrap_or_default().is_empty() {
                p.ed-grid__mut style="font-family: var(--serif); font-style: italic; font-size: 12px;" {
                    (tr(lang, "No per-server traffic samples in the last 24 hours.", "За последние 24 часа нет измерений трафика по серверам."))
                }
            } @else {
                table.ed-grid style="margin-top: 8px;" {
                    thead { tr { th { (tr(lang, "server", "сервер")) } th.num { (tr(lang, "uploaded", "отправлено")) } th.num { (tr(lang, "downloaded", "принято")) } th.num { (tr(lang, "total", "всего")) } th { (tr(lang, "share", "доля")) } } }
                    tbody {
                        @for row in traffic.unwrap_or_default() {
                            @let sid = &row.server;
                            @let total = row.weighted_total;
                            tr {
                                td { a.ed-grid__id href=(format!("/admin/servers/{}", path_segment_encode(&sid.0))) { (crate::handlers::admin::helpers::named_server(sid, names)) } }
                                td.num { (humanize_bytes(row.weighted_upload)) }
                                td.num { (humanize_bytes(row.weighted_download)) }
                                td.num { b { a href=(format!(
                                    "/admin/users/{}/traffic?vpn_window=24h&vpn_server={}",
                                    path_segment_encode(&user.id.0),
                                    path_segment_encode(&sid.0),
                                )) style="color: var(--ink); text-decoration: none;" { (humanize_bytes(total as u64)) } } }
                                td {
                                    @if traffic_total > 0.0 {
                                        @let share = traffic_share_percent(total, traffic_total, fractional_weighting);
                                        div.ed-hist__bar title=(format!("{share}%")) { div style=(format!("width: {share}%;")) {} }
                                    } @else { span.ed-grid__mut { "—" } }
                                }
                            }
                        }
                    }
                }
            }
        }

        section style="margin-top: 18px;" {
            div.ed-art-eyebrow { (tr(lang, "Access", "Доступ")) " · " (granted_ids.len()) " " (tr(lang, "servers granted", "серверов выдано")) }
            div.ed-grants-summary {
                @for server in all_servers {
                    @if granted_ids.contains(&server.id) {
                        a.ed-grant-chip.on href=(format!("/admin/servers/{}", path_segment_encode(&server.id.0))) { (status("check", lang, "Granted", "Выдан")) " " (crate::handlers::admin::helpers::named_server(&server.id, names)) }
                    } @else {
                        form method="post" action=(format!("/admin/users/{}/grants/{}", path_segment_encode(&user.id.0), path_segment_encode(&server.id.0))) {
                            button.ed-grant-chip.off type="submit" title=(tr(lang, "Grant this server", "Выдать этот сервер")) {
                                (icon("plus")) (crate::handlers::admin::helpers::named_server(&server.id, names)) " — " (tr(lang, "not granted · grant", "не выдан · выдать"))
                            }
                        }
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{ChargedTotal, traffic_share_percent};

    #[test]
    fn whole_percentages_and_values_just_below_them_stay_distinct() {
        for percent in 0..=100_u64 {
            let charge = percent as f64;
            assert_eq!(traffic_share_percent(charge, 100.0, false), percent);
            assert_eq!(traffic_share_percent(charge / 100.0, 1.0, true), percent);
            assert_eq!(
                traffic_share_percent(charge * 5.0 * 1.4, 700.0, true),
                percent
            );
            if percent > 0 {
                assert_eq!(
                    traffic_share_percent(charge.next_down(), 100.0, false),
                    percent - 1
                );
                for fractional_weighting in [false, true] {
                    assert_eq!(
                        traffic_share_percent(charge - 0.01, 100.0, fractional_weighting),
                        percent - 1
                    );
                }
            }
        }
        let charge = 3.0 * 1.1;
        assert_eq!(traffic_share_percent(charge, charge, true), 100);
        assert_eq!(traffic_share_percent(charge, 2.0 * charge, true), 50);
    }

    #[test]
    fn equal_fractional_charges_keep_their_full_percentage() {
        for charge in [19.0 * 1.1, 700.0 * 0.57] {
            for servers in [5_u64, 10] {
                let mut total = ChargedTotal::default();
                for _ in 0..servers {
                    total.add(charge);
                }
                assert_eq!(
                    traffic_share_percent(charge, total.value(), true),
                    100 / servers
                );
            }
        }
    }
}
