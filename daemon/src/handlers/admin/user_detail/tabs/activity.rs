use crate::handlers::admin::icons::{icon, status};
use maud::{Markup, html};
use std::collections::HashMap;
use vpnctl_core::UserId;
use vpnctl_inventory::{ProxyMaskedStats, SubAccessAggregates, SubAccessEntry, VpnUserSourceIpRow};

use crate::AppState;
use crate::handlers::admin::helpers::format_msk_iso;
use crate::handlers::admin::legacy::{
    ua_clusters_section, user_sessions_section, user_source_ips_section,
    user_subscription_origins_section,
};
use crate::http_util::path_segment_encode;
use crate::i18n::Locale;
use crate::sharing_score::SharingScore;

pub(in crate::handlers::admin::user_detail) const LOG_PAGE_SIZE: i64 = 25;

// The page and count are concurrent reads. A nonempty page proves its last
// row existed, even if the count ran before an insert or after a purge.
fn visible_log_total(offset: u64, rows: usize, counted: u64) -> u64 {
    if rows == 0 {
        counted
    } else {
        counted.max(offset + rows as u64)
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn render_activity_tab(
    state: &AppState,
    uid: &UserId,
    proxy_masked: Option<&ProxyMaskedStats>,
    sharing: Result<Option<&SharingScore>, &vpnctl_inventory::SqliteInventoryError>,
    access_aggregates: Option<&SubAccessAggregates>,
    log: Option<(&[SubAccessEntry], u64)>,
    log_page: i64,
    activity_window_days: u32,
    source_ips: Option<&[VpnUserSourceIpRow]>,
    source_ip_geo: &HashMap<String, (Option<String>, Option<String>)>,
    lang: Locale,
) -> Markup {
    let origins = tokio::try_join!(
        state.inv.sub_access_by_country(uid, activity_window_days),
        state.inv.sub_access_by_asn(uid, activity_window_days, 10),
        state.inv.sub_access_by_ip(uid, activity_window_days, 15),
        state
            .inv
            .sub_access_device_fingerprint(uid, activity_window_days),
    )
    .inspect_err(|error| tracing::warn!(%error, "could not read subscription origins"));

    let masked_banner = proxy_masked.and_then(|stats| {
        let pct = stats
            .masked_rows
            .saturating_mul(100)
            .checked_div(stats.window_rows)?;
        (pct >= 20).then_some((stats, pct))
    });
    let offset = (log_page * LOG_PAGE_SIZE) as u64;
    let recent_log = log.map(|(entries, _)| entries).unwrap_or_default();
    let log_total = log.map(|(entries, count)| visible_log_total(offset, entries.len(), count));

    html! {
        @if let Some((pm, masked_pct)) = masked_banner {
            div style="border: 1px solid var(--warm); border-left-width: 3px; background: color-mix(in oklab, var(--warm) 9%, var(--paper)); padding: 9px 12px; margin: 12px 0 4px; font-family: var(--serif); font-size: 12px; line-height: 1.5;" {
                b style="color: var(--warm);" {
                    (icon("triangle-alert")) " " (pm.masked_rows) (crate::i18n::tr(lang, " of ", " из ")) (pm.window_rows)
                    (crate::i18n::tr(lang, " fetches (", " обращений ("))
                    (masked_pct) (crate::i18n::tr(lang, "%) in the last 30 days arrived via the front proxy without a client IP.", "%) за последние 30 дней поступили через прокси без IP клиента."))
                }
                " "
                (crate::i18n::tr(
                    lang,
                    "Those rows carry the proxy's private address, so their country/ISP below is blank and the sharing signal can't see them. This is a reverse-proxy trust gap the daemon can't close itself — the front proxy needs to be trusted in ",
                    "Эти строки несут приватный адрес прокси, поэтому страна/ISP ниже пустые, а сигнал шаринга их не видит. Это разрыв доверия к reverse-proxy, который демон не может закрыть сам — фронт-прокси должен быть доверенным в ",
                ))
                span.ed-mono { "VPNCTLD_TRUSTED_PROXIES" }
                (crate::i18n::tr(lang, " and forward the real client IP via Caddy ", " и передавать реальный клиентский IP через Caddy "))
                span.ed-mono { "header_up X-Real-IP {remote_host}" }
                "."
                @if let (Some(mn), Some(mx)) = (&pm.masked_min_ts, &pm.masked_max_ts) {
                    @if let (Ok(a), Ok(b)) = (chrono::DateTime::parse_from_rfc3339(mn), chrono::DateTime::parse_from_rfc3339(mx)) {
                        " " span style="color: var(--mute);" {
                            "(" (format_msk_iso(a.with_timezone(&chrono::Utc))) " – " (format_msk_iso(b.with_timezone(&chrono::Utc))) ")"
                        }
                    }
                }
            }
        }
        div.ed-status-strip.ed-status-strip--activity style="grid-template-columns: repeat(4, minmax(0, 1fr)); margin: 16px 0;" {
            @let (verdict_txt, verdict_color, score_note) = match sharing {
                Ok(Some(sc)) if sc.is_flagged() => (
                    crate::i18n::tr(lang, "likely shared", "вероятно расшарен"),
                    "var(--warm)",
                    format!("{} {} 100", sc.score, crate::i18n::tr(lang, "of", "из")),
                ),
                Ok(Some(sc)) => (
                    crate::i18n::tr(lang, "single-user", "один пользователь"),
                    "var(--green)",
                    format!("{} {} 100", sc.score, crate::i18n::tr(lang, "of", "из")),
                ),
                Ok(None) => (
                    crate::i18n::tr(lang, "no data", "нет данных"),
                    "var(--mute)",
                    crate::i18n::tr(
                        lang,
                        "no real-client fetches in 30d or VPN observations in the period",
                        "за период нет наблюдений VPN или запросов от реальных клиентов",
                    )
                    .to_string(),
                ),
                Err(_) => (
                    crate::i18n::tr(lang, "unavailable", "недоступно"),
                    "var(--mute)",
                    crate::i18n::tr(lang, "Could not load sharing signals", "Не удалось загрузить признаки совместного использования").to_owned(),
                ),
            };
            div.ed-status-tile {
                div.ed-status-tile__k {
                    (crate::i18n::tr(lang, "sharing verdict", "вердикт шаринга")) " "
                    span.ed-tip title=(crate::i18n::tr(
                        lang,
                        "Uses subscription requests over the last 30 days and daily VPN observations since the UTC date 30 days ago. The score uses travel between requests, daily source networks, and the 75th percentile of daily peak simultaneous source IPs.",
                        "Учитывает запросы подписки за последние 30 дней и суточные наблюдения VPN начиная с даты 30 дней назад по UTC. Оценка учитывает перемещения между запросами, сети источников по дням и 75-й процентиль суточных пиков одновременных IP-адресов.",
                    )) { (icon("info")) }
                }
                div.ed-status-tile__v style=(format!("color: {verdict_color}; font-size: 14px;")) { (verdict_txt) }
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" { (score_note) }
            }
            @let unavailable = crate::i18n::tr(lang, "Unavailable", "Недоступно");
            div.ed-status-tile {
                div.ed-status-tile__k
                    title=(crate::i18n::tr(
                        lang,
                        "Distinct REAL client source IPs of sub-fetches over 30 days — private/reserved/proxy addresses excluded, the same real-client basis the «Subscription origins» section below uses. Proxy-masked fetches still count toward «sub fetches» but don't add a distinct client here. This is fetch-side diversity, not the sharing verdict.",
                        "Уникальные РЕАЛЬНЫЕ клиентские source-IP обращений за 30 дней — приватные/зарезервированные/прокси-адреса исключены, та же основа реальных клиентов, что в разделе «Источники подписки» ниже. Proxy-masked обращения считаются в плитке «обращений · 30д», но не добавляют уникального клиента здесь. Это разнообразие со стороны обращений, а не вердикт шаринга.",
                    )) { (crate::i18n::tr(lang, "client IPs · 30d", "клиентских IP · 30д")) }
                @if let Some(aggregates) = access_aggregates {
                    div.ed-status-tile__v { (aggregates.distinct_ips) }
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                        (crate::i18n::n_of(lang, aggregates.distinct_asns, "ASN", "ASNs", "ASN", "ASN", "ASN"))
                        " · "
                        (crate::i18n::n_of(lang, aggregates.distinct_countries, "country", "countries", "страна", "страны", "стран"))
                    }
                } @else {
                    div.ed-status-tile__v { (unavailable) }
                }
            }
            div.ed-status-tile {
                div.ed-status-tile__k title=(crate::i18n::tr(lang, "Requests outside VPN egress. The second count shows requests from VPN egress.", "Запросы вне выходов VPN. Второе число показывает запросы с выходов VPN.")) {
                    (crate::i18n::tr(lang, "sub fetches · 30d", "обращений · 30д"))
                }
                @if let Some(aggregates) = access_aggregates {
                    div.ed-status-tile__v { (aggregates.total_rows) }
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                        "+" (aggregates.egress_rows) " " (crate::i18n::tr(lang, "via VPN egress", "с выходов VPN"))
                    }
                } @else {
                    div.ed-status-tile__v { (unavailable) }
                }
            }
            div.ed-status-tile {
                div.ed-status-tile__k { (crate::i18n::tr(lang, "last fetch · 30d", "последний запрос · 30 дн.")) }
                div.ed-status-tile__v style="font-size: 14px;" {
                    @match access_aggregates.map(|aggregates| aggregates.last_seen) {
                        Some(Some(ts)) => (format_msk_iso(ts)),
                        Some(None) => (crate::i18n::tr(lang, "No requests in this period", "За этот период запросов нет")),
                        None => (unavailable),
                    }
                }
            }
        }
        div.ed-art-eyebrow style="margin-top: 14px;" {
            (crate::i18n::tr(lang, "Sub-access log · GeoIP-resolved", "Лог обращений · GeoIP")) " "
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "All retained requests for the subscription configuration, with GeoIP information from the time of each request.",
                "Все сохранённые запросы конфигурации подписки с данными GeoIP на момент запроса.",
            )) { (icon("info")) }
        }
        p style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin: 4px 0 0;" {
            (crate::i18n::tr(
                lang,
                "newest first · every row, all sources — includes proxy-masked and VPN-egress fetches the «client IPs» tile excludes",
                "новые сверху · все строки, все источники — включая proxy-masked и VPN-egress обращения, которые плитка «клиентских IP» исключает",
            ))
        }
        @if log_total.is_none() {
            p role="status" { (crate::i18n::tr(lang, "Subscription log unavailable", "Журнал запросов недоступен")) }
        } @else if log_total == Some(0) {
            p.ed-grid__mut style="font-family: var(--serif); font-style: italic; font-size: 12px;" {
                (crate::i18n::tr(lang, "No fetches recorded yet.", "Обращений ещё не записано."))
            }
        } @else if recent_log.is_empty() {
            p { (crate::i18n::tr(lang, "No requests on this page.", "На этой странице нет запросов.")) }
        } @else {
            table.ed-grid style="margin-top: 8px;" {
                thead {
                    tr {
                        th style="width: 130px;" { (crate::i18n::tr(lang, "time", "время")) }
                        th style="width: 130px;" { "ip" }
                        th style="width: 90px;" { "geo" }
                        th { "asn" }
                        th { "user-agent" }
                        th.num style="width: 60px;" { (crate::i18n::tr(lang, "result", "код")) }
                    }
                }
                tbody {
                    @for e in recent_log {
                        tr {
                            td.ed-grid__mut.ed-grid__sm { (format_msk_iso(e.ts)) }
                            td.ed-grid__sm {
                                (e.ip)
                                @if e.is_vpn_egress {
                                    " " span.ed-grid__flag title=(crate::i18n::tr(
                                        lang,
                                        "VPN-egress / local-range source — the fetch came through a tunnel",
                                        "VPN-egress / локальный диапазон — обращение пришло через туннель",
                                    )) { (status("triangle-alert", lang, "VPN-egress / local-range source", "VPN-egress / локальный диапазон")) }
                                }
                            }
                            td.ed-grid__sm {
                                @match e.geo_country.as_deref() {
                                    Some(c) => (c),
                                    None => span.ed-grid__mut { "—" },
                                }
                            }
                            td.ed-grid__mut.ed-grid__sm {
                                @match e.geo_asn.as_deref() {
                                    Some(a) => (a),
                                    None => "—",
                                }
                            }
                            td.ed-grid__mut.ed-grid__sm {
                                @match e.ua.as_deref() {
                                    Some(ua) => (ua),
                                    None => "—",
                                }
                            }
                            td.num {
                                @if e.status < 400 { span style="color: var(--green);" { (e.status) } }
                                @else { span style="color: var(--red);" { (e.status) } }
                            }
                        }
                    }
                }
            }
        }
        @if let Some(log_total) = log_total.filter(|total| *total > 0) {
            @let uid_enc_log = path_segment_encode(&uid.0);
            @let shown_from = offset + 1;
            @let shown_to = offset + recent_log.len() as u64;
            @let has_older = !recent_log.is_empty() && shown_to < log_total;
            div style="display: flex; align-items: center; gap: 14px; margin-top: 8px; font-family: var(--mono); font-size: 10px; color: var(--mute);" {
                span {
                    (crate::i18n::tr(lang, "showing ", "показано "))
                    @if recent_log.is_empty() { "0" }
                    @else { (shown_from) "–" (shown_to) }
                    (crate::i18n::tr(lang, " of ", " из ")) (log_total)
                }
                @if log_page > 0 {
                    a href=(format!("/admin/users/{uid_enc_log}/activity?log_page={}", log_page - 1)) style="color: var(--acc);" {
                        (icon("arrow-left")) (crate::i18n::tr(lang, "newer", "новее"))
                    }
                }
                @if has_older {
                    a href=(format!("/admin/users/{uid_enc_log}/activity?log_page={}", log_page + 1)) style="color: var(--acc);" {
                        (crate::i18n::tr(lang, "older", "старше")) (icon("arrow-right"))
                    }
                }
                a href=(format!("/admin/users/{uid_enc_log}/access.csv")) style="margin-left: auto; color: var(--acc);" {
                    (icon("download")) (crate::i18n::tr(lang, "export csv", "экспорт csv"))
                }
            }
        }

        @match origins {
            Ok((countries, asns, ips, fingerprint)) => {
                (user_subscription_origins_section(&countries, &asns, &ips, &fingerprint, lang))
            }
            Err(_) => {
                div.ed-rule {}
                div.ed-art-eyebrow { (crate::i18n::tr(lang, "Subscription origins", "Источники подписки")) }
                p role="status" { (crate::i18n::tr(lang, "Subscription origins unavailable", "Источники подписки недоступны")) }
            }
        }

        (ua_clusters_section(state, uid, access_aggregates, lang).await)

        (user_source_ips_section(source_ips, source_ip_geo, lang))

        (user_sessions_section(state, uid, lang).await)

    }
}

#[cfg(test)]
mod tests {
    use super::visible_log_total;

    #[test]
    fn stale_log_counts_cannot_hide_entries_or_invent_rows_on_empty_pages() {
        assert_eq!(visible_log_total(0, 1, 0), 1);
        assert_eq!(visible_log_total(25, 3, 24), 28);
        assert_eq!(visible_log_total(0, 25, 30), 30);
        assert_eq!(visible_log_total(50, 0, 30), 30);
        assert_eq!(visible_log_total(50, 0, 0), 0);
    }
}
