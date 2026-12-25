//! Voluntary periodic VPNRouter probes stay separate from manual reports,
//! other transports, and checks made by the controller.

use std::collections::HashMap;

use maud::{Markup, html};
use vpnctl_core::{Server, ServerId};

use crate::handlers::admin::helpers::ServerNames;
use crate::handlers::admin::servers::configured_hoster;
use crate::handlers::vpnrouter_probes::{Freshness, ProbeRow, ProtocolKind, RouteKind};
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};

fn profile_label(protocol: ProtocolKind, route: RouteKind, lang: Locale) -> &'static str {
    match (protocol, route) {
        (ProtocolKind::Vless, RouteKind::Direct) => tr(
            lang,
            "Direct VLESS REALITY (IPv4)",
            "Прямой VLESS REALITY (IPv4)",
        ),
    }
}

fn freshness_label(freshness: Freshness, lang: Locale) -> &'static str {
    match freshness {
        Freshness::Fresh => tr(lang, "Fresh (< 15m)", "Свежие (< 15 мин)"),
        Freshness::Recent => tr(lang, "Recent (15–60m)", "Недавние (15–60 мин)"),
        Freshness::Stale => tr(lang, "At least 1h ago", "Час назад или раньше"),
    }
}

pub(super) fn panel(
    mut rows: Vec<ProbeRow>,
    servers: &[Server],
    names: &ServerNames,
    lang: Locale,
) -> Markup {
    let server_by_id: HashMap<&ServerId, &Server> =
        servers.iter().map(|server| (&server.id, server)).collect();
    rows.retain(|row| {
        names.get(&row.server_id).is_some()
            && server_by_id.get(&row.server_id).is_some_and(|server| {
                crate::handlers::vpnrouter_probes::server_matches(server, &row.node)
            })
    });
    rows.sort_by(|a, b| {
        b.failed
            .cmp(&a.failed)
            .then_with(|| names.get(&a.server_id).cmp(&names.get(&b.server_id)))
            .then_with(|| a.server_id.0.cmp(&b.server_id.0))
            .then_with(|| a.protocol.as_str().cmp(b.protocol.as_str()))
            .then_with(|| a.route.as_str().cmp(b.route.as_str()))
    });

    html! {
        section #vpnrouter-probes.ed-availability {
            div.ed-availability__heading {
                h2 { (tr(lang, "VPNRouter periodic direct probes", "Регулярные прямые проверки VPNRouter")) }
                span.ed-availability__total {
                    (tr(
                        lang,
                        "Today · UTC · Direct VLESS REALITY (IPv4)",
                        "Сегодня · UTC · Прямой VLESS REALITY (IPv4)",
                    ))
                }
            }
            @if rows.is_empty() {
                p.ed-grid__mut {
                    (tr(
                        lang,
                        "No voluntary periodic probes received today for direct VLESS REALITY (IPv4). Separate from manual reports, other transports, and controller checks. ",
                        "Сегодня добровольных регулярных проверок прямого VLESS REALITY (IPv4) ещё не поступало. Эти данные не смешиваются с ручными отчётами, другими транспортами и проверками панели. ",
                    ))
                    a href="#fleet-current-path" {
                        (tr(lang, "View controller checks", "Смотреть проверки панели"))
                    }
                }
            } @else {
                p.ed-grid__mut {
                    (tr(
                        lang,
                        "Each check tests one profile. Repeated checks may come from the same device. WebSocket on this server may still work if REALITY fails. These counts do not affect routing or alerts. They reset at midnight UTC and on restart.",
                        "Каждая проверка относится к одному профилю. Одно устройство может прислать несколько отчётов. При сбое REALITY на этом же сервере может работать WebSocket. Результаты не влияют на маршруты и оповещения. Счётчики обнуляются в полночь по UTC и при перезапуске панели.",
                    ))
                }
                div.ed-grid-wrap {
                    table.ed-grid {
                        thead {
                            tr {
                                th { (tr(lang, "Server", "Сервер")) }
                                th { (tr(lang, "Provider", "Провайдер")) }
                                th { (tr(lang, "Profile", "Профиль")) }
                                th.num { (tr(lang, "Verified", "Данные прошли")) }
                                th.num { (tr(lang, "Failed", "Сбой")) }
                                th.num { (tr(lang, "Unverified", "Без подтверждения")) }
                                th { (tr(lang, "Last report", "Последний отчёт")) }
                            }
                        }
                        tbody {
                            @for row in rows {
                                @let hoster = server_by_id
                                    .get(&row.server_id)
                                    .copied()
                                    .and_then(|server| configured_hoster(&server.hoster));
                                @let hoster_attr = hoster.unwrap_or("");
                                @let hoster_display = hoster.unwrap_or_else(|| tr(lang, "Not set", "Не указан"));
                                tr data-probe-node=(&row.server_id.0)
                                   data-hoster=(hoster_attr)
                                   data-protocol=(row.protocol.as_str())
                                   data-route=(row.route.as_str())
                                   data-verified=(row.verified)
                                   data-failed=(row.failed)
                                   data-unverified=(row.unverified)
                                   data-freshness=(row.freshness.slug()) {
                                    th scope="row" {
                                        a href=(format!(
                                            "/admin/servers/{}/status#current-path-availability",
                                            path_segment_encode(&row.server_id.0)
                                        )) {
                                            (names.get(&row.server_id).map_or("", String::as_str))
                                        }
                                    }
                                    td { (hoster_display) }
                                    td { (profile_label(row.protocol, row.route, lang)) }
                                    td.num { (row.verified) }
                                    td.num { (row.failed) }
                                    td.num { (row.unverified) }
                                    td { (freshness_label(row.freshness, lang)) }
                                }
                                @if !row.networks.is_empty() {
                                    tr data-probe-networks-for=(&row.server_id.0) {
                                        td colspan="7" {
                                            div.ed-grid__mut {
                                                (tr(
                                                    lang,
                                                    "Networks with at least 5 reports",
                                                    "Сети с пятью и более отчётами",
                                                ))
                                            }
                                            ul role="list" style="margin:4px 0 0;padding-left:18px;" {
                                                @for net in row.networks {
                                                    li data-probe-network=(&net.label)
                                                       data-verified=(net.verified)
                                                       data-failed=(net.failed)
                                                       data-unverified=(net.unverified)
                                                       data-freshness=(net.freshness.slug()) {
                                                        (net.label) " · "
                                                        (tr(lang, "Verified ", "Данные прошли ")) (net.verified) " · "
                                                        (tr(lang, "Failed ", "Сбой ")) (net.failed) " · "
                                                        (tr(lang, "Unverified ", "Без подтверждения ")) (net.unverified) " · "
                                                        (freshness_label(net.freshness, lang))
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
                p.ed-grid__mut {
                    (tr(
                        lang,
                        "Networks appear when the operator can be identified and at least five reports have arrived for this profile on that network. A failed check alone cannot establish blocking.",
                        "Сеть видна, если удалось определить оператора и пришло хотя бы пять отчётов по этому профилю из его сети. По одному сбою нельзя судить о блокировке.",
                    ))
                }
            }
        }
    }
}
