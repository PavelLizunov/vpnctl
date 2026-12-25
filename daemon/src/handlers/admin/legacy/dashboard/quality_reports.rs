//! Voluntary reports stay separate from checks made by the controller.
use crate::handlers::admin::helpers::ServerNames;
use crate::handlers::vpnrouter_quality::QualityRow;
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use maud::{Markup, html};

fn route_label(route: &str, lang: Locale) -> &'static str {
    match route {
        "direct" => tr(lang, "Direct", "Напрямую"),
        "relay" => tr(lang, "Via relay", "Через другой сервер"),
        "ipv6" => "IPv6",
        _ => tr(lang, "Unknown", "Неизвестно"),
    }
}

pub(super) fn panel(
    mut rows: Vec<QualityRow>,
    servers: &[vpnctl_core::Server],
    names: &ServerNames,
    lang: Locale,
) -> Markup {
    let by_id: std::collections::HashMap<_, _> = servers.iter().map(|s| (&s.id, s)).collect();
    rows.retain(|row| {
        names.get(&row.server_id).is_some()
            && by_id.get(&row.server_id).is_some_and(|server| {
                crate::handlers::vpnrouter_reports::address_matches(server, &row.node)
            })
    });
    rows.sort_by(|a, b| {
        b.failed
            .cmp(&a.failed)
            .then_with(|| names.get(&a.server_id).cmp(&names.get(&b.server_id)))
            .then_with(|| a.protocol.cmp(&b.protocol))
            .then_with(|| a.route.cmp(&b.route))
    });
    html! {
        section #vpnrouter-quality.ed-availability {
            div.ed-availability__heading {
                h2 { (tr(lang, "VPNRouter connection reports", "Отчёты о подключении VPNRouter")) }
                span.ed-availability__total { (tr(lang, "Today · UTC", "Сегодня · UTC")) }
            }
            @if rows.is_empty() {
                p.ed-grid__mut {
                    (tr(lang, "No reports yet. Each user can opt in under Diagnostics in VPNRouter. ",
                        "Отчётов пока нет. Каждый пользователь сам решает, включить ли их в разделе «Диагностика» VPNRouter. "))
                    a href="#fleet-current-path" { (tr(lang, "View active checks", "Смотреть проверки из клиентской сети")) }
                }
            } @else {
                p.ed-grid__mut {
                    (tr(lang, "These are voluntary reports. One person can send several. Totals reset at midnight UTC and when the controller restarts.",
                        "Отчёты добровольные. Один человек может отправить несколько. Счётчики обнуляются в полночь по UTC и при перезапуске панели."))
                }
                div.ed-grid-wrap {
                    table.ed-grid {
                        thead {
                            tr {
                                th { (tr(lang, "Server", "Сервер")) }
                                th { (tr(lang, "Protocol", "Протокол")) }
                                th { (tr(lang, "Route", "Маршрут")) }
                                th.num { (tr(lang, "Data transferred", "Данные прошли")) }
                                th.num { (tr(lang, "Failed", "Сбой")) }
                                th.num { (tr(lang, "Transfer unverified", "Без подтверждения")) }
                            }
                        }
                        tbody {
                            @for row in rows {
                                tr data-quality-node=(&row.server_id.0) data-protocol=(&row.protocol)
                                   data-route=(&row.route) data-verified=(row.verified)
                                   data-failed=(row.failed) data-unverified=(row.unverified) {
                                    th scope="row" {
                                        a href=(format!("/admin/servers/{}/status#current-path-availability",path_segment_encode(&row.server_id.0))) {
                                            (names.get(&row.server_id).map_or("", String::as_str))
                                        }
                                    }
                                    td { (row.protocol.as_str()) }
                                    td { (route_label(&row.route, lang)) }
                                    td.num { (row.verified) }
                                    td.num { (row.failed) }
                                    td.num { (row.unverified) }
                                }
                                @if !row.networks.is_empty() {
                                    tr {
                                        td colspan="6" {
                                            details {
                                                summary { (tr(lang, "Networks seen by the receiver", "Сети, видимые при получении отчёта")) }
                                                @for group in row.networks {
                                                    p {
                                                        (group.label) " · "
                                                        (tr(lang, "Data transferred ", "Данные прошли ")) (group.verified) " · "
                                                        (tr(lang, "Failed ", "Сбой ")) (group.failed) " · "
                                                        (tr(lang, "Unverified ", "Без подтверждения ")) (group.unverified)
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
                    (tr(lang, "Network estimates can reflect a VPN exit. Groups appear after five reports. Neither a missing report nor a failure proves a block.",
                        "Вместо провайдера пользователя может определиться сеть VPN. Показываем группы от пяти отчётов. По сбою или отсутствию отчётов нельзя судить о блокировке."))
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn voluntary_reports_have_a_separate_empty_state_in_both_languages() {
        for (lang, title, prompt) in [
            (
                Locale::Ru,
                "Отчёты о подключении VPNRouter",
                "Отчётов пока нет",
            ),
            (Locale::En, "VPNRouter connection reports", "No reports yet"),
        ] {
            let view = panel(Vec::new(), &[], &ServerNames::default(), lang).into_string();
            assert!(view.contains(title) && view.contains(prompt));
            assert!(view.contains(r##"href="#fleet-current-path""##));
            assert!(!view.contains("data-quality-node"));
        }
    }
}
