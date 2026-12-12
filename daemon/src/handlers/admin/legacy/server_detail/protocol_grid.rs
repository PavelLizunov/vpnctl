use crate::handlers::admin::icons::icon;
use crate::http_util::path_segment_encode;
use maud::{Markup, html};
use std::collections::HashMap;

pub(crate) fn user_detail_per_protocol_grid(
    uid: &vpnctl_core::UserId,
    server: &vpnctl_core::Server,
    hidden_map: Option<&HashMap<vpnctl_core::ProtocolId, bool>>,
    user_overrides: &HashMap<(vpnctl_core::ServerId, vpnctl_core::ProtocolId), bool>,
    registry: &vpnctl_core::Registry,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::{Locale, tr};
    use vpnctl_core::DpiRisk;

    let uid_enc = path_segment_encode(&uid.0);
    let sid_enc = path_segment_encode(&server.id.0);
    let mut pids: Vec<&vpnctl_core::ProtocolId> =
        hidden_map.map(|m| m.keys().collect()).unwrap_or_default();
    pids.sort_by(|a, b| a.0.cmp(&b.0));
    html! {
        div.ed-protocols style="margin: 8px 0 4px 16px;" {
            div.ed-form-label { (tr(lang, "Per-protocol delivery", "Протоколы в подписке")) }
            @if pids.is_empty() {
                p {
                    (tr(
                        lang,
                        "No protocols are enabled yet. Choose a protocol on the ",
                        "На сервере пока нет включённых протоколов. Выберите протокол на ",
                    ))
                    a href=(format!("/admin/servers/{sid_enc}")) target="_blank" rel="noopener" {
                        (tr(lang, "server page", "странице сервера"))
                    }
                    "."
                }
            } @else {
                p.ed-protocols__hint {
                    (tr(
                        lang,
                        "Blocking removes the protocol from this user’s subscription. It takes effect on the server after the next configuration update.",
                        "Блокировка убирает протокол из подписки только этого пользователя. На сервере она вступит в силу после применения настроек.",
                    ))
                }
                ul {
                    @for pid in &pids {
                        @let is_hidden = hidden_map
                            .and_then(|m| m.get(*pid).copied())
                            .unwrap_or(false);
                        @let is_user_blocked = user_overrides
                            .get(&(server.id.clone(), (*pid).clone()))
                            .copied()
                            .unwrap_or(false);
                        @let risk = registry.protocol(pid).map(|p| p.dpi_risk());
                        li.ed-protocol {
                            div.ed-protocol__info style="min-inline-size: 0; overflow-wrap: anywhere;" {
                                div.ed-protocol__identity {
                                    strong.ed-protocol__weak[matches!(risk, Some(DpiRisk::Weak))] { (pid.0) }
                                    @if let Some(r) = risk {
                                        span.ed-protocol__dpi title=(tr(lang,
                                            "How well the protocol resists traffic identification",
                                            "Насколько сложно распознать трафик протокола",
                                        )) {
                                            (tr(lang, r.label(), match r {
                                                DpiRisk::Strong => "Устойчивость к DPI: высокая",
                                                DpiRisk::Moderate => "Устойчивость к DPI: средняя",
                                                DpiRisk::Weak => "Устойчивость к DPI: низкая",
                                            }))
                                        }
                                    }
                                }
                                div.ed-protocol__meta {
                                    @if is_hidden && is_user_blocked {
                                        span { (tr(
                                            lang,
                                            "Hidden for everyone and blocked for this user. Unblocking here leaves the protocol hidden.",
                                            "Скрыт для всех и заблокирован для пользователя. После разблокировки протокол останется скрытым.",
                                        )) }
                                    } @else if is_hidden {
                                        span { (tr(
                                            lang,
                                            "Hidden for everyone. Change this on the server’s Protocols tab.",
                                            "Скрыт для всех. Изменить это можно на вкладке «Протоколы» сервера.",
                                        )) }
                                    } @else if is_user_blocked {
                                        span { (icon("x")) (tr(lang, "Blocked for this user", "Заблокирован для пользователя")) }
                                    } @else {
                                        span.ed-protocol__on { (icon("check")) (tr(lang, "Allowed for this user", "Разрешён для пользователя")) }
                                    }
                                }
                            }
                            @if is_user_blocked || !is_hidden {
                                @let pid_enc = path_segment_encode(&pid.0);
                                @let action = if is_user_blocked { "enable" } else { "disable" };
                                @let (symbol, label) = if is_user_blocked {
                                    ("lock-keyhole-open", tr(lang, "unblock", "разблокировать"))
                                } else {
                                    ("lock-keyhole", tr(lang, "block", "заблокировать"))
                                };
                                @let name = match lang {
                                    Locale::En => format!("{label} {} for {} on {}", pid.0, uid.0, server.id.0),
                                    Locale::Ru => format!("{label} {} для {} на сервере {}", pid.0, uid.0, server.id.0),
                                };
                                form.ed-protocol__actions method="post"
                                     action=(format!("/admin/users/{uid_enc}/grants/{sid_enc}/protocols/{pid_enc}/{action}"))
                                     style="margin: 0; max-inline-size: 100%;" {
                                    button type="submit" title=(&name) aria-label=(&name)
                                           class=(if is_user_blocked && !is_hidden {
                                               "ed-abtn ed-abtn--primary ed-abtn--sm"
                                           } else {
                                               "ed-abtn ed-abtn--secondary ed-abtn--sm"
                                           }) {
                                        (icon(symbol)) (label)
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
