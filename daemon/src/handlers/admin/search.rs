use crate::handlers::admin::icons::icon;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::alerts::{display_severity, localized_alert};
use super::helpers::{internal_error, named_server, render_page, server_names, theme_accent_lang};
use super::users::mask_secret;
use crate::AppState;
use crate::alert_text::server_context::ServerContext;
use crate::http_util::path_segment_encode;

#[derive(serde::Deserialize, Default)]
pub(crate) struct SearchQuery {
    pub q: Option<String>,
}

pub(crate) async fn search(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Query(q): axum::extract::Query<SearchQuery>,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let query_raw = q.q.unwrap_or_default();
    let query = query_raw.trim();
    const PER_GROUP_LIMIT: i64 = 50;

    let (users, servers, alerts) = if query.is_empty() {
        (Vec::new(), Vec::new(), Vec::new())
    } else {
        let (u, s, a) = tokio::try_join!(
            state.inv.search_users(query, PER_GROUP_LIMIT),
            state.inv.search_servers(query, PER_GROUP_LIMIT),
            state.inv.search_alerts(query, PER_GROUP_LIMIT),
        )
        .map_err(|e| internal_error(anyhow::Error::new(e)))?;
        (u, s, a)
    };

    let (names, alert_contexts) = tokio::join!(
        server_names(&state.inv, &servers),
        ServerContext::load_many(
            &state.inv,
            &state.geo,
            alerts.iter().filter_map(|a| a.server_id.as_ref()),
        ),
    );
    let names = names?;
    let total_hits = users.len() + servers.len() + alerts.len();
    let body = html! {
        div.ed-art-eyebrow {
            (crate::i18n::tr(lang, "Fleet search", "Поиск по флоту"))
        }
        div.ed-headrow {
            h1.ed-sumbar__h {
                @if query.is_empty() {
                    (crate::i18n::tr(lang, "find ", "найти "))
                    em { (crate::i18n::tr(lang, "anything", "что угодно")) }
                } @else {
                    "«" (query) "» — " (total_hits) " "
                    em { (crate::i18n::tr(lang, "matches", "совпадений")) }
                }
            }
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "Substring match across user ids / UUIDs / sub_tokens / device_ids, server ids / addresses / names / hosting providers, and alert kinds / summaries. Case-insensitive. Cap of 50 hits per group.",
                "Подстрочный поиск по id / UUID / sub_token / device_id пользователей, по id / адресам / названиям / хостерам серверов, по kind / summary алертов. Регистронезависимо. Не больше 50 совпадений в каждой группе.",
            )) { (icon("info")) }
            @if !query.is_empty() {
                span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    (users.len()) " " (crate::i18n::tr(lang, "users", "польз."))
                    " · " (servers.len()) " " (crate::i18n::tr(lang, "servers", "серверов"))
                    " · " (alerts.len()) " " (crate::i18n::tr(lang, "alerts", "алертов"))
                    " · "
                    a href=(format!("/admin/audit?target={}", path_segment_encode(query))) style="color: var(--acc);" {
                        (icon("history")) (crate::i18n::tr(lang, "audit events", "события аудита"))
                    }
                }
            }
        }
        form.ed-form-inline method="get" action="/admin/search" style="margin: 16px 0;" {
            label.ed-sr-only for="admin-search-query" { (crate::i18n::tr(lang, "Search query", "Поисковый запрос")) }
            input.ed-field #admin-search-query type="text" name="q"
                  value=(query)
                  autofocus="autofocus"
                  placeholder=(crate::i18n::tr(lang, "user id, ip, uuid, alert kind...", "id юзера, ip, uuid, kind алерта..."));
            button.ed-btn-primary type="submit" {
                (icon("search")) (crate::i18n::tr(lang, "search", "искать"))
            }
        }

        @if query.is_empty() {
            p style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 16px 0;" {
                (crate::i18n::tr(
                    lang,
                    "Type something above to begin. Hits link straight to the user / server / alert detail page.",
                    "Введи что-нибудь выше. Каждый результат — ссылка на страницу пользователя / сервера / алерта.",
                ))
            }
        } @else {
            p style="font-family: var(--mono); font-size: 11px; color: var(--mute); padding: 4px 0;" {
                (total_hits) " "
                (crate::i18n::tr(lang, "hits across ", "совпадений по "))
                (users.len()) " " (crate::i18n::tr(lang, "users · ", "юзерам · "))
                (servers.len()) " " (crate::i18n::tr(lang, "servers · ", "серверам · "))
                (alerts.len()) " " (crate::i18n::tr(lang, "alerts", "алертам"))
            }
            @if total_hits == 0 {
                p style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 16px 0;" {
                    (crate::i18n::tr(
                        lang,
                        "No matches. Audit-log searches still live on the ",
                        "Ничего не найдено. Поиск по audit-логу всё ещё на ",
                    ))
                    a href=(format!("/admin/audit?action={}", path_segment_encode(query)))
                      style="color: var(--ink);" {
                        "/admin/audit"
                    }
                    (crate::i18n::tr(lang, " page (action filter is prefix-match).", " (фильтр action ищет по префиксу)."))
                }
            }
            @if !users.is_empty() {
                div.ed-art-eyebrow style="margin-top: 20px;" {
                    (crate::i18n::tr(lang, "Users", "Пользователи")) " (" (users.len()) ")"
                }
                ul style="list-style: none; padding: 0; font-family: var(--serif); font-size: 13px; line-height: 1.7;" {
                    @for u in &users {
                        li style="display: flex; gap: 10px; padding: 2px 0; border-bottom: 1px dotted var(--rule);" {
                            a href=(format!("/admin/users/{}", path_segment_encode(&u.id.0)))
                              style="color: var(--ink); text-decoration: none; border-bottom: 1px dotted var(--ink);" {
                                b { (u.id.0) }
                            }
                            span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                                "uuid=" (mask_secret(&u.uuid))
                                @if u.disabled {
                                    " · "
                                    span style="color: var(--acc);" {
                                        (crate::i18n::tr(lang, "PAUSED", "ПАУЗА"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
            @if !servers.is_empty() {
                div.ed-art-eyebrow style="margin-top: 20px;" {
                    (crate::i18n::tr(lang, "Servers", "Серверы")) " (" (servers.len()) ")"
                }
                ul style="list-style: none; padding: 0; font-family: var(--serif); font-size: 13px; line-height: 1.7;" {
                    @for s in &servers {
                        li style="display: flex; gap: 10px; padding: 2px 0; border-bottom: 1px dotted var(--rule);" {
                            a href=(format!("/admin/servers/{}", path_segment_encode(&s.id.0)))
                              style="color: var(--ink); text-decoration: none; border-bottom: 1px dotted var(--ink);" {
                                (named_server(&s.id, &names))
                            }
                            span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                                (s.address) ":" (s.ssh_port)
                            }
                        }
                    }
                }
            }
            @if !alerts.is_empty() {
                div.ed-art-eyebrow style="margin-top: 20px;" {
                    (crate::i18n::tr(lang, "Alerts", "Алерты")) " (" (alerts.len()) ")"
                }
                ul style="list-style: none; padding: 0; font-family: var(--serif); font-size: 13px; line-height: 1.7;" {
                    @for a in &alerts {
                        @let context = a.server_id.as_ref().and_then(|id| alert_contexts.get(id));
                        @let rendered = localized_alert(a, context, lang);
                        li style="display: flex; gap: 10px; padding: 2px 0; border-bottom: 1px dotted var(--rule);" {
                            a href="/admin/alerts"
                              style="color: var(--ink); text-decoration: none; border-bottom: 1px dotted var(--ink);" {
                                b title=(a.kind) { (icon(match rendered.icon { "🟢" => "check", "🔴" => "circle-x", "🟠" | "🟡" => "triangle-alert", _ => "info" })) " " (crate::alert_text::to_plain(&rendered.title)) }
                            }
                            span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                                (display_severity(a)) " · "
                                @if a.acked_at.is_some() {
                                    span style="color: var(--mute);" {
                                        (crate::i18n::tr(lang, "acked", "принят"))
                                    }
                                } @else {
                                    span style="color: var(--acc);" {
                                        (crate::i18n::tr(lang, "OPEN", "ОТКРЫТ"))
                                    }
                                }
                                " · " (crate::alert_text::to_plain(&rendered.body))
                                @if let (Some(id), Some(ctx)) = (&a.server_id, context) {
                                    div {
                                        (super::helpers::server_identity(id, Some(&ctx.name)))
                                        @let details = ctx.details(lang);
                                        @if !details.is_empty() { " · " (details) }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    };
    Ok(render_page(&state, "search", &theme, &accent, lang, body).await)
}
