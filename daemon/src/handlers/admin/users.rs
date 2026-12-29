use crate::handlers::admin::icons::{icon, status};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};
use std::collections::{HashMap, HashSet};
use vpnctl_core::UserId;

use super::grant_targets;
use super::helpers::{
    format_msk_iso, humanize_bytes, internal_error, named_server, render_page, server_names,
    theme_accent_lang,
};
use super::live_telemetry::Presence;
use crate::AppState;
use crate::http_util::path_segment_encode;

pub(crate) fn mask_secret(s: &str) -> String {
    let n = s.chars().count();
    if n <= 8 {
        return s.to_string();
    }
    let head: String = s.chars().take(4).collect();
    let tail: String = s.chars().skip(n - 4).collect();
    format!("{head}…{tail} ({n} chars)")
}

struct UserListRow<'a> {
    user: &'a vpnctl_core::User,
    grants_count: usize,
    ai_only: bool,
    created_at: Option<chrono::DateTime<chrono::Utc>>,
    last_activity: Option<chrono::DateTime<chrono::Utc>>,
}

/// Missing observations sort last in both directions.
fn compare_observations<T: Ord>(
    a: Option<T>,
    b: Option<T>,
    descending: bool,
) -> std::cmp::Ordering {
    match (a, b) {
        (Some(a), Some(b)) if descending => b.cmp(&a),
        (Some(a), Some(b)) => a.cmp(&b),
        (None, None) => std::cmp::Ordering::Equal,
        (None, Some(_)) => std::cmp::Ordering::Greater,
        (Some(_), None) => std::cmp::Ordering::Less,
    }
}

fn date_cell(date: Option<chrono::DateTime<chrono::Utc>>) -> Markup {
    html! {
        td.ed-grid__sm {
            @match date {
                Some(ts) => time datetime=(ts.to_rfc3339()) { (format_msk_iso(ts)) },
                None => span.ed-grid__mut { "—" },
            }
        }
    }
}

fn user_row(
    idx: usize,
    row: &UserListRow<'_>,
    presence: &Presence,
    traffic_24h: Option<u64>,
    traffic_server: Option<&str>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let u = row.user;
    let live_conns = presence.count(&u.id);
    let grants_count = row.grants_count;
    let sub_token_preview = u.sub_token.as_deref().map(mask_secret);
    let uuid_preview: String = u.uuid.chars().take(8).collect();
    let detail_href = format!("/admin/users/{}", path_segment_encode(&u.id.0));
    let mut traffic_href = format!("/admin/users/{}/traffic", path_segment_encode(&u.id.0));
    if let Some(server) = traffic_server {
        traffic_href.push_str("?vpn_window=24h&vpn_server=");
        traffic_href.push_str(&path_segment_encode(server));
    }
    html! {
        tr class=(if live_conns > 0 { "on-green" } else { "" }) {
            td.ed-grid__mut { (format!("{:02}", idx + 1)) }
            td { a.ed-grid__id href=(detail_href) { (u.id.0) }
                @if row.ai_only { " " span.ed-grid__mut { (tr(lang,"AI only","Только AI")) } }
            }
            td { (presence.badge(&u.id, lang)) }
            (date_cell(row.created_at))
            (date_cell(row.last_activity))
            td.num {
                @if let Some(bytes) = traffic_24h {
                    a href=(traffic_href) style="color: var(--ink);" { b { (humanize_bytes(bytes)) } }
                } @else {
                    span.ed-grid__mut title=(tr(lang, "No traffic total available", "Нет данных об объёме трафика")) { "—" }
                }
            }
            td.ed-grid__sm title=(u.uuid) { (uuid_preview) "…" }
            td.ed-grid__sm {
                @match &sub_token_preview {
                    Some(s) => span title=(s) { (s) },
                    None => em.ed-grid__mut { (tr(lang, "unset", "не задан")) },
                }
            }
            td.num { b { (grants_count) } }
            td.ed-grid__sm {
                @if u.tuic_password.is_some() { span style="color: var(--green);" { "tuic " (status("check", lang, "Key stored", "Ключ сохранён")) } }
                @else { span.ed-grid__mut { "tuic —" } }
                " · "
                @if u.wireguard_pubkey.is_some() { span style="color: var(--green);" { "wg " (status("check", lang, "Key stored", "Ключ сохранён")) } }
                @else { span.ed-grid__mut { "wg —" } }
            }
            td.num { a.ed-grid__open href=(detail_href) { (tr(lang, "Open user", "Открыть пользователя")) (icon("arrow-right")) } }
        }
    }
}

#[derive(serde::Deserialize, Default, Debug)]
pub(crate) struct UsersQuery {
    pub q: Option<String>,
    pub sort: Option<String>,
    pub server: Option<String>,
}

pub(crate) async fn users(
    headers: HeaderMap,
    State(state): State<AppState>,
    axum::extract::Query(query): axum::extract::Query<UsersQuery>,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);

    let (user_rows, grants_map, fleet_servers, ai_only) = tokio::try_join!(
        state.inv.users_list_with_activity(),
        state.inv.servers_count_per_user(),
        state.inv.list_fleet_servers(),
        state.inv.ai_only_users(),
    )
    .map_err(|e| internal_error(anyhow::Error::new(e)))?;
    let server_filter = query.server.as_deref().filter(|id| !id.is_empty());
    let selected_server =
        server_filter.and_then(|id| fleet_servers.iter().find(|server| server.id.0 == id));
    let server_unavailable = server_filter.is_some() && selected_server.is_none();
    let granted_users: HashSet<_> = if let Some(server) = selected_server {
        state
            .inv
            .grant_dates_for_server(&server.id)
            .await
            .map_err(|e| internal_error(anyhow::Error::new(e)))?
            .into_iter()
            .map(|(user_id, _)| user_id)
            .collect()
    } else {
        HashSet::new()
    };
    let readiness_by_server = grant_targets::read_many(&state, &fleet_servers).await;
    let grant_names = server_names(&state.inv, &fleet_servers).await?;
    let ready_grant_servers: Vec<&vpnctl_core::Server> = fleet_servers
        .iter()
        .filter(|server| {
            readiness_by_server
                .get(&server.id)
                .is_some_and(|readiness| readiness.is_eligible())
        })
        .collect();
    let skipped_grant_servers: Vec<(&vpnctl_core::Server, grant_targets::GrantReadiness)> =
        fleet_servers
            .iter()
            .filter_map(|server| {
                readiness_by_server
                    .get(&server.id)
                    .copied()
                    .filter(|readiness| !readiness.is_eligible())
                    .map(|readiness| (server, readiness))
            })
            .collect();
    let traffic_24h: HashMap<UserId, u64> = match selected_server {
        Some(server) => state
            .inv
            .top_users_by_traffic_for_server(&server.id, 24, u32::MAX)
            .await
            .map(|rows| rows.into_iter().collect()),
        None if server_unavailable => Ok(HashMap::new()),
        None => state
            .inv
            .top_users_by_traffic(24, u32::MAX)
            .await
            .map(|rows| {
                rows.into_iter()
                    .map(|row| (row.user_id, row.total_bytes))
                    .collect()
            }),
    }
    .unwrap_or_else(|e| {
        tracing::warn!(error = %e, "users list: 24h traffic query failed; column left empty");
        HashMap::new()
    });
    let traffic_of = |id: &UserId| traffic_24h.get(id).copied();

    let presence_servers = selected_server.map_or(fleet_servers.as_slice(), std::slice::from_ref);
    let presence = Presence::collect(&state.snapshot_cache, presence_servers);

    let search = query.q.as_deref().unwrap_or_default().trim();
    let q_lower = search.to_ascii_lowercase();
    let mut pairs: Vec<UserListRow<'_>> = user_rows
        .iter()
        .filter(|entry| server_filter.is_none() || granted_users.contains(&entry.user.id))
        .filter(|entry| {
            q_lower.is_empty()
                || entry
                    .user
                    .id
                    .0
                    .to_ascii_lowercase()
                    .contains(q_lower.as_str())
        })
        .map(|entry| UserListRow {
            user: &entry.user,
            ai_only: ai_only.contains(&entry.user.id),
            grants_count: usize::try_from(grants_map.get(&entry.user.id).copied().unwrap_or(0))
                .unwrap_or(0),
            created_at: entry.created_at,
            last_activity: entry.last_activity,
        })
        .collect();
    let sort_kind = query
        .sort
        .as_deref()
        .filter(|&sort| {
            matches!(
                sort,
                "id-desc"
                    | "created"
                    | "created-desc"
                    | "activity"
                    | "activity-desc"
                    | "servers"
                    | "servers-desc"
                    | "traffic"
                    | "traffic-asc"
            )
        })
        .unwrap_or("id");
    match sort_kind {
        "id-desc" => pairs.sort_by(|a, b| b.user.id.0.cmp(&a.user.id.0)),
        "created" => pairs.sort_by(|a, b| {
            compare_observations(a.created_at, b.created_at, false)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "created-desc" => pairs.sort_by(|a, b| {
            compare_observations(a.created_at, b.created_at, true)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "activity" => pairs.sort_by(|a, b| {
            compare_observations(a.last_activity, b.last_activity, false)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "activity-desc" => pairs.sort_by(|a, b| {
            compare_observations(a.last_activity, b.last_activity, true)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "servers" => pairs.sort_by(|a, b| {
            a.grants_count
                .cmp(&b.grants_count)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "servers-desc" => pairs.sort_by(|a, b| {
            b.grants_count
                .cmp(&a.grants_count)
                .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        "traffic" | "traffic-asc" => pairs.sort_by(|a, b| {
            compare_observations(
                traffic_of(&a.user.id),
                traffic_of(&b.user.id),
                sort_kind == "traffic",
            )
            .then_with(|| a.user.id.0.cmp(&b.user.id.0))
        }),
        _ => pairs.sort_by(|a, b| a.user.id.0.cmp(&b.user.id.0)),
    }
    let make_list_href = |sort: &str, search: &str, server: Option<&str>| -> String {
        let mut href = format!("/admin/users?sort={}", path_segment_encode(sort));
        if !search.is_empty() {
            href.push_str("&q=");
            href.push_str(&path_segment_encode(search));
        }
        if let Some(id) = server {
            href.push_str("&server=");
            href.push_str(&path_segment_encode(id));
        }
        href
    };
    let total_users = user_rows.len();
    let visible_users = pairs.len();
    let sort_header = |label: &str, asc_kind: &str, desc_kind: &str, numeric: bool| -> Markup {
        let (target, aria_sort, arrow) = match sort_kind {
            sort if sort == asc_kind => (desc_kind, "ascending", "arrow-up"),
            sort if sort == desc_kind => (asc_kind, "descending", "arrow-down"),
            _ if asc_kind == "id" => (asc_kind, "none", "arrow-up"),
            _ => (desc_kind, "none", "arrow-down"),
        };
        let (action_en, action_ru) = if target == asc_kind {
            ("Sort ascending", "Сортировать по возрастанию")
        } else {
            ("Sort descending", "Сортировать по убыванию")
        };
        html! {
            th class=[numeric.then_some("num")] aria-sort=(aria_sort) {
                a href=(make_list_href(target, search, server_filter)) data-users-sort
                  style=(if aria_sort == "none" { "display: block; color: inherit;" } else { "display: block; color: var(--ink); text-decoration: underline;" })
                  title=(crate::i18n::tr(lang, action_en, action_ru)) {
                    (label) " " (icon(arrow))
                }
            }
        }
    };

    let body = html! {
        div.ed-art-eyebrow { (crate::i18n::t(lang, crate::i18n::K::PageUsers)) }
        div.ed-headrow {
            h1.ed-sumbar__h {
                (user_rows.len()) " "
                em { (crate::i18n::noun_for(lang, user_rows.len() as u64, "user", "users", "пользователь", "пользователя", "пользователей")) }
                (crate::i18n::tr(lang, " on file", " в базе"))
            }
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "Each user has a public subscription URL at <public address>/api/v1/app/config/<device_id> (address in Settings → System); /sub/<token> remains the LAN-only fallback. Open a row for the QR you'll point a phone at.",
                "У каждого пользователя есть публичный URL подписки <публичный адрес>/api/v1/app/config/<device_id> (адрес в Настройки → Система); /sub/<token> остаётся LAN-only fallback. Открой строку — там QR для телефона.",
            )) { (icon("info")) }
        }

        div.ed-inbar {
            @if !user_rows.is_empty() {
                form method="get" action="/admin/users" data-users-filter
                     style="display: flex; flex-wrap: wrap; gap: 6px; align-items: center;" {
                    div.ed-form-row {
                        label.ed-inbar__label for="users-search" { (crate::i18n::tr(lang, "Search by account ID", "Поиск по ID пользователя")) }
                        span.ed-form-hint id="users-search-help" { (crate::i18n::tr(lang, "Full or partial ID", "Весь ID или его часть")) }
                    }
                    input id="users-search" type="search" name="q" value=(search)
                          aria-describedby="users-search-help";
                    label style="display: inline-flex; align-items: center; gap: 6px; max-width: 100%;" {
                        span.ed-inbar__label { (crate::i18n::tr(lang, "server", "сервер")) }
                        select name="server" disabled[fleet_servers.is_empty() && server_filter.is_none()]
                               style="min-width: 0; max-width: 13rem; padding: 5px 8px; border: 1px solid var(--rule-s); background: var(--paper); color: var(--ink); font: inherit;" {
                            option value="" selected[server_filter.is_none()] { (crate::i18n::tr(lang, "All servers", "Все серверы")) }
                            @if let Some(id) = server_filter.filter(|_| server_unavailable) {
                                option value=(id) selected {
                                    (crate::i18n::tr(lang, "Unavailable server", "Недоступный сервер")) " · " (id)
                                }
                            }
                            @for server in &fleet_servers {
                                @let id = server.id.0.as_str();
                                @let name = grant_names.get(&server.id).map_or(id, String::as_str);
                                option value=(id) selected[server_filter == Some(id)] {
                                    (name)
                                    @if name != id { " · " (id) }
                                }
                            }
                        }
                    }
                    input type="hidden" name="sort" value=(sort_kind);
                    button.ed-abtn.ed-abtn--secondary.ed-abtn--sm type="submit" {
                        (icon("search")) (crate::i18n::tr(lang, "Apply", "Применить"))
                    }
                    a href=[(!q_lower.is_empty() || server_filter.is_some()).then(|| make_list_href(sort_kind, "", None))] data-users-reset
                      hidden[q_lower.is_empty() && server_filter.is_none()] style="color: var(--mute);" {
                        (icon("x")) (crate::i18n::tr(lang, "Reset filters", "Сбросить фильтры"))
                    }
                }
            }
            form.ed-users-new method="post" action="/admin/users"
                 style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center; margin-left: auto; padding-left: 10px; border-left: 1px dashed var(--acc);" {
                label.ed-inbar__label for="new-user-id" { (crate::i18n::tr(lang, "New account ID", "ID нового пользователя")) }
                input id="new-user-id" type="text" name="id" required="required"
                      placeholder="alice"
                      pattern="(?!.*\\.\\.)[a-z0-9][a-z0-9._\\-]{0,30}[a-z0-9]"
                      maxlength="32"
                      data-lowercase-id
                      title=(crate::i18n::tr(
                          lang,
                          "2-32 chars: a-z 0-9 . _ -; must start and end with a-z 0-9; no consecutive dots. Spaces become hyphens; uppercase becomes lowercase; other chars are stripped as you type.",
                          "2-32 символа: a-z 0-9 . _ -; начинаются и заканчиваются на a-z 0-9; без двойных точек. Пробелы превращаются в дефисы; верхний регистр в нижний; остальные символы отбрасываются по мере набора.",
                      ))
                      style="width: 150px;";
                (super::plan_picker(vpnctl_inventory::sqlite::AccessPlan::Vpn, lang))
                label style="display: flex; align-items: center; gap: 4px;"
                      title=(crate::i18n::tr(
                          lang,
                          "Grant access to every READY server: workload-only servers and servers without a verified SSH deploy-key path are skipped. Uncheck to create a user with zero grants — useful for test accounts or paused users.",
                          "Дать доступ к VPN-серверам, на которых недавно проверено подключение для развёртывания. Снимите отметку, чтобы создать пользователя без доступа к серверам.",
                      )) {
                    input type="checkbox" name="grant_all" value="1" checked="checked" style="margin: 0;";
                    (crate::i18n::tr(lang, "grant all ready servers for VPN plans", "Открыть проверенные серверы для тарифов с VPN"))
                }
                @if !fleet_servers.is_empty() {
                    span.ed-grid__mut style="font-size: 10px; line-height: 1.35; max-width: 230px;"
                         title=(crate::i18n::tr(
                             lang,
                             "Eligible servers have a fresh successful deploy-key SSH check on the route vpnctld will use (direct, or the configured jump).",
                             "На проверенных серверах недавно подтверждено подключение для развёртывания.",
                         )) {
                        @match lang {
                            crate::i18n::Locale::En => {
                                (ready_grant_servers.len()) " ready"
                                @if !skipped_grant_servers.is_empty() { " · " (skipped_grant_servers.len()) " not ready" }
                            }
                            crate::i18n::Locale::Ru => {
                                "Проверено " (ready_grant_servers.len()) " из " (fleet_servers.len())
                            }
                        }
                    }
                }
                button.ed-abtn.ed-abtn--recovery.ed-abtn--sm type="submit"
                       title=(crate::i18n::tr(
                           lang,
                           "Create the user and open their account page with the subscription and generated keys.",
                           "Создать пользователя и открыть его страницу с подпиской и сгенерированными ключами.",
                       )) {
                    (icon("plus")) (crate::i18n::tr(lang, "Create user", "Создать пользователя"))
                }
                span.ed-tip title=(crate::i18n::tr(
                    lang,
                    "all keys are auto-generated and shown on the user page.",
                    "Все ключи генерируются автоматически и видны на странице пользователя.",
                )) { (icon("info")) }
                @if !ready_grant_servers.is_empty() {
                    details style="flex-basis: 100%; font-family: var(--mono); font-size: 10px; color: var(--mute);"
                            title=(crate::i18n::tr(
                                lang,
                                "These servers currently qualify for automatic grants: fresh deploy-key SSH check on the route vpnctld will use.",
                                "При включённой отметке пользователь получит доступ к этим серверам.",
                            )) {
                        summary style="cursor: pointer;" {
                            (crate::i18n::tr(lang, "ready targets: ", "Серверы с проверенным доступом · "))
                            (ready_grant_servers.len())
                        }
                        div style="margin: 6px 0 0 16px; line-height: 1.55;" {
                            @for (index, server) in ready_grant_servers.iter().enumerate() {
                                @if index > 0 { " · " }
                                b { (named_server(&server.id, &grant_names)) }
                            }
                        }
                    }
                }
                @if !skipped_grant_servers.is_empty() {
                    details style="flex-basis: 100%; font-family: var(--mono); font-size: 10px; color: var(--mute);"
                            title=(crate::i18n::tr(
                                lang,
                                "These servers stay ungranted so the user is never handed access that cannot be deployed.",
                                "Эти серверы останутся без доступа, чтобы пользователь не получил доступ, который невозможно задеплоить.",
                            )) {
                        summary style="cursor: pointer;" {
                            (crate::i18n::tr(
                                lang,
                                "why some servers are skipped",
                                "почему часть серверов пропускается",
                            ))
                        }
                        ul style="margin: 6px 0 0 16px; padding: 0; line-height: 1.55;" {
                            @for (server, readiness) in &skipped_grant_servers {
                                li {
                                    b { (named_server(&server.id, &grant_names)) }
                                    " — " (readiness.reason(lang))
                                    @if !matches!(readiness, grant_targets::GrantReadiness::Paused | grant_targets::GrantReadiness::WorkloadOnly) {
                                        " · "
                                        a href=(grant_targets::GrantReadiness::check_href(&server.id)) style="color: var(--acc);" {
                                            (crate::i18n::tr(lang, "check SSH access", "проверить SSH-доступ"))
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        p.ed-sr-only id="users-filter-status" role="status"
          data-users-error=(crate::i18n::tr(lang, "Could not update users. Try again.", "Не удалось обновить список. Попробуй ещё раз.")) {}
        div id="users-results" {
            @if user_rows.is_empty() {
                p data-users-summary style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 24px 0;" {
                    (crate::i18n::tr(lang, "No users yet. Type an id above and hit ", "Пользователей пока нет. Введи id выше и нажми "))
                    span.ed-mono { (crate::i18n::tr(lang, "create", "создать")) }
                    (crate::i18n::tr(lang, ". Then grant server access with the per-server toggles on the user's page.", ". Затем выдай доступ к серверу переключателями на странице юзера."))
                }
            } @else if pairs.is_empty() {
                p data-users-summary style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 12px 0;" {
                    @if server_unavailable {
                        (crate::i18n::tr(lang, "The selected server is unavailable. Choose another server or reset the filters.", "Выбранный сервер недоступен. Выбери другой сервер или сбрось фильтры."))
                    } @else {
                        (crate::i18n::tr(lang, "No users match the selected filters.", "По выбранным фильтрам пользователи не найдены."))
                    }
                }
            } @else {
                table.ed-grid id="users-grid" {
                    thead {
                        tr {
                            th { "№" }
                            (sort_header(crate::i18n::tr(lang, "user", "пользователь"), "id", "id-desc", false))
                            th title=(presence.coverage(lang)) {
                                @if selected_server.is_some() {
                                    (crate::i18n::tr(lang, "sing-box on server", "sing-box на сервере"))
                                } @else { (crate::i18n::tr(lang, "sing-box presence", "Активность sing-box")) }
                            }
                            (sort_header(crate::i18n::tr(lang, "date added", "дата добавления"), "created", "created-desc", false))
                            (sort_header(
                                if selected_server.is_some() {
                                    crate::i18n::tr(lang, "last recorded activity (all servers)", "последняя активность (все серверы)")
                                } else { crate::i18n::tr(lang, "last recorded activity", "последняя активность") },
                                "activity", "activity-desc", false,
                            ))
                            (sort_header(
                                if selected_server.is_some() {
                                    crate::i18n::tr(lang, "recorded weighted server traffic · 24h", "учтённый трафик сервера с коэффициентом · 24 ч")
                                } else { crate::i18n::tr(lang, "recorded weighted traffic · 24h", "учтённый трафик с коэффициентом · 24 ч") },
                                "traffic-asc", "traffic", true,
                            ))
                            th { "uuid" }
                            th { "sub-token" }
                            (sort_header(crate::i18n::tr(lang, "servers", "серверы"), "servers", "servers-desc", true))
                            th { (crate::i18n::tr(lang, "keys", "ключи")) }
                            th {}
                        }
                    }
                    tbody {
                        @for (display_idx, row) in pairs.iter().enumerate() {
                            (user_row(
                                display_idx,
                                row,
                                &presence,
                                traffic_of(&row.user.id),
                                selected_server.map(|server| server.id.0.as_str()),
                                lang,
                            ))
                        }
                    }
                }
                p.ed-grid__mut data-users-summary style="font-family: var(--mono); font-size: 10px; margin-top: 8px;" {
                    (crate::i18n::tr(lang, "showing ", "показано ")) (visible_users)
                    (crate::i18n::tr(lang, " of ", " из ")) (total_users)
                }
            }
        }
    };
    Ok(render_page(&state, "users", &theme, &accent, lang, body).await)
}
