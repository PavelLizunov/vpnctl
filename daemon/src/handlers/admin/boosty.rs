use crate::handlers::admin::icons::icon;
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;

use axum::extract::{ConnectInfo, Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use sha2::{Digest, Sha256};
use vpnctl_boosty_bridge::SyncReport;
use vpnctl_inventory::BoostySettings;

use super::audit::{action_kind, redact_audit_payload, summarize_audit_payload};
use super::helpers::{
    bad_request, error_resp, format_msk_iso, internal_error, render_page, theme_accent_lang,
};
use crate::AppState;
use crate::boosty_bandwidth::{Roster, RosterIssue};
use crate::http_util::{form_field, path_segment_encode};
use crate::i18n::{Locale, tr};

mod author;

const DASHBOARD_PATH: &str = "/admin/boosty";
const SYNC_PATH: &str = "/admin/boosty?view=sync";

// internal_error logs its full error chain. Inventory errors may contain
// provider or credential data, so pass only a fixed operation name.
fn boosty_inventory_error(operation: &'static str) -> Response {
    internal_error(anyhow::anyhow!("Boosty {operation} failed"))
}

fn sync_redirect(state: &AppState) -> Response {
    Redirect::to(if state.boosty_dashboard_url.is_some() {
        SYNC_PATH
    } else {
        DASHBOARD_PATH
    })
    .into_response()
}

struct SavedReport {
    data: SyncReport,
    raw: String,
    synced_at: String,
    identity: Sha256,
}

impl SavedReport {
    fn parse(raw: String, synced_at: String) -> Option<Self> {
        if !raw.trim_start().starts_with('{') {
            return None;
        }
        let data = serde_json::from_str(&raw).ok()?;
        let mut identity = Sha256::new();
        identity.update(b"vpnctl boosty lapse confirmation");
        identity.update(Sha256::digest(raw.as_bytes()));
        identity.update((synced_at.len() as u64).to_be_bytes());
        identity.update(synced_at.as_bytes());
        Some(Self {
            data,
            raw,
            synced_at,
            identity,
        })
    }

    fn snapshot_for(&self, user: &str) -> String {
        let mut hash = self.identity.clone();
        hash.update(user.as_bytes());
        format!("{:x}", hash.finalize())
    }
}

fn format_rubles(kopecks: i64) -> String {
    format!("{}.{:02} ₽", kopecks / 100, kopecks % 100)
}

fn boosty_configured(settings: &BoostySettings) -> bool {
    let set = |value: &Option<String>| {
        value
            .as_deref()
            .is_some_and(|value| !value.trim().is_empty())
    };
    set(&settings.blog_url)
        && (set(&settings.access_token) || set(&settings.refresh_token) && set(&settings.device_id))
}

fn sync_button(lang: Locale, label: &'static str) -> Markup {
    html! {
        form method="post" action="/admin/boosty/sync" style="margin: 0;" {
            button type="submit"
                   title=(tr(lang, "Check subscriptions and update VPN access.", "Проверить подписки и обновить доступ к VPN."))
                   class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                (icon("rotate-cw")) (label)
            }
        }
    }
}

pub(crate) async fn boosty_author_refresh(State(state): State<AppState>) -> Response {
    author::refresh(&state).await
}

pub(crate) async fn boosty_inbox_action(State(state): State<AppState>, body: String) -> Response {
    author::inbox_action(&state, &body)
}

pub(crate) async fn boosty_author_refresh_conversation(
    State(state): State<AppState>,
    body: String,
) -> Response {
    author::refresh_conversation(&state, &body).await
}

fn boosty_mask_secret(secret: Option<&str>) -> String {
    match secret {
        None => "(unset)".to_string(),
        Some(v) if v.chars().count() <= 4 => "••••".to_string(),
        Some(v) => {
            let last4: String = {
                let mut c: Vec<char> = v.chars().rev().take(4).collect();
                c.reverse();
                c.into_iter().collect()
            };
            format!("••••{last4}")
        }
    }
}

fn boosty_time(ts: Option<i64>) -> String {
    ts.filter(|ts| *ts > 0)
        .and_then(|ts| chrono::DateTime::from_timestamp(ts, 0))
        .map(format_msk_iso)
        .unwrap_or_else(|| "—".into())
}

fn boosty_admin_host(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::HOST)
        .and_then(|h| h.to_str().ok())
        .filter(|host| {
            !host.is_empty()
                && host.len() <= 259
                && host.bytes().all(|b| {
                    b.is_ascii_alphanumeric()
                        || matches!(b, b'.' | b'-' | b'_' | b':' | b'[' | b']')
                })
                && reqwest::Url::parse(&format!("http://{host}")).is_ok()
        })
}

fn boosty_admin_origin(headers: &HeaderMap, trusted_proto: Option<&str>) -> String {
    let host = boosty_admin_host(headers).unwrap_or("vpnctld");
    let proto = match trusted_proto {
        Some("https") => "https",
        _ => "http",
    };
    format!("{proto}://{host}")
}

pub(crate) async fn boosty_page(
    headers: HeaderMap,
    State(state): State<AppState>,
    req: axum::extract::Request,
) -> Result<Response, Response> {
    let sync_view = req
        .uri()
        .query()
        .is_some_and(|query| query.split('&').any(|field| field == "view=sync"));
    if !sync_view && let Some(url) = &state.boosty_dashboard_url {
        return Ok(author::page(&state, &headers, url, req.uri()).await);
    }
    let (theme, accent, lang) = theme_accent_lang(&headers);

    let author_roster = tokio::time::timeout(
        std::time::Duration::from_secs(1),
        Roster::fetch(&state.boosty_roster_url),
    )
    .await
    .unwrap_or(Err(RosterIssue::Unavailable));
    let author_roster =
        (state.boosty_dashboard_url.is_some() || author_roster.is_ok()).then_some(author_roster);

    let settings = state
        .inv
        .get_boosty_settings()
        .await
        .map_err(|_| boosty_inventory_error("settings read"))?;
    let links = state
        .inv
        .list_boosty_links_with_lapse()
        .await
        .map_err(|_| boosty_inventory_error("link lookup"))?;
    let users = state
        .inv
        .list_users()
        .await
        .map_err(|_| boosty_inventory_error("account lookup"))?;

    let linked_ids: HashSet<&str> = links.iter().map(|(u, _, _)| u.0.as_str()).collect();
    let unlinked_users: Vec<&str> = users
        .iter()
        .map(|u| u.id.0.as_str())
        .filter(|id| !linked_ids.contains(id))
        .collect();
    let linked_sub_ids: HashSet<i64> = links.iter().map(|(_, sid, _)| *sid).collect();
    let last_report = match state.inv.boosty_last_report().await {
        Ok(Some((raw, synced_at))) => SavedReport::parse(raw, synced_at),
        _ => None,
    };
    let report = last_report.as_ref().map(|report| &report.data);
    let last_sync_at = last_report.as_ref().map(|report| report.synced_at.as_str());

    let enabled_ids: HashSet<&str> = users
        .iter()
        .filter(|user| !user.disabled)
        .map(|user| user.id.0.as_str())
        .collect();
    let current_lapses: HashMap<&str, (i64, i64)> = links
        .iter()
        .filter_map(|(id, subscriber, since)| {
            since.map(|since| (id.0.as_str(), (*subscriber, since)))
        })
        .collect();
    let mut confirmations = Vec::new();
    let mut legacy_lapses = false;
    if let Some(report) = &last_report {
        for uid in &report.data.lapsed_pending {
            let Some(decision) = report.data.lapse_decisions.get(uid) else {
                legacy_lapses = true;
                continue;
            };
            if enabled_ids.contains(uid.as_str())
                && current_lapses.get(uid.as_str()) == Some(decision)
            {
                confirmations.push((uid, report.snapshot_for(uid)));
            }
        }
    }
    let boosty_events = state
        .inv
        .recent_audit_paginated(50, 0, None, Some("boosty."), None, None)
        .await
        .map_err(|_| boosty_inventory_error("audit lookup"))?;

    let configured = boosty_configured(&settings);
    let can_sync = settings.enabled && configured;
    let interval_secs =
        crate::boosty_sync_poller::effective_interval_secs(settings.poll_interval_secs);
    let interval_hint = tr(
        lang,
        "Minimum 60 seconds. When no sync is running, interval changes take effect within 30 seconds.",
        "Минимум 60 секунд. Если синхронизация не идёт, новый интервал начнёт действовать в течение 30 секунд.",
    );

    let peer_ip = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip());
    let forwarded_proto = peer_ip
        .and_then(|ip| crate::real_ip::resolve_trusted_header(&headers, ip, "x-forwarded-proto"));
    let admin_origin = boosty_admin_origin(&headers, forwarded_proto.as_deref());
    let default_blog = settings.blog_url.as_deref().unwrap_or("");

    let admin_origin_js = serde_json::to_string(&admin_origin).unwrap_or_default();
    let default_blog_js = serde_json::to_string(default_blog).unwrap_or_default();

    let bookmarklet_js = format!(
        r#"(function(){{function toast(icon,title,desc,color){{var el=document.getElementById('vpnctl-toast');if(!el){{el=document.createElement('div');el.id='vpnctl-toast';el.style.cssText='position:fixed;top:20px;right:20px;z-index:2147483647;background:#18181b;color:#fff;padding:14px 18px;border-radius:10px;font-family:-apple-system,BlinkMacSystemFont,Segoe UI,Roboto,sans-serif;font-size:13px;box-shadow:0 12px 36px rgba(0,0,0,0.6);border:2px solid '+color+';display:flex;align-items:center;gap:12px;max-width:380px;line-height:1.4;';document.body.appendChild(el);}}el.style.borderColor=color;el.textContent='';var iS=document.createElement('span');iS.style.cssText='font-size:22px;flex-shrink:0;';iS.textContent=icon;var cD=document.createElement('div');var tB=document.createElement('b');tB.style.cssText='color:'+color+';font-size:14px;';tB.textContent=title;var dD=document.createElement('div');dD.style.cssText='color:#d4d4d8;margin-top:2px;';dD.textContent=desc;cD.appendChild(tB);cD.appendChild(dD);el.appendChild(iS);el.appendChild(cD);}}if(location.hostname!=='boosty.to'&&!location.hostname.endsWith('.boosty.to')){{toast('⚠️','vpnctl Connect','Откройте вкладку блога на boosty.to и нажмите закладку снова!','#f59e0b');return;}}toast('🔄','vpnctl Connect','Считываем токены авторизации Boosty...','#3b82f6');function c(n){{var m=document.cookie.match(new RegExp('(?:^|; )'+n+'=([^;]*)'));return m?decodeURIComponent(m[1]):null;}}var lsAuth=null,lsClient=null;try{{lsAuth=localStorage.getItem('auth');lsClient=localStorage.getItem('_clientId')||localStorage.getItem('_clentId');}}catch(e){{}}var a=lsAuth||c('auth'),d=lsClient||c('_clientId')||c('_clentId');if(!a){{toast('❌','vpnctl Connect','Токены не найдены. Убедитесь, что вы авторизованы на boosty.to!','#ef4444');return;}}try{{var j=JSON.parse(a),p=location.pathname.split('/').filter(Boolean),b=(p.length>0&&!['app','feed','dialog','settings','messages'].includes(p[0]))?p[0]:'';b=b||{default_blog_js};var origin={admin_origin_js};var payload={{v:2,blog:b,access_token:j.accessToken||'',refresh_token:j.refreshToken||'',device_id:d||''}};if(!b||!payload.access_token||!payload.refresh_token||!payload.device_id){{toast('❌','vpnctl Connect','Нужна полная сессия для автоматического продления. Откройте свой блог и войдите в Boosty заново.','#ef4444');return;}}toast('✅','vpnctl Connect','Токены блога «'+b+'» найдены! Перенаправляем в админку...','#22c55e');setTimeout(function(){{location.href=origin+'/admin/boosty?view=sync#quick_connect='+encodeURIComponent(JSON.stringify(payload));}},500);}}catch(e){{toast('❌','vpnctl Connect','Не удалось прочитать сеанс Boosty. Войдите в Boosty заново.','#ef4444');}}}})();"#
    );
    let bookmarklet_href = format!("javascript:{}", bookmarklet_js);

    let body = html! {
        div.ed-art-eyebrow { "Boosty" }
        div.ed-headrow {
            h1.ed-art-h1 {
                (tr(lang, "Subscription ", "Синхронизация ")) em { (tr(lang, "sync", "подписок")) }
            }
            span.ed-tip title=(tr(
                lang,
                "This page shows the last completed subscription check. Sync updates access for linked VPN accounts.",
                "Здесь показан результат последней проверки подписок. Синхронизация обновляет доступ для связанных учётных записей VPN.",
            )) { (icon("info")) }
            span.ed-stat style=(if settings.enabled { "color: var(--green);" } else { "color: var(--mute);" }) {
                @if settings.enabled {
                    (icon("circle"))
                    (tr(lang, "polling on", "Автопроверка включена"))
                } @else {
                    (tr(lang, "polling off", "Автопроверка выключена"))
                }
            }
            div.ed-headrow__actions {
                @if state.boosty_dashboard_url.is_some() {
                    a.ed-abtn.ed-abtn--secondary.ed-abtn--sm href=(DASHBOARD_PATH) {
                        (tr(lang, "Author dashboard", "Панель автора"))
                    }
                }
                @if can_sync {
                    (sync_button(lang, tr(lang, "Sync now", "Синхронизировать")))
                }
            }
        }
        p.ed-art-deck {
            (tr(lang,
                "Link Boosty subscribers to VPN accounts so their access follows their paid subscription.",
                "Свяжите подписчиков Boosty с учётными записями VPN, чтобы доступ зависел от оплаченной подписки."))
        }

        @if !can_sync {
            p.ed-form-hint {
                @if !settings.enabled {
                    (tr(lang, "Subscription sync is disabled.", "Синхронизация подписок выключена."))
                } @else {
                    (tr(lang, "Connect Boosty before syncing subscriptions.", "Подключите Boosty, чтобы синхронизировать подписки."))
                }
                " " a href="#boosty-settings-form" { (tr(lang, "Sync settings", "Настройки синхронизации")) }
            }
        }
        @if let Some(r) = report {
            @if !r.suppressed_disables.is_empty() {
                div style="border: 1px solid var(--red); border-left-width: 3px; background: color-mix(in oklab, var(--red) 8%, var(--paper)); padding: 8px 12px; margin: 12px 0; font-family: var(--serif); font-size: 12px; line-height: 1.5;" {
                    b style="color: var(--red);" { (icon("triangle-alert")) (tr(lang, "Unconfirmed subscription loss — disables suppressed.", "Истечение подписки не подтверждено. Доступ сохранён.")) }
                    " "
                    (tr(lang,
                        "The latest subscriber list had no active paid subscriptions. These linked users kept access: ",
                        "В последнем списке нет активных платных подписок. Доступ сохранился у следующих пользователей: "))
                    span.ed-mono { (r.suppressed_disables.join(", ")) }
                }
            }
            @if !r.errors.is_empty() {
                div style="border: 1px solid var(--red); border-left-width: 3px; background: color-mix(in oklab, var(--red) 8%, var(--paper)); padding: 8px 12px; margin: 12px 0; font-family: var(--serif); font-size: 12px; line-height: 1.5;" {
                    b style="color: var(--red);" {
                        (tr(lang, "Some changes could not be applied.", "Часть изменений не удалось применить."))
                    }
                    " "
                    (tr(lang, "Check VPN access for linked users and try syncing again.", "Проверьте доступ у привязанных пользователей и повторите синхронизацию."))
                    " " a href="/admin/alerts" { (tr(lang, "Open alerts", "Открыть уведомления")) }
                }
            }
        }

        div.ed-status-strip {
            div.ed-status-tile {
                div.ed-status-tile__k { (tr(lang, "Boosty connection", "Подключение Boosty")) }
                div.ed-status-tile__v style=(if configured { "color: var(--green);" } else { "color: var(--warm);" }) {
                    @if configured { (tr(lang, "configured", "настроено")) }
                    @else { (tr(lang, "incomplete", "не настроено")) }
                }
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;" {
                    @match &settings.blog_url {
                        Some(b) => (b),
                        None => (tr(lang, "no blog specified", "блог не указан")),
                    }
                }
            }
            div.ed-status-tile {
                div.ed-status-tile__k { (tr(lang, "linked users", "привязано")) }
                div.ed-status-tile__v { (links.len()) }
            }
            div.ed-status-tile {
                div.ed-status-tile__k { (tr(lang, "check interval", "интервал проверки")) }
                div.ed-status-tile__v title=(interval_hint) {
                    @if interval_secs.is_multiple_of(60) {
                        (interval_secs / 60) (tr(lang, " min", " мин"))
                    } @else {
                        (interval_secs) (tr(lang, " s", " с"))
                    }
                }
                div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                    (tr(lang, "auto-disable ", "автоотключение "))
                    @if settings.auto_disable_lapsed { b style="color: var(--green);" { (tr(lang, "on", "вкл")) } }
                    @else { (tr(lang, "off", "выкл")) }
                }
            }
            div.ed-status-tile {
                div.ed-status-tile__k { (tr(lang, "last sync", "последняя синхронизация")) }
                div.ed-status-tile__v style="font-size: 14px;" {
                    @match last_sync_at {
                        Some(ts) => @match chrono::DateTime::parse_from_rfc3339(ts) {
                            Ok(t) => (format_msk_iso(t.with_timezone(&chrono::Utc))),
                            Err(_) => (ts),
                        },
                        None => (tr(lang, "never", "никогда")),
                    }
                }
            }
        }

        @if let Some(r) = report {
            @let income = r.income_summary();
            div.ed-status-strip {
                div.ed-status-tile {
                    div.ed-status-tile__k { (tr(lang, "monthly income", "доход в месяц")) }
                    div.ed-status-tile__v style="color: var(--green); font-family: var(--mono); font-weight: 600;" {
                        (format_rubles(income.mrr_rub_cents))
                    }
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                        (income.active_payers) " " (tr(lang, "paying subscriber(s)", "платящих подписчиков"))
                    }
                }
                div.ed-status-tile {
                    div.ed-status-tile__k { (tr(lang, "cumulative payments", "накопленные платежи")) }
                    div.ed-status-tile__v style="font-family: var(--mono); font-weight: 600;" {
                        (format_rubles(income.total_revenue_rub_cents))
                    }
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                        (tr(lang, "subscribers in the latest snapshot", "по подписчикам из последнего отчёта"))
                    }
                }
                div.ed-status-tile {
                    div.ed-status-tile__k { (tr(lang, "active payers / total", "плательщиков / всего")) }
                    div.ed-status-tile__v style="font-family: var(--mono);" {
                        (r.active_subscribers) " / " (r.total_subscribers)
                    }
                    div style="font-family: var(--mono); font-size: 10px; color: var(--mute); margin-top: 2px;" {
                        @if r.excluded_unpaid > 0 {
                            (r.excluded_unpaid) " " (tr(lang, "free followers", "бесплатных подписчиков"))
                        } @else {
                            (tr(lang, "all on paid tiers", "все на платных уровнях"))
                        }
                    }
                }
            }
        }

        @if let Some(r) = report {
            @if r.excluded_unpaid > 0 {
                p style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin: 10px 0 0;" {
                    (r.excluded_unpaid) " "
                    (tr(lang,
                        "active free-tier follower(s) excluded — VPN is for paid levels only.",
                        "активных бесплатных подписчиков исключены — VPN только для платных уровней."))
                }
            }
        }

        @if let Some(r) = report {
            @let new_to_link: Vec<&vpnctl_boosty_bridge::NewSubscriberInfo> = r
                .new_subscribers
                .iter()
                .filter(|s| !linked_sub_ids.contains(&s.subscriber_id))
                .collect();
            @if !new_to_link.is_empty() {
                div.ed-rule {}
                div.ed-art-eyebrow {
                    (tr(lang, "New subscribers", "Новые подписчики")) " · " (new_to_link.len()) " "
                    span.ed-tip title=(tr(
                        lang,
                        "Active Boosty subscribers the last sync found that aren't linked to a vpnctl user yet. Pick a user to bind them — access then follows the subscription automatically.",
                        "У этих подписчиков есть активная платная подписка. Выберите учётную запись VPN, чтобы связать её с подпиской.",
                    )) { (icon("info")) }
                }
                table.ed-grid style="margin-top: 8px;" {
                    thead { tr {
                        th { (tr(lang, "subscriber", "подписчик")) }
                        th { (tr(lang, "link to user", "привязать к")) }
                        th style="width: 110px;" {}
                    }}
                    tbody {
                        @for sub in &new_to_link {
                            @let form_id = format!("boosty-link-{}", sub.subscriber_id);
                            tr {
                                td {
                                    b { (sub.name) }
                                    " " span.ed-grid__mut { (sub.subscriber_id) }
                                }
                                td {
                                    form id=(form_id) method="post" action="/admin/boosty/link" style="margin: 0;" {
                                        input type="hidden" name="subscriber_id" value=(sub.subscriber_id);
                                        select name="user" required aria-label=(format!("{} {} (#{})",
                                            tr(lang, "VPN account for Boosty subscriber", "VPN-аккаунт для подписчика Boosty"),
                                            sub.name, sub.subscriber_id)) {
                                            option value="" { (tr(lang, "link to user…", "привязать к…")) }
                                            @for uid in &unlinked_users {
                                                option value=(uid) { (uid) }
                                            }
                                        }
                                    }
                                }
                                td.num {
                                    button type="submit" form=(form_id) class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                                        (icon("link")) (tr(lang, "link", "привязать"))
                                    }
                                }
                            }
                        }
                    }
                }
            }

            @if !confirmations.is_empty() || legacy_lapses {
                div.ed-rule {}
                div.ed-art-eyebrow {
                    (tr(lang, "Expired subscriptions", "Истёкшие подписки"))
                }
                p.ed-art-deck {
                    (tr(lang, "Confirm which users should lose VPN access. A renewed subscription can restore access at the next sync.",
                        "Подтвердите, кому отключить доступ к VPN. Если подписка возобновится, следующая синхронизация сможет вернуть доступ."))
                }
                @if legacy_lapses {
                    p.ed-form-hint {
                        (tr(lang, "An earlier report lacks the information needed to confirm some expirations.",
                            "В старом отчёте не хватает данных для подтверждения некоторых отключений."))
                    }
                    @if can_sync {
                        (sync_button(lang, tr(lang, "Sync again", "Повторить синхронизацию")))
                    } @else {
                        a href="#boosty-settings-form" {
                            (tr(lang, "Check sync settings", "Проверить настройки синхронизации"))
                        }
                    }
                }
                div style="display: flex; flex-wrap: wrap; gap: 8px; margin-top: 8px;" {
                    @for (uid, snapshot) in &confirmations {
                        form method="post" action=(format!("/admin/boosty/disable/{}", path_segment_encode(uid))) style="margin: 0;"
                             data-confirm=(tr(lang, "Disable this user's VPN access?", "Отключить VPN-доступ этого пользователя?")) {
                            input type="hidden" name="snapshot" value=(snapshot);
                            button type="submit"
                                   title=(tr(lang, "Disable VPN access for this expired subscription.", "Отключить доступ к VPN из-за истёкшей подписки."))
                                   class="ed-abtn ed-abtn--warning ed-abtn--sm" {
                                (icon("pause")) (uid) " · " (tr(lang, "disable access", "отключить доступ"))
                            }
                        }
                    }
                }
            }

            @if !r.grace_pending.is_empty() {
                div.ed-rule {}
                div.ed-art-eyebrow {
                    (tr(lang, "Within the grace period", "Отключение отложено")) " · " (r.grace_pending.len())
                }
                p style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin: 8px 0 0;" {
                    (r.grace_pending.join(", ")) " · "
                    (tr(lang, "access remains enabled", "доступ пока включён"))
                }
            }

            @if !r.provisioned.is_empty() {
                div.ed-rule {}
                div.ed-art-eyebrow {
                    (tr(lang, "Created automatically", "Созданы автоматически")) " · " (r.provisioned.len())
                }
                p style="font-family: var(--mono); font-size: 11px; color: var(--green); margin: 8px 0 0;" {
                    (r.provisioned.join(", "))
                }
            }

            @if !r.enabled.is_empty() || !r.disabled.is_empty() {
                div.ed-rule {}
                div style="display: flex; flex-wrap: wrap; gap: 28px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                    @if !r.enabled.is_empty() {
                        div {
                            (tr(lang, "Access restored by the last sync: ", "Доступ восстановлен при последней синхронизации: "))
                            span style="color: var(--green);" { (r.enabled.join(", ")) }
                        }
                    }
                    @if !r.disabled.is_empty() {
                        div {
                            (tr(lang, "Access disabled by the last sync: ", "Доступ отключён при последней синхронизации: "))
                            span style="color: var(--warm);" { (r.disabled.join(", ")) }
                        }
                    }
                }
            }
        }

        div.ed-rule {}
        div.ed-art-eyebrow { (tr(lang, "Linked users", "Привязанные пользователи")) }
        @if let Some(result) = &author_roster {
            (roster_link_form(result.as_ref().ok(), &unlinked_users, lang))
        }
        @if links.is_empty() {
            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 0;" {
                @if author_roster.is_some() {
                    (tr(lang, "No Boosty links yet.", "Привязок Boosty пока нет."))
                } @else {
                    (tr(lang,
                        "No Boosty links yet. Configure the bridge below, run a sync, then bind new subscribers to users.",
                        "Привязок Boosty пока нет. Подключите аккаунт, синхронизируйте список и свяжите подписчиков с учётными записями VPN."))
                }
            }
        } @else {
            table.ed-grid style="margin-top: 8px;" {
                thead { tr {
                    th { (tr(lang, "user", "пользователь")) }
                    th { (tr(lang, "boosty subscriber", "подписчик boosty")) }
                    th style="width: 110px;" {}
                }}
                tbody {
                    @for (uid, sid, _) in &links {
                        @let uid_enc = path_segment_encode(&uid.0);
                        tr {
                            td { a.ed-grid__id href=(format!("/admin/users/{uid_enc}")) { (uid.0) } }
                            td.ed-grid__mut { (sid) }
                            td.num {
                                form method="post" action=(format!("/admin/boosty/unlink/{}", uid_enc)) style="margin: 0;"
                                     data-confirm=(crate::i18n::tr(lang, "Unlink this user from the Boosty subscriber? Automatic enable/disable stops for them.", "Отвязать пользователя от подписчика Boosty? Автоматическое включение и отключение для него прекратится.")) {
                                    input type="hidden" name="subscriber_id" value=(sid);
                                    button type="submit"
                                           title=(tr(lang, "Remove the Boosty↔user link. Does NOT disable the VPN user; just stops the subscription driving their access.", "Убрать связь с подпиской Boosty. Текущий доступ к VPN сохранится."))
                                           class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                                        (icon("unlink")) (tr(lang, "unlink", "отвязать"))
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        @if let Some(r) = report {
            @if !r.subscribers.is_empty() {
                div.ed-rule {}
                div.ed-art-eyebrow {
                    (tr(lang, "Boosty roster snapshot", "Список подписчиков Boosty")) " · "
                    (r.subscribers.iter().filter(|s| s.present).count())
                }
                p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 8px;" {
                    (tr(
                        lang,
                        "Payments is Boosty's observed cumulative value, not a transaction, refund or currency ledger. Missing means absent from the latest API roster, not a confirmed unsubscribe.",
                        "Платежи — общая сумма, которую показал Boosty. Если подписчик отсутствует в списке, окончание подписки ещё нужно подтвердить.",
                    ))
                }
                table.ed-grid {
                    thead { tr {
                        th { (tr(lang, "subscriber", "подписчик")) }
                        th { (tr(lang, "status", "статус")) }
                        th { (tr(lang, "level", "уровень")) }
                        th { (tr(lang, "price / payments", "цена / платежи")) }
                        th { (tr(lang, "on / off / next pay", "начало / конец / след. платёж")) }
                        th { (tr(lang, "API flags", "флаги API")) }
                    }}
                    tbody {
                        @for sub in &r.subscribers {
                            tr {
                                td {
                                    b { (sub.name) }
                                    " " span.ed-grid__mut { (sub.subscriber_id) }
                                }
                                td {
                                    @if sub.present {
                                        (sub.status)
                                    } @else {
                                        span style="color: var(--warm);" { (tr(lang, "Missing from list", "Нет в списке")) }
                                        " · " span.ed-grid__mut { (boosty_time(sub.missing_since)) }
                                    }
                                }
                                td {
                                    (sub.level_name)
                                    " " span.ed-grid__mut { "#" (sub.level_id) " · " (sub.level_price) }
                                }
                                td.ed-grid__mut { (sub.price) " / " (sub.payments) }
                                td.ed-grid__mut {
                                    (boosty_time(Some(sub.on_time))) " / "
                                    (boosty_time(sub.off_time)) " / "
                                    (boosty_time(sub.next_pay_time))
                                }
                                td.ed-grid__mut {
                                    @if sub.subscribed { "subscribed " }
                                    @if sub.is_fee_paid { "fee-paid " }
                                    @if sub.can_write { "can-write " }
                                    @if sub.is_black_listed { "blacklisted" }
                                }
                            }
                        }
                    }
                }
            }
        }

        div.ed-rule {}
        div.ed-art-eyebrow {
            (tr(lang, "Boosty events · latest 50", "События Boosty · последние 50"))
            " · " a href="/admin/audit?action=boosty." { (icon("history")) (tr(lang, "full audit", "полный аудит")) }
        }
        @if boosty_events.is_empty() {
            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 0;" {
                (tr(lang, "No Boosty events yet; the first successful sync records a baseline.", "События появятся после первой успешной синхронизации."))
            }
        } @else {
            div.ed-time.ed-time--compact {
                @for e in &boosty_events {
                    div.ed-time-row {
                        span.ed-time-row__t { (format_msk_iso(e.ts)) }
                        span class=(format!("ed-time-row__a ed-time-row__a--{}", action_kind(&e.action))) { (e.action) }
                        span.ed-time-row__pl {
                            @if let Some(target) = &e.target { span.ed-mono { (target) " · " } }
                            @if let Some(payload) = &e.payload {
                                (summarize_audit_payload(payload))
                                " "
                                details style="display: inline-block; vertical-align: baseline;" {
                                    summary style="cursor: pointer; color: var(--acc); font-family: var(--mono); font-size: 10px; list-style: none; display: inline;" { (icon("code")) "{…}" }
                                    pre style="margin: 4px 0 0; padding: 8px 10px; background: var(--paper-2); border: 1px solid var(--rule); font-family: var(--mono); font-size: 10px; white-space: pre-wrap; max-width: 680px;" {
                                        (serde_json::to_string_pretty(&redact_audit_payload(payload)).unwrap_or_default())
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        div.ed-rule {}
        div.ed-art-eyebrow {
            (tr(lang, "Sync settings", "Настройки синхронизации")) " "
            span.ed-tip title=(tr(
                lang,
                "Boosty API credentials + poll cadence. Preferred: 1-Click Quick Connect. Manual fields are available below in fallback settings.",
                "Подключите аккаунт Boosty и задайте интервал проверки подписок. Данные для подключения можно перенести закладкой или ввести вручную.",
            )) { (icon("info")) }
        }

        div.ed-card style="margin: 10px 0 16px; border: 1px solid color-mix(in oklab, var(--acc) 50%, var(--rule)); background: color-mix(in oklab, var(--acc) 4%, var(--paper)); padding: 16px 20px; border-radius: 4px;" {
            div.ed-card__hd {
                (tr(lang, "1-Click Quick Connect (No DevTools / F12)", "Быстрое подключение в 1 клик"))
            }
            p style="font-family: var(--serif); font-size: 13px; color: var(--ink); margin: 0 0 14px; line-height: 1.5;" {
                (tr(
                    lang,
                    "No console commands or manual cookie copying: drag the button below to your browser bookmarks bar, open your creator page on boosty.to, and click the bookmark. It will automatically read tokens and connect this server.",
                    "Перетащите кнопку на панель закладок. Откройте свой блог на boosty.to и нажмите закладку. Затем подтвердите подключение в панели.",
                ))
            }
            div style="display: flex; flex-wrap: wrap; gap: 10px; align-items: center;" {
                a.ed-abtn.ed-abtn--primary href=(bookmarklet_href) draggable="true"
                  data-bookmarklet-link=""
                  title=(tr(lang, "Drag this button to your bookmarks bar", "Перетащите эту кнопку на панель закладок")) {
                    (icon("link")) " " (tr(lang, "🔑 Connect Boosty", "🔑 Подключить Boosty"))
                }
                button.ed-abtn.ed-abtn--secondary type="button"
                  data-copy-bookmarklet=""
                  data-script=(bookmarklet_js) {
                    (icon("code")) " " (tr(lang, "Copy script", "Скопировать скрипт"))
                }
            }
        }

        dialog.ed-boosty-help id="bookmarklet-help-modal" aria-labelledby="bookmarklet-help-title" {
            form method="dialog" {
                div style="display: flex; justify-content: space-between; align-items: flex-start; margin-bottom: 12px;" {
                    h2 id="bookmarklet-help-title" style="margin: 0; font-size: 16px; font-family: var(--mono); font-weight: 600; color: var(--ink);" {
                        (tr(lang, "💡 1-Click Connect instructions", "💡 Как запустить быстрое подключение"))
                    }
                    button type="submit" aria-label=(tr(lang, "Close instructions", "Закрыть инструкцию"))
                           style="border: none; background: none; cursor: pointer; font-size: 18px; color: var(--mute); padding: 0 4px;" { (icon("x")) }
                }
                p style="font-size: 13px; margin: 0 0 12px;" {
                    (tr(
                        lang,
                        "Browsers block websites from directly accessing other tabs for security. The button works as a browser bookmark:",
                        "Браузер запрещает админке напрямую считывать данные других вкладок из соображений безопасности. Эта кнопка работает как закладка в браузере:",
                    ))
                }
                ol style="font-size: 13px; padding-left: 20px; margin: 0 0 16px; display: flex; flex-direction: column; gap: 8px;" {
                    li {
                        (tr(
                            lang,
                            "Enable the bookmarks bar: press Ctrl + Shift + B (or Cmd + Shift + B on Mac).",
                            "Включите панель закладок: нажмите Ctrl + Shift + B (или Cmd + Shift + B на Mac).",
                        ))
                    }
                    li {
                        (tr(
                            lang,
                            "Drag the blue button «🔑 Connect Boosty» onto your bookmarks bar.",
                            "Мышкой перетащите синюю кнопку «🔑 Подключить Boosty» вверх на панель закладок.",
                        ))
                    }
                    li {
                        (tr(
                            lang,
                            "Open your blog page on boosty.to and click that bookmark on your bookmarks bar!",
                            "Откройте вкладку вашего блога на boosty.to и нажмите появившуюся закладку прямо там!",
                        ))
                    }
                }
                div style="display: flex; justify-content: flex-end; gap: 10px;" {
                    button type="submit" class="ed-abtn ed-abtn--primary" {
                        (tr(lang, "Got it", "Понятно"))
                    }
                }
            }
        }

        div id="quick-connect-banner" style="display: none; border: 1px solid var(--green); border-left-width: 4px; background: color-mix(in oklab, var(--green) 10%, var(--paper)); padding: 14px 18px; margin: 12px 0 16px; font-family: var(--serif); font-size: 13px; line-height: 1.5;" {
            div style="display: flex; align-items: center; justify-content: space-between; flex-wrap: wrap; gap: 14px;" {
                div {
                    b style="color: var(--green); font-size: 14px;" { (icon("check")) " " (tr(lang, "Boosty credentials detected!", "Учётные данные Boosty готовы к подключению!")) }
                    div id="quick-connect-blog-info" style="margin-top: 4px; color: var(--ink); font-family: var(--mono); font-size: 12px;" {}
                    div style="margin-top: 2px; color: var(--mute); font-size: 12px;" {
                        (tr(lang, "Click the button to save credentials, enable background polling and run immediate sync.", "Нажмите кнопку, чтобы подтвердить данные, включить фоновый опрос и сразу синхронизировать подписчиков."))
                    }
                }
                div {
                    button type="submit" form="boosty-settings-form" name="quick_sync_now" value="1" class="ed-abtn ed-abtn--primary" style="padding: 6px 18px; font-size: 13px; font-weight: 600; display: inline-flex; align-items: center; gap: 6px;" {
                        (icon("rotate-cw")) (tr(lang, "Connect and sync", "Подключить и синхронизировать"))
                    }
                }
            }
        }

        form id="boosty-settings-form" method="post" action="/admin/boosty/settings" {
            div style="display: flex; flex-wrap: wrap; gap: 18px; align-items: center; margin: 14px 0 16px; padding: 10px 14px; background: var(--paper-2); border: 1px solid var(--rule); border-radius: 4px;" {
                label style="display: flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 12px; color: var(--ink);" {
                    input id="boosty_enabled" type="checkbox" name="enabled" checked[settings.enabled];
                    (tr(lang, "Enable subscription sync", "Синхронизировать подписки"))
                }
                label style="display: flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 12px; color: var(--ink);" {
                    input type="checkbox" name="auto_disable_lapsed" checked[settings.auto_disable_lapsed];
                    (tr(lang, "Disable access automatically when a subscription expires", "Автоматически отключать доступ, если подписка истекла"))
                }
                label style="display: flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: 12px; color: var(--ink);" {
                    input type="checkbox" name="auto_create_users" checked[settings.auto_create_users];
                    (tr(lang, "Create accounts for new paid subscribers", "Создавать учётные записи для новых платных подписчиков"))
                }
                button type="submit" class="ed-abtn ed-abtn--secondary ed-abtn--sm" style="margin-left: auto;" {
                    (icon("save")) (crate::i18n::t(lang, crate::i18n::K::BtnSave))
                }
            }

            details.ed-spoiler style="margin-top: 14px; border: 1px solid var(--rule); border-radius: 4px; padding: 12px 16px; background: var(--paper-2);" {
                summary style="cursor: pointer; font-family: var(--mono); font-size: 12px; color: var(--mute); font-weight: 600; user-select: none;" {
                    (tr(lang, "⚙️ Fallback: Manual settings & technical parameters", "⚙️ Резервный способ — ручная настройка и параметры"))
                }
                div style="margin-top: 14px;" {
                    div style="display: flex; flex-wrap: wrap; gap: 24px; margin: 0 0 12px; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                        span { (tr(lang, "access first ", "сначала access ")) span style="color: var(--ink);" { (boosty_mask_secret(settings.access_token.as_deref())) } }
                        span { (tr(lang, "refresh renewal ", "обновление через refresh ")) span style="color: var(--ink);" { (boosty_mask_secret(settings.refresh_token.as_deref())) } }
                        span { (tr(lang, "device · with refresh ", "device · для refresh ")) span style="color: var(--ink);" { (boosty_mask_secret(settings.device_id.as_deref())) } }
                    }
                    p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 12px;" {
                        (tr(
                            lang,
                            "A non-empty access token is used first. A non-empty refresh token + device id pair is used when no access token is set, or to retry after an authentication failure.",
                            "Сначала используется непустой access token. Непустая пара refresh token + device id используется, когда access token не задан, или для повторной попытки после ошибки авторизации.",
                        ))
                    }
                    div style="display: grid; grid-template-columns: 200px 1fr; gap: 10px 14px; align-items: center; max-width: 720px;" {
                        label for="boosty_blog_url" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "blog url / slug", "адрес или имя блога"))
                        }
                        input id="boosty_blog_url" type="text" name="blog_url"
                              value=(settings.blog_url.as_deref().unwrap_or(""))
                              placeholder="boosty.to/yourblog";

                        label for="boosty_access" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "access token · used first", "access token · используется первым"))
                        }
                        input id="boosty_access" type="password" name="access_token" autocomplete="off"
                              placeholder=(tr(lang, "blank = keep existing", "пусто = оставить как есть"));

                        label for="boosty_refresh" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "refresh token · renewal", "refresh token · обновление"))
                        }
                        input id="boosty_refresh" type="password" name="refresh_token" autocomplete="off"
                              placeholder=(tr(lang, "blank = keep existing", "пусто = оставить как есть"));

                        label for="boosty_device" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "device id · with refresh", "device id · для refresh"))
                        }
                        input id="boosty_device" type="password" name="device_id" autocomplete="off"
                              placeholder=(tr(lang, "blank = keep existing", "пусто = оставить как есть"));

                        label for="boosty_interval" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "poll interval (s)", "интервал опроса (с)"))
                        }
                        input id="boosty_interval" type="number" name="poll_interval_secs" min="60"
                              title=(interval_hint) aria-describedby="boosty-interval-hint"
                              value=(interval_secs);

                        label for="boosty_grace_days" style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                            (tr(lang, "disable grace (days)", "отсрочка отключения (дни)"))
                        }
                        input id="boosty_grace_days" type="number" name="grace_days" min="0" max="365"
                              title=(tr(lang, "Automatic disable waits this many days after Boosty off_time or the first observed lapse.", "Через сколько дней после окончания подписки автоматически отключать доступ."))
                              value=(settings.grace_days);
                    }
                    p.ed-form-hint id="boosty-interval-hint" { (interval_hint) }
                    div style="margin-top: 14px;" {
                        button type="submit" class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                            (icon("save")) (crate::i18n::t(lang, crate::i18n::K::BtnSave))
                        }
                    }
                }
            }
        }
    };

    Ok(render_page(&state, "boosty", &theme, &accent, lang, body)
        .await
        .into_response())
}

fn roster_link_form(roster: Option<&Roster>, users: &[&str], lang: crate::i18n::Locale) -> Markup {
    let Some(roster) = roster else {
        return html! {
            p { (tr(lang, "Refresh the subscriber list in the author dashboard to link a VPN account.", "Обновите список подписчиков в панели автора, чтобы привязать VPN-аккаунт.")) }
        };
    };
    if roster.active_subscribers().is_empty() || users.is_empty() {
        return html! {
            p { (tr(lang, "Linking requires an active paid subscriber and an unlinked VPN account.", "Для привязки нужны активный платный подписчик и свободный VPN-аккаунт.")) }
        };
    }
    html! {
        form.ed-boosty-link method="post" action="/admin/boosty/link" {
            input type="hidden" name="boosty_blog" value=(roster.blog);
            label {
                (tr(lang, "Boosty subscriber", "Подписчик Boosty"))
                select name="subscriber_id" required {
                    option value="" {}
                    @for (id, subscriber) in roster.active_subscribers() {
                        option value=(id) {
                            @if let Some(name) = &subscriber.name { (name) " · " }
                            "#" (id)
                            @if let Some(tier) = roster.levels.get(&subscriber.level) { " · " (tier) }
                        }
                    }
                }
            }
            label {
                (tr(lang, "VPN account", "VPN-аккаунт"))
                select name="user" required {
                    option value="" {}
                    @for id in users { option value=(id) { (id) } }
                }
            }
            button.ed-abtn type="submit" { (tr(lang, "Link account", "Привязать аккаунт")) }
        }
    }
}

pub(crate) async fn boosty_settings_save(
    headers: HeaderMap,
    State(state): State<AppState>,
    body: String,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let quick_connect = form_field(&body, "quick_sync_now").is_some();
    if quick_connect
        && ["blog_url", "access_token", "refresh_token", "device_id"]
            .iter()
            .any(|field| form_field(&body, field).is_none_or(|value| value.trim().is_empty()))
    {
        return bad_request(tr(
            lang,
            "Quick Connect requires a blog, access token, refresh token and device ID from the same Boosty session. Open your Boosty blog and use Connect Boosty again.",
            "Для быстрого подключения нужны данные из одной сессии Boosty. Откройте свой блог и снова запустите закладку «Подключить Boosty».",
        ));
    }
    let mut s = match state.inv.get_boosty_settings().await {
        Ok(s) => s,
        Err(_) => return boosty_inventory_error("settings read"),
    };

    if let Some(b) = form_field(&body, "blog_url") {
        let b = b.trim();
        s.blog_url = if b.is_empty() {
            None
        } else {
            Some(b.to_string())
        };
    }
    if let Some(t) = form_field(&body, "access_token")
        && !t.trim().is_empty()
    {
        s.access_token = Some(t.trim().to_string());
    }
    s.refresh_token = None;
    if let Some(t) = form_field(&body, "refresh_token")
        && !t.trim().is_empty()
    {
        s.refresh_token = Some(t.trim().to_string());
    }
    if let Some(d) = form_field(&body, "device_id")
        && !d.trim().is_empty()
    {
        s.device_id = Some(d.trim().to_string());
    }
    if let Some(i) = form_field(&body, "poll_interval_secs").and_then(|v| v.parse::<u64>().ok())
        && i > 0
    {
        s.poll_interval_secs = i.max(60);
    }
    if let Some(days) = form_field(&body, "grace_days").and_then(|v| v.parse::<u16>().ok()) {
        s.grace_days = days.min(365);
    }
    s.enabled = form_field(&body, "enabled").is_some();
    s.auto_disable_lapsed = form_field(&body, "auto_disable_lapsed").is_some();
    s.auto_create_users = form_field(&body, "auto_create_users").is_some();

    if quick_connect && (!s.enabled || !boosty_configured(&s)) {
        return bad_request(tr(
            lang,
            "Enable subscription sync and reconnect the Boosty account to use Quick Connect.",
            "Включите синхронизацию подписок и заново подключите аккаунт Boosty.",
        ));
    }
    if state.inv.set_boosty_settings(&s).await.is_err() {
        return boosty_inventory_error("settings save");
    }

    if quick_connect
        && let Err(resp) =
            run_boosty_sync_and_deploy(&state, s.auto_disable_lapsed, "boosty.quick_connect", lang)
                .await
    {
        return resp;
    }

    sync_redirect(&state)
}

async fn run_boosty_sync_and_deploy(
    state: &AppState,
    auto_disable_lapsed: bool,
    source_tag: &'static str,
    lang: Locale,
) -> Result<(), Response> {
    use vpnctl_boosty_bridge::ApplyMode;
    let mode = if auto_disable_lapsed {
        ApplyMode::Full
    } else {
        ApplyMode::EnableOnly
    };
    let inv = state.inv.clone();
    await_boosty_sync_and_deploy(state, source_tag, lang, async move {
        vpnctl_boosty_bridge::sync_from_inventory(&inv, mode).await
    })
    .await
}

async fn await_boosty_sync_and_deploy(
    state: &AppState,
    source_tag: &'static str,
    lang: Locale,
    sync: impl std::future::Future<
        Output = Result<vpnctl_boosty_bridge::SyncReport, vpnctl_boosty_bridge::BridgeError>,
    > + Send
    + 'static,
) -> Result<(), Response> {
    let state = state.clone();
    // Keep sync, report handling and deploy queuing alive after the request is cancelled.
    let task = tokio::spawn(async move {
        match sync.await {
            Ok(report) => {
                crate::boosty_sync_poller::note_sync_report(&state.inv, &report).await;
                tracing::info!(
                    target = "vpnctld::boosty",
                    enabled = report.enabled.len(),
                    disabled = report.disabled.len(),
                    provisioned = report.provisioned.len(),
                    errors = report.errors.len(),
                    "{source_tag} boosty sync"
                );
                let flipped: Vec<String> = report
                    .enabled
                    .iter()
                    .chain(report.disabled.iter())
                    .chain(report.provisioned.iter())
                    .cloned()
                    .collect();
                queue_boosty_deploy(&state, flipped, source_tag);
                Ok(())
            }
            Err(e) => {
                let auth = e.is_auth_failure();
                tracing::warn!(target = "vpnctld::boosty", auth, "{source_tag} sync failed");
                Err(sync_failed(lang, auth))
            }
        }
    });
    match task.await {
        Ok(result) => result,
        Err(_) => {
            tracing::warn!(target = "vpnctld::boosty", "{source_tag} sync task failed");
            Err(sync_failed(lang, false))
        }
    }
}

fn queue_boosty_deploy(state: &AppState, flipped: Vec<String>, source_tag: &'static str) {
    if flipped.is_empty() {
        return;
    }
    let inv = state.inv.clone();
    let registry = std::sync::Arc::clone(&state.registry);
    let key = crate::app::deploy_key_path();
    tokio::spawn(async move {
        crate::boosty_sync_poller::deploy_flipped_users(
            &inv, &registry, &key, &flipped, source_tag,
        )
        .await;
    });
}

fn sync_failed(lang: Locale, auth: bool) -> Response {
    error_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        if auth {
            tr(
                lang,
                "Boosty rejected the connection. Reconnect your account on the sync page and try again.",
                "Не удалось войти в Boosty. Подключите аккаунт заново на странице синхронизации и повторите попытку.",
            )
        } else {
            tr(
                lang,
                "Boosty sync could not finish. Reload the sync page and try again.",
                "Не удалось завершить синхронизацию с Boosty. Обновите страницу синхронизации и повторите попытку.",
            )
        },
    )
}

pub(crate) async fn boosty_sync_now(headers: HeaderMap, State(state): State<AppState>) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let settings = match state.inv.get_boosty_settings().await {
        Ok(s) => s,
        Err(_) => return boosty_inventory_error("settings read"),
    };
    if !settings.enabled {
        return bad_request(tr(
            lang,
            "Boosty sync is disabled. Enable it in the sync settings first.",
            "Синхронизация с Boosty выключена. Включите её в настройках.",
        ));
    }
    if !boosty_configured(&settings) {
        return bad_request(tr(
            lang,
            "Connect the Boosty account in the sync settings before syncing.",
            "Перед синхронизацией подключите аккаунт Boosty в настройках.",
        ));
    }
    if let Err(resp) = run_boosty_sync_and_deploy(
        &state,
        settings.auto_disable_lapsed,
        "boosty.sync_now",
        lang,
    )
    .await
    {
        return resp;
    }
    sync_redirect(&state)
}

pub(crate) async fn boosty_link(
    headers: HeaderMap,
    State(state): State<AppState>,
    body: String,
) -> Response {
    change_boosty_link(&state, Locale::from_request(&headers), None, &body).await
}

pub(crate) async fn boosty_unlink(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(user): Path<String>,
    body: String,
) -> Response {
    change_boosty_link(&state, Locale::from_request(&headers), Some(user), &body).await
}

async fn change_boosty_link(
    state: &AppState,
    lang: Locale,
    unlink_user: Option<String>,
    body: &str,
) -> Response {
    let invalid = || {
        bad_request(tr(
            lang,
            "Invalid Boosty link form. Reload the sync page and check the VPN account and subscriber.",
            "Неверные данные привязки Boosty. Обновите страницу синхронизации и проверьте учётную запись VPN и подписчика.",
        ))
    };
    // The route determines the operation. Reject ambiguous or repeated fields
    // instead of using the first occurrence of a subscriber or account.
    let unlink = unlink_user.is_some();
    let mut user = unlink_user;
    let mut subscriber = None;
    let mut blog = None;
    for (key, value) in url::form_urlencoded::parse(body.as_bytes()) {
        if value.trim().is_empty() {
            return invalid();
        }
        match key.as_ref() {
            "user" if user.is_none() => user = Some(value.into_owned()),
            "subscriber_id" if subscriber.is_none() => {
                let Ok(id) = value.parse::<i64>() else {
                    return invalid();
                };
                subscriber = Some(id);
            }
            "boosty_blog" if !unlink && blog.is_none() => blog = Some(value.into_owned()),
            _ => return invalid(),
        }
    }
    // Old links can contain nonpositive IDs. Only an exact removal may use one.
    let (Some(user), Some(id)) = (user, subscriber.filter(|id| unlink || *id > 0)) else {
        return invalid();
    };
    if let Some(blog) = blog {
        let Ok(roster) = Roster::fetch(&state.boosty_roster_url).await else {
            return error_resp(
                StatusCode::SERVICE_UNAVAILABLE,
                tr(
                    lang,
                    "Could not verify Boosty subscribers. Refresh the subscriber list in the author dashboard and try again.",
                    "Не удалось проверить подписчиков Boosty. Обновите список в панели автора и повторите попытку.",
                ),
            );
        };
        if blog != roster.blog || !roster.active_subscribers().contains_key(&id) {
            return bad_request(tr(
                lang,
                "Reload the sync page and select a current paid subscriber of this Boosty blog.",
                "Обновите страницу синхронизации и выберите действующего платного подписчика этого блога Boosty.",
            ));
        }
    }
    let (expected, desired) = if unlink {
        (Some(id), None)
    } else {
        (None, Some(id))
    };
    match state
        .inv
        .set_boosty_admin_link(&vpnctl_core::UserId(user), expected, desired)
        .await
    {
        Ok(true) => sync_redirect(state),
        Ok(false) if id <= 0 => invalid(),
        Ok(false) => error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "The VPN account or its Boosty link has changed. Reload the sync page and check the current link.",
                "Учётная запись VPN или её привязка к Boosty изменилась. Обновите страницу синхронизации и проверьте текущую привязку.",
            ),
        ),
        Err(_) => boosty_inventory_error("link update"),
    }
}

pub(crate) async fn boosty_disable(
    headers: HeaderMap,
    State(state): State<AppState>,
    Path(user): Path<String>,
    body: String,
) -> Response {
    let (_, _, lang) = theme_accent_lang(&headers);
    let stale = || {
        error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "This Boosty decision is no longer current. Reload the sync page and check the subscription before trying again.",
                "Это решение Boosty уже не актуально. Обновите страницу синхронизации и проверьте подписку.",
            ),
        )
    };
    let Some(snapshot) = form_field(&body, "snapshot").filter(|snapshot| snapshot.len() == 64)
    else {
        return stale();
    };
    let saved = match state.inv.boosty_last_report().await {
        Ok(Some((raw, synced_at))) => SavedReport::parse(raw, synced_at),
        Ok(None) => None,
        Err(_) => return boosty_inventory_error("report read"),
    };
    let Some(saved) = saved.filter(|saved| {
        saved.snapshot_for(&user) == snapshot && saved.data.lapsed_pending.contains(&user)
    }) else {
        return stale();
    };
    let Some(&(subscriber, since)) = saved.data.lapse_decisions.get(&user) else {
        return stale();
    };
    let uid = vpnctl_core::UserId(user.clone());
    let inv = state.inv.clone();
    let redirect = sync_redirect(&state);
    match await_lapse_confirmation(
        async move {
            inv.confirm_boosty_lapse(&uid, subscriber, since, &saved.raw, &saved.synced_at)
                .await
        },
        move || queue_boosty_deploy(&state, vec![user], "boosty.disable"),
    )
    .await
    {
        Ok(true) => redirect,
        Ok(false) => stale(),
        Err(_) => boosty_inventory_error("lapse confirmation"),
    }
}

async fn await_lapse_confirmation(
    confirm: impl std::future::Future<Output = Result<bool, vpnctl_inventory::SqliteInventoryError>>
    + Send
    + 'static,
    queue_deploy: impl FnOnce() + Send + 'static,
) -> anyhow::Result<bool> {
    // The client can disconnect while SQLite is committing. Keep the write
    // and its deployment decision together even if the request goes away.
    tokio::spawn(async move {
        let changed = confirm.await?;
        if changed {
            queue_deploy();
        }
        Ok(changed)
    })
    .await?
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::time::Duration;
    use vpnctl_core::{KernelId, Registry, Server, ServerId, User, UserId};
    use vpnctl_inventory::SqliteInventory;

    #[test]
    fn bookmarklet_origin_preserves_valid_authorities() {
        for host in [
            "vpnctld",
            "vpn.example.test:8443",
            "192.0.2.1:8080",
            "[2001:db8::1]",
            "[2001:db8::1]:8080",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(axum::http::header::HOST, host.parse().unwrap());
            assert_eq!(
                boosty_admin_origin(&headers, None),
                format!("http://{host}")
            );
            assert_eq!(
                boosty_admin_origin(&headers, Some("https")),
                format!("https://{host}")
            );
        }
    }

    #[test]
    fn bookmarklet_origin_rejects_invalid_authority_as_a_whole() {
        for host in [
            "",
            "evil.example/path",
            "evil.example?query",
            "evil.example#fragment",
            "user@evil.example",
            "evil.example\\path",
            "evil.example:65536",
            "2001:db8::1",
            "[2001:::1]:8080",
            "evil.example%2fpath",
            "evil.example bad",
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(axum::http::header::HOST, host.parse().unwrap());
            assert_eq!(
                boosty_admin_origin(&headers, None),
                "http://vpnctld",
                "{host:?}"
            );
        }
        let mut headers = HeaderMap::new();
        headers.insert(axum::http::header::HOST, "a".repeat(260).parse().unwrap());
        assert_eq!(boosty_admin_origin(&headers, None), "http://vpnctld");
        assert_eq!(
            boosty_admin_origin(&HeaderMap::new(), None),
            "http://vpnctld"
        );
    }

    #[test]
    fn bookmarklet_scheme_requires_an_exact_trusted_https_header() {
        let peer = "192.0.2.10".parse().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            axum::http::header::HOST,
            "[2001:db8::1]:8080".parse().unwrap(),
        );
        for value in ["https", "http", "https,http", "javascript:alert(1)"] {
            headers.insert("x-forwarded-proto", value.parse().unwrap());
            for trusted in [&[peer][..], &[][..]] {
                let proto = crate::real_ip::resolve_trusted_header_with(
                    &headers,
                    peer,
                    "x-forwarded-proto",
                    trusted,
                );
                let expected = if !trusted.is_empty() && value == "https" {
                    "https://[2001:db8::1]:8080"
                } else {
                    "http://[2001:db8::1]:8080"
                };
                assert_eq!(boosty_admin_origin(&headers, proto.as_deref()), expected);
            }
        }
    }

    #[tokio::test]
    async fn settings_save_failure_keeps_inventory_text_out_of_logs_and_response() {
        use tracing::instrument::WithSubscriber;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("inv.db");
        let inv = SqliteInventory::open(&path).await.unwrap();
        let pool = sqlx::SqlitePool::connect_with(
            sqlx::sqlite::SqliteConnectOptions::new().filename(&path),
        )
        .await
        .unwrap();
        sqlx::query(
            "CREATE TRIGGER reject_settings BEFORE UPDATE ON boosty_settings
             BEGIN SELECT RAISE(ABORT, 'SETTINGS_SENTINEL'); END",
        )
        .execute(&pool)
        .await
        .unwrap();
        let (state, writer) =
            crate::app::make_app_state_for_tests(inv.clone(), Arc::new(Registry::new()));
        let log = dir.path().join("settings.log");
        let subscriber = tracing_subscriber::fmt()
            .with_ansi(false)
            .without_time()
            .with_max_level(tracing::Level::ERROR)
            .with_writer(std::fs::File::create(&log).unwrap())
            .finish();
        let response = boosty_settings_save(HeaderMap::new(), State(state), "enabled=on".into())
            .with_subscriber(subscriber)
            .await;
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        assert!(
            !std::str::from_utf8(&body)
                .unwrap()
                .contains("SETTINGS_SENTINEL")
        );
        let log = std::fs::read_to_string(log).unwrap();
        assert!(log.contains("Boosty settings save failed"));
        assert!(!log.contains("SETTINGS_SENTINEL"));
        assert!(!inv.get_boosty_settings().await.unwrap().enabled);
        writer.abort();
    }

    #[tokio::test]
    async fn partial_manual_and_quick_sync_leave_failure_alert_open() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        inv.insert_alert_if_no_unacked(
            crate::boosty_sync_poller::SYNC_FAILED_ALERT_KIND,
            None,
            "warning",
            "test sync failure",
            None,
        )
        .await
        .unwrap();
        let (state, writer) =
            crate::app::make_app_state_for_tests(inv.clone(), Arc::new(Registry::new()));
        for trigger in ["boosty.sync_now", "boosty.quick_connect"] {
            await_boosty_sync_and_deploy(&state, trigger, Locale::En, async {
                Ok(SyncReport {
                    errors: vec!["fixture provider error".into()],
                    ..Default::default()
                })
            })
            .await
            .unwrap();
            assert_eq!(inv.unacked_alert_count().await.unwrap(), 1);
        }
        let response = await_boosty_sync_and_deploy(&state, "boosty.sync_now", Locale::En, async {
            Err(vpnctl_boosty_bridge::BridgeError::Config(
                "fixture private provider response".into(),
            ))
        })
        .await
        .unwrap_err();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let body = std::str::from_utf8(&body).unwrap();
        assert!(body.contains("Boosty sync could not finish."));
        assert!(!body.contains("fixture private provider response"));
        assert_eq!(inv.unacked_alert_count().await.unwrap(), 1);
        writer.abort();
    }

    #[tokio::test]
    async fn cancelled_lapse_confirmation_still_queues_deploy_after_commit() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let uid = UserId("lapse-cancel".into());
        inv.add_user(&User {
            id: uid.clone(),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        })
        .await
        .unwrap();
        inv.link_boosty_subscriber(&uid, 100).await.unwrap();
        inv.observe_boosty_lapse_for(&uid, 100, Some(123))
            .await
            .unwrap();
        inv.set_boosty_last_report(
            r#"{"lapsed_pending":["lapse-cancel"],"lapse_decisions":{"lapse-cancel":[100,123]}}"#,
        )
        .await
        .unwrap();
        let (report, synced_at) = inv.boosty_last_report().await.unwrap().unwrap();
        let (committed, commit_done) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let (deploy, queued) = tokio::sync::oneshot::channel();
        let request = tokio::spawn(await_lapse_confirmation(
            async move {
                let changed = inv
                    .confirm_boosty_lapse(&uid, 100, 123, &report, &synced_at)
                    .await?;
                committed.send(changed).unwrap();
                released.await.unwrap();
                Ok(changed)
            },
            move || deploy.send(()).unwrap(),
        ));
        assert!(
            tokio::time::timeout(Duration::from_secs(5), commit_done)
                .await
                .unwrap()
                .unwrap()
        );
        // No sleep or scheduler race: the write has committed, and the
        // confirmation future cannot return until the request is gone.
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(5), queued)
            .await
            .unwrap()
            .expect("deployment must still be queued");
    }

    #[tokio::test]
    async fn stale_and_failed_lapse_confirmations_never_queue_deploy() {
        for result in [
            Ok(false),
            Err(vpnctl_inventory::SqliteInventoryError::Invalid(
                "fixture".into(),
            )),
        ] {
            let failed = result.is_err();
            let (deploy, queued) = tokio::sync::oneshot::channel();
            let outcome =
                await_lapse_confirmation(async move { result }, move || deploy.send(()).unwrap())
                    .await;
            if failed {
                assert!(outcome.is_err());
            } else {
                assert!(!outcome.unwrap());
            }
            assert!(queued.await.is_err());
        }
    }

    #[tokio::test]
    async fn manual_sync_cancellation_still_queues_redeploy() {
        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let uid = UserId("boosty-cancel".into());
        let sid = ServerId("boosty-manual-cancel".into());
        inv.add_user(&User {
            id: uid.clone(),
            uuid: "00000000-0000-0000-0000-000000000001".into(),
            tuic_password: None,
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: true,
        })
        .await
        .unwrap();
        inv.link_boosty_subscriber(&uid, 100).await.unwrap();
        inv.add_server(&Server {
            id: sid.clone(),
            address: "192.0.2.1".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
        inv.grant(&uid, &sid).await.unwrap();
        inv.insert_alert_if_no_unacked(
            crate::boosty_sync_poller::SYNC_FAILED_ALERT_KIND,
            None,
            "warning",
            "test sync failure",
            None,
        )
        .await
        .unwrap();
        // An empty registry makes redeploy fail validation before any SSH attempt.
        let (state, writer) =
            crate::app::make_app_state_for_tests(inv.clone(), Arc::new(Registry::new()));
        let (flipped, flip_done) = tokio::sync::oneshot::channel();
        let (release, released) = tokio::sync::oneshot::channel();
        let sync_inv = inv.clone();
        let sync_uid = uid.clone();
        let request = tokio::spawn(async move {
            await_boosty_sync_and_deploy(&state, "boosty.sync_now", Locale::En, async move {
                assert!(
                    sync_inv
                        .apply_boosty_subscription_state(&sync_uid, 100, None)
                        .await
                        .unwrap()
                );
                flipped.send(()).unwrap();
                released.await.unwrap();
                Ok(vpnctl_boosty_bridge::SyncReport {
                    enabled: vec![sync_uid.0],
                    ..Default::default()
                })
            })
            .await
        });
        tokio::time::timeout(Duration::from_secs(5), flip_done)
            .await
            .unwrap()
            .unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        release.send(()).unwrap();

        let row = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let Some(row) = inv
                    .recent_audit(20)
                    .await
                    .unwrap()
                    .into_iter()
                    .find(|row| row.action == "boosty.autodeploy")
                {
                    break row;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .expect("cancelled manual sync must still queue redeploy");
        let payload = row.payload.unwrap();
        assert_eq!(payload["trigger"], "boosty.sync_now");
        assert_eq!(payload["users"], serde_json::json!([uid.0]));
        assert_eq!(payload["servers"], serde_json::json!([sid.0]));
        assert_eq!(inv.unacked_alert_count().await.unwrap(), 0);
        writer.abort();
    }
}
