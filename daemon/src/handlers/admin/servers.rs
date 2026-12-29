use crate::handlers::admin::icons::{icon, status};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::helpers::{
    internal_error, kernel_versions_inline, operator_server_identity, render_page, server_names,
    ssh_endpoint, theme_accent_lang,
};
use super::server_actions::maintenance;
use crate::AppState;
use crate::http_util::path_segment_encode;

pub(crate) fn configured_hoster(hoster: &str) -> Option<&str> {
    let trimmed = hoster.trim();
    (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("generic")).then_some(trimmed)
}

pub(crate) fn fp_short(fp: &str) -> String {
    if let Some(hash) = fp.strip_prefix("SHA256:") {
        let chars: Vec<char> = hash.chars().collect();
        if chars.len() > 10 {
            let head: String = chars.iter().take(4).collect();
            let tail: String = chars[chars.len() - 4..].iter().collect();
            return format!("SHA256:{head}…{tail}");
        }
    }
    fp.to_string()
}

fn server_row(
    idx: usize,
    s: &vpnctl_core::Server,
    user_count: i64,
    hidden_matrix: &std::collections::HashMap<
        (vpnctl_core::ServerId, vpnctl_core::ProtocolId),
        bool,
    >,
    observations: (
        Option<&vpnctl_inventory::NodeHealthRow>,
        Option<&super::path_availability::Availability>,
        Option<&vpnctl_inventory::SshAccessStatus>,
        bool,
    ),
    identity: (Option<&str>, Markup),
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let (health, path, ssh_access, paused) = observations;
    let (name, badges) = identity;
    let mut visible_protos: Vec<&str> = Vec::with_capacity(s.enabled_protocols.len());
    let mut hidden_protos: Vec<&str> = Vec::new();
    for p in &s.enabled_protocols {
        if hidden_matrix
            .get(&(s.id.clone(), p.clone()))
            .copied()
            .unwrap_or(false)
        {
            hidden_protos.push(p.0.as_str());
        } else {
            visible_protos.push(p.0.as_str());
        }
    }
    let visible_str = if visible_protos.is_empty() {
        "—".to_string()
    } else {
        visible_protos.join(" · ")
    };
    let fp_full = s
        .trusted_host_fingerprint
        .as_deref()
        .unwrap_or_else(|| tr(lang, "(unverified)", "(не подтверждён)"));
    let mut health_warnings = Vec::new();
    if let Some(h) = health.filter(|_| !paused) {
        if h.sing_box_active == Some(false) {
            health_warnings.push(tr(lang, "sing-box down", "sing-box не работает").to_string());
        }
        if h.fail2ban_active == Some(false) {
            health_warnings.push(tr(lang, "fail2ban down", "fail2ban не работает").to_string());
        }
        if let Some(pct) = h
            .mem_available_mib
            .zip(h.mem_total_mib)
            .filter(|(_, total)| *total > 0)
            .map(|(available, total)| 100u64.saturating_sub(available * 100 / total))
            .filter(|pct| *pct > 70)
        {
            health_warnings.push(format!("{} {pct}%", tr(lang, "memory", "память")));
        }
        if let Some(pct) = h
            .disk_used_mib
            .zip(h.disk_total_mib)
            .filter(|(_, total)| *total > 0)
            .map(|(used, total)| (used * 100 / total).min(100))
            .filter(|pct| *pct > 70)
        {
            health_warnings.push(format!("{} {pct}%", tr(lang, "disk", "диск")));
        }
    }
    let has_health_warning = !health_warnings.is_empty();
    let detail_href = format!("/admin/servers/{}", path_segment_encode(&s.id.0));
    html! {
        tr class=(if has_health_warning { "on-warn" } else { "" }) {
            td.ed-grid__mut { (format!("{:02}", idx + 1)) }
            td {
                a.ed-grid__id href=(detail_href) { (operator_server_identity(&s.id, name, &s.address, &s.hoster, lang)) }
                @if has_health_warning {
                    " " span.ed-grid__flag title=(health_warnings.join(" · ")) { (status("triangle-alert", lang, "Health warning", "Предупреждение здоровья")) }
                }
                (badges)
            }
            td {
                span.ed-grid__mut { (s.ssh_user) "@" }
                (ssh_endpoint(s))
            }
            @if paused {
                td.ed-grid__mut colspan="2" { (maintenance::paused_label(lang)) }
            } @else {
                td { (super::path_availability::status_badge(path, lang)) }
                td.ed-grid__sm { (super::ssh_access::inline_status(s, ssh_access, lang)) }
            }
            td.num { b { (user_count) } " " (tr(lang, "users", "польз.")) }
            td.ed-grid__sm {
                (visible_str)
                @if !hidden_protos.is_empty() {
                    " "
                    span.ed-grid__flag
                        title=(match lang {
                            _ if paused => hidden_protos.join(", "),
                            crate::i18n::Locale::En => format!(
                                "{} hidden from subscription (still listening on the node): {}",
                                hidden_protos.len(),
                                hidden_protos.join(", "),
                            ),
                            crate::i18n::Locale::Ru => format!(
                                "{} скрыто из подписки (нода продолжает слушать): {}",
                                hidden_protos.len(),
                                hidden_protos.join(", "),
                            ),
                        }) {
                        "+" (hidden_protos.len()) " " (tr(lang, "hidden", "скрыт"))
                    }
                }
            }
            td.ed-grid__mut.ed-grid__sm title=(fp_full) { (fp_short(fp_full)) }
            td.num { (format!("{:.2}", s.usage_coefficient)) }
            td.num { a.ed-grid__open href=(detail_href) { (tr(lang, "open", "открыть")) (icon("arrow-right")) } }
        }
    }
}

pub(crate) async fn servers(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Result<Markup, Response> {
    let (theme, accent, lang) = theme_accent_lang(&headers);

    let (server_list, user_counts, hidden_matrix, latest_health, paused, fleet) = tokio::try_join!(
        state.inv.list_servers(),
        state.inv.users_count_per_server(),
        state.inv.list_all_server_protocols_with_hidden(),
        state.inv.latest_node_health_fleet(),
        state.inv.paused_server_ids(),
        state.inv.list_scheduled_fleet_servers(),
    )
    .map_err(|e| internal_error(anyhow::Error::new(e)))?;

    let names = server_names(&state.inv, &server_list).await?;
    let topology = super::topology::Topology::load(&state.inv, &server_list).await?;

    let mut paths = std::collections::HashMap::new();
    let mut ssh_access = std::collections::HashMap::new();
    let now = chrono::Utc::now();
    for server in &server_list {
        if paused.contains(&server.id) {
            continue;
        }
        if let Ok(status) = state
            .inv
            .ssh_access_for_server(&server.id, now, crate::ssh_access::max_age_secs())
            .await
        {
            ssh_access.insert(server.id.clone(), status);
        }
        let path = super::path_availability::load(&state, server, now).await;
        paths.insert(server.id.clone(), path);
    }
    let body = html! {
        div.ed-art-eyebrow { (crate::i18n::t(lang, crate::i18n::K::PageServers)) }

        div.ed-tabs style="margin-bottom: 18px;" {
            a.ed-tab.ed-tab--on href="/admin/servers" {
                (crate::i18n::tr(lang, "All servers", "Все серверы"))
            }
            a.ed-tab href="/admin/servers/billing" {
                (crate::i18n::tr(lang, "Billing & Rental", "Оплата и аренда"))
            }
            a.ed-tab href="/admin/monitoring/security" {
                (super::server_security::label(lang))
            }
        }

        div.ed-headrow {
            h1.ed-sumbar__h {
                (server_list.len()) " "
                em { (crate::i18n::noun_for(lang, server_list.len() as u64, "server", "servers", "сервер", "сервера", "серверов")) }
                (crate::i18n::tr(lang, " in inventory", " в инвентаре"))
            }
            span.ed-tip
                title=(crate::i18n::tr(
                    lang,
                    "Use the wizard to connect a server, install the VPN service and check that it runs.",
                    "Мастер подключит сервер, установит VPN и проверит работу сервиса.",
                )) { (icon("info")) }
            @if !fleet.is_empty() {
                div.ed-headrow__actions {
                    button type="button"
                           data-sse-url="/admin/servers/update-kernels-all/sse"
                           data-log="update-kernels-log"
                           data-busy-label=(crate::i18n::tr(lang, "Updating all kernels…", "Обновление всех ядер…"))
                           data-retry-label=(crate::i18n::tr(lang, "Retry kernel updates", "Повторить обновление ядер"))
                           title=(crate::i18n::tr(
                               lang,
                               "Updates VPN software and restarts services on VPN servers, skipping paused servers. Existing configurations are kept. The log lists any servers that could not be updated.",
                               "Обновляет VPN-программы и перезапускает сервисы на VPN-серверах, пропуская серверы на паузе. Текущие настройки сохраняются. В журнале будут указаны серверы, которые не удалось обновить.",
                           ))
                           class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                        (icon("rotate-cw"))
                        span data-icon-label {
                            (crate::i18n::tr(lang, "update all kernels", "обновить все ядра"))
                            " (" (fleet.len()) ")"
                        }
                    }
                    button id="deploy-button" type="button"
                           data-sse-url="/admin/servers/deploy-all/sse"
                           data-busy-label=(crate::i18n::tr(lang, "Applying settings to all servers…", "Применение настроек на всех серверах…"))
                           data-retry-label=(crate::i18n::tr(lang, "Retry applying settings", "Повторить применение настроек"))
                           title=(crate::i18n::tr(
                               lang,
                               "Applies saved settings and user access on VPN servers, skipping paused servers. The log lists any servers that could not be updated.",
                               "Применяет сохранённые настройки и изменения доступа на VPN-серверах, пропуская серверы на паузе. В журнале будут указаны серверы, которые не удалось обновить.",
                           ))
                           class="ed-abtn ed-abtn--recovery ed-abtn--sm" {
                        (icon("upload"))
                        span data-icon-label {
                            (crate::i18n::tr(lang, "deploy all servers", "применить настройки на всех серверах"))
                            " (" (fleet.len()) ")"
                        }
                    }
                }
            }
        }

        @if !server_list.is_empty() {
            section id="fleet-kernel-versions" style="margin: 14px 0;" {
                div.ed-art-eyebrow { (crate::i18n::tr(lang, "Kernel versions", "Версии ядер")) }
                div style="display:grid;gap:5px;margin-top:6px;font-family:var(--mono);font-size:11px;" {
                    @for server in &server_list {
                        div style="display:flex;justify-content:space-between;gap:16px;border-bottom:1px dotted var(--rule);padding:3px 0;" {
                            a href=(format!("/admin/servers/{}", path_segment_encode(&server.id.0))) style="color:var(--ink);" {
                                (operator_server_identity(&server.id, names.configured(&server.id), &server.address, &server.hoster, lang))
                            }
                            @if paused.contains(&server.id) {
                                span.ed-grid__mut { (maintenance::paused_label(lang)) }
                            } @else {
                                (kernel_versions_inline(
                                    server,
                                    latest_health
                                        .get(&server.id)
                                        .and_then(|row| row.kernel_versions_json.as_deref()),
                                    None,
                                ))
                            }
                        }
                    }
                }
            }
        }

        div.ed-inbar style="align-items: center; flex-wrap: wrap; gap: 12px;" {
            div style="display: flex; flex-direction: column; gap: 3px; min-width: 0;" {
                span.ed-inbar__label { (crate::i18n::tr(lang, "add server", "добавить сервер")) }
                span.ed-grid__mut style="font-family: var(--serif); font-style: italic; font-size: 12px; line-height: 1.5;" {
                    (crate::i18n::tr(
                        lang,
                        "Already have a server? Enter its address. If the server already accepts a configured SSH key, leave the password blank. Otherwise use the SSH password or add the public key through your hosting provider’s console.",
                        "Уже есть сервер? Укажите его адрес. Если сервер принимает настроенный SSH-ключ, оставьте пароль пустым. Иначе введите SSH-пароль или добавьте публичный ключ через консоль хостера.",
                    ))
                }
            }
            a.ed-abtn.ed-abtn--primary href="/admin/servers/new" style="margin-left: auto;" {
                (icon("rocket")) (crate::i18n::tr(lang, "start wizard", "запустить мастер")) " " (icon("arrow-right"))
            }
            a.ed-abtn.ed-abtn--secondary href=(crate::provider_first_vps::web::ORDERS_PATH) {
                (crate::i18n::tr(lang, "Order a VPS", "Заказать VPS"))
            }
        }
        details style="margin: -2px 0 14px;" {
            summary style="cursor: pointer; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                (crate::i18n::tr(
                    lang,
                    "Already have a node? Register it without setup (advanced)",
                    "Зарегистрировать сервер без настройки",
                ))
            }
            form.ed-inbar method="post" action="/admin/servers/quick-add"
                 aria-describedby="quick-add-help"
                 style="margin-top: 8px; border-top: 1px dashed var(--rule); padding-top: 10px;" {
                span.ed-inbar__label { (crate::i18n::tr(lang, "register only", "только регистрация")) }
                input type="text" name="id" required="required"
                      aria-label=(crate::i18n::tr(lang, "Server ID", "ID сервера"))
                      placeholder=(crate::i18n::tr(lang, "e.g. fra-01", "напр. fra-01"))
                      pattern="(?!.*\\.\\.)[A-Za-z0-9](?:[A-Za-z0-9._\\-]{0,62}[A-Za-z0-9])?"
                      maxlength="64"
                      title=(crate::i18n::tr(
                          lang,
                          "1-64 chars: letters, digits, dot, underscore, hyphen; must start and end with alphanumeric; no consecutive dots",
                          "1-64 символа: буквы, цифры, точка, подчёркивание, дефис; начинается и заканчивается на букву/цифру; без двойных точек",
                      ))
                      style="max-width: 130px;";
                input type="text" name="address" required="required"
                      aria-label=(crate::i18n::tr(lang, "Server address", "Адрес сервера"))
                      placeholder=(crate::i18n::tr(lang, "ip or hostname", "ip или хост"))
                      title=(crate::i18n::tr(
                          lang,
                          "IPv4 / IPv6 / hostname of an already-bootstrapped node",
                          "IPv4 / IPv6 / хост уже развёрнутой ноды",
                      ))
                      style="max-width: 180px;";
                input type="number" name="ssh_port" value="22" min="1" max="65535"
                      aria-label=(crate::i18n::tr(lang, "SSH port", "Порт SSH"))
                      title=(crate::i18n::tr(
                          lang,
                          "SSH port — 22 (DO) or 2222 (Cloudzy)",
                          "SSH порт — 22 (DO) или 2222 (Cloudzy)",
                      ))
                      style="max-width: 58px;";
                button type="submit"
                       class="ed-abtn ed-abtn--secondary ed-abtn--sm"
                       aria-describedby="quick-add-help"
                       title=(crate::i18n::tr(
                           lang,
                           "Registers a server with sing-box and VLESS+REALITY as defaults. VLESS+REALITY is disabled if SSH uses TCP port 443.",
                           "Регистрирует сервер с sing-box и VLESS+REALITY по умолчанию. Если SSH использует TCP-порт 443, VLESS+REALITY будет выключен.",
                       )) {
                    (icon("plus")) (crate::i18n::tr(lang, "register", "зарегистрировать"))
                }
            }
            p.ed-form-hint id="quick-add-help" {
                (crate::i18n::tr(
                    lang,
                    "After registration, open the server’s Setup tab and install the SSH key. Verify the connection before granting users access.",
                    "После регистрации откройте вкладку «Настройка» сервера и установите SSH-ключ. Прежде чем выдавать доступ пользователям, проверьте подключение.",
                ))
            }
        }

        @if !fleet.is_empty() {
            pre id="deploy-log" hidden
                style="margin: 0 0 16px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 360px; overflow-y: auto; white-space: pre-wrap;" {}
            pre id="update-kernels-log" hidden
                style="margin: 0 0 16px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 360px; overflow-y: auto; white-space: pre-wrap;" {}
        }

        @if server_list.is_empty() {
            p style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 24px 0;" {
                (crate::i18n::tr(lang, "No servers yet. ", "Серверов ещё нет. "))
                a href="/admin/servers/new" {
                    (crate::i18n::tr(lang, "Start the setup wizard", "Подключить сервер через мастер"))
                }
                "."
            }
        } @else {
            div.ed-grid-wrap {
                table.ed-grid {
                    thead {
                        tr {
                            th style="width: 34px;" { "№" }
                            th { (crate::i18n::tr(lang, "server", "сервер")) }
                            th { (crate::i18n::tr(lang, "SSH endpoint", "Адрес SSH")) }
                            th { (crate::i18n::tr(lang, "Availability now", "Доступность сейчас")) }
                            th { (crate::i18n::tr(lang, "SSH access", "SSH-доступ")) }
                            th.num { (crate::i18n::tr(lang, "user access", "доступы")) }
                            th { (crate::i18n::tr(lang, "protocols", "протоколы")) }
                            th { (crate::i18n::tr(lang, "fingerprint", "отпечаток")) }
                            th.num { (crate::i18n::tr(lang, "usage ×", "коэф. ×")) }
                            th {}
                        }
                    }
                    tbody {
                        @for (idx, s) in server_list.iter().enumerate() {
                            (server_row(
                                idx,
                                s,
                                user_counts.get(&s.id).copied().unwrap_or(0),
                                &hidden_matrix,
                                (latest_health.get(&s.id), paths.get(&s.id), ssh_access.get(&s.id), paused.contains(&s.id)),
                                (names.configured(&s.id), topology.badges(&s.id, &names, lang)),
                                lang,
                            ))
                        }
                    }
                }
            }
        }
    };
    Ok(render_page(&state, "servers", &theme, &accent, lang, body).await)
}
