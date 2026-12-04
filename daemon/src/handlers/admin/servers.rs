use crate::handlers::admin::icons::{icon, status};
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::Response;
use maud::{Markup, html};

use super::helpers::{
    internal_error, kernel_versions_inline, render_page, server_identity, server_names,
    theme_accent_lang,
};
use crate::AppState;
use crate::http_util::path_segment_encode;

pub(crate) fn configured_hoster(hoster: &str) -> Option<&str> {
    let trimmed = hoster.trim();
    (!trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("generic")).then_some(trimmed)
}

pub(super) fn hoster_label(hoster: &str, lang: crate::i18n::Locale) -> &str {
    configured_hoster(hoster).unwrap_or_else(|| crate::i18n::tr(lang, "not set", "не указан"))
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
    ),
    identity: (Option<&str>, Markup),
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let (health, path, ssh_access) = observations;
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
    if let Some(h) = health {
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
                a.ed-grid__id href=(detail_href) { (server_identity(&s.id, name)) }
                @if has_health_warning {
                    " " span.ed-grid__flag title=(health_warnings.join(" · ")) { (status("triangle-alert", lang, "Health warning", "Предупреждение здоровья")) }
                }
                (badges)
            }
            td {
                span.ed-grid__mut { (s.ssh_user) "@" }
                (s.address) ":" (s.ssh_port)
            }
            td { (super::path_availability::status_badge(path, lang)) }
            td.ed-grid__sm { (super::ssh_access::inline_status(s, ssh_access, lang)) }
            td.ed-grid__mut { (hoster_label(&s.hoster, lang)) }
            td.num { b { (user_count) } " " (tr(lang, "users", "польз.")) }
            td.ed-grid__sm {
                (visible_str)
                @if !hidden_protos.is_empty() {
                    " "
                    span.ed-grid__flag
                        title=(match lang {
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

    let (server_list, user_counts, hidden_matrix, latest_health) = tokio::try_join!(
        state.inv.list_servers(),
        state.inv.users_count_per_server(),
        state.inv.list_all_server_protocols_with_hidden(),
        state.inv.latest_node_health_fleet(),
    )
    .map_err(|e| internal_error(anyhow::Error::new(e)))?;

    let names = server_names(&state.inv, &server_list).await?;
    let topology = super::topology::Topology::load(&state.inv, &server_list).await?;

    let mut paths = std::collections::HashMap::new();
    let mut ssh_access = std::collections::HashMap::new();
    let now = chrono::Utc::now();
    for server in &server_list {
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
                    "Read straight from the SQLite inventory. To add a server, use the wizard — it connects over SSH, creates secrets and deploys the config automatically.",
                    "Читаются напрямую из SQLite-инвентаря. Чтобы добавить сервер, запусти мастер — он подключится по SSH, создаст секреты и задеплоит конфиг.",
                )) { (icon("info")) }
            @if !server_list.is_empty() {
                div.ed-headrow__actions {
                    button type="button"
                           data-sse-url="/admin/servers/update-kernels-all/sse"
                           data-log="update-kernels-log"
                           data-busy-label=(crate::i18n::tr(lang, "updating all kernels… (watch the log)", "обновляю все ядра… (смотри лог)"))
                           data-retry-label=(crate::i18n::tr(lang, "retry update all", "повторить обновление всех"))
                           title=(crate::i18n::tr(
                               lang,
                               "Upgrade the kernel binaries on EVERY server (apt upgrade + service restart) without re-rendering any config. Run after a kernel release to roll the new binary across the fleet. The running config is left untouched, so this is safe even on a node whose inventory has drifted. Best-effort — a down node is reported, the rest still update.",
                               "Обновить бинарники ядер на ВСЕХ серверах (apt upgrade + рестарт сервиса) без перерендера конфига. Запусти после релиза ядра, чтобы раскатать новый бинарь по флоту. Рабочий конфиг не трогается, поэтому безопасно даже на ноде с дрейфом инвентаря. Best-effort — упавшая нода отмечается, остальные обновляются.",
                           ))
                           class="ed-abtn ed-abtn--secondary ed-abtn--sm" {
                        (icon("rotate-cw"))
                        span data-icon-label {
                            (crate::i18n::tr(lang, "update all kernels", "обновить все ядра"))
                            " (" (server_list.len()) ")"
                        }
                    }
                    button id="deploy-button" type="button"
                           data-sse-url="/admin/servers/deploy-all/sse"
                           data-busy-label=(crate::i18n::tr(lang, "deploying all… (watch the log)", "деплою все… (смотри лог)"))
                           data-retry-label=(crate::i18n::tr(lang, "retry deploy all", "повторить деплой всех"))
                           title=(crate::i18n::tr(
                               lang,
                               "Re-deploy EVERY server: pushes each node's sing-box config so newly-added users' UUIDs land on all of them. Run once after adding a user or granting servers. Best-effort — a down node is reported, the rest still deploy.",
                               "Передеплоить ВСЕ серверы: пушит конфиг sing-box на каждую ноду, чтобы UUID новых юзеров попали на все. Нажми один раз после добавления юзера или выдачи грантов. Best-effort — упавшая нода отмечается, остальные деплоятся.",
                           ))
                           class="ed-abtn ed-abtn--recovery ed-abtn--sm" {
                        (icon("upload"))
                        span data-icon-label {
                            (crate::i18n::tr(lang, "deploy all servers", "развернуть все серверы"))
                            " (" (server_list.len()) ")"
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
                            a href=(format!("/admin/servers/{}", path_segment_encode(&server.id.0))) style="color:var(--ink);" { (server_identity(&server.id, names.get(&server.id).map(String::as_str))) }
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

        div.ed-inbar style="align-items: center; flex-wrap: wrap; gap: 12px;" {
            div style="display: flex; flex-direction: column; gap: 3px; min-width: 0;" {
                span.ed-inbar__label { (crate::i18n::tr(lang, "add server", "добавить сервер")) }
                span.ed-grid__mut style="font-family: var(--serif); font-style: italic; font-size: 12px; line-height: 1.5;" {
                    (crate::i18n::tr(
                        lang,
                        "Enter the server's address and connect with an SSH key or password. The wizard installs the deploy key, hardens the node and deploys its config. If the deploy key already works, it skips key installation.",
                        "Укажи адрес сервера и подключись по SSH-ключу или паролю. Мастер установит ключ деплоя, подготовит ноду и развернёт конфигурацию. Если ключ уже работает, повторно устанавливать его не нужно.",
                    ))
                }
            }
            a.ed-abtn.ed-abtn--primary href="/admin/servers/new" style="margin-left: auto;" {
                (icon("rocket")) (crate::i18n::tr(lang, "start wizard", "запустить мастер")) " " (icon("arrow-right"))
            }
            span.ed-tip
                title=(crate::i18n::tr(
                    lang,
                    "The wizard is the flagship add-server path: SSH bootstrap, secrets, hardening and first deploy in one flow.",
                    "Мастер — основной путь добавления сервера: SSH-bootstrap, секреты, hardening и первый деплой одним потоком.",
                )) { (icon("info")) }
        }
        details style="margin: -2px 0 14px;" {
            summary style="cursor: pointer; font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                (crate::i18n::tr(
                    lang,
                    "Already have a node? Register it without bootstrapping (advanced)",
                    "Нода уже есть? Зарегистрировать без bootstrap (для продвинутых)",
                ))
            }
            form.ed-inbar method="post" action="/admin/servers/quick-add"
                 style="margin-top: 8px; border-top: 1px dashed var(--rule); padding-top: 10px;" {
                span.ed-inbar__label { (crate::i18n::tr(lang, "register only", "только регистрация")) }
                input type="text" name="id" required="required"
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
                      placeholder=(crate::i18n::tr(lang, "ip or hostname", "ip или хост"))
                      title=(crate::i18n::tr(
                          lang,
                          "IPv4 / IPv6 / hostname of an already-bootstrapped node",
                          "IPv4 / IPv6 / хост уже развёрнутой ноды",
                      ))
                      style="max-width: 180px;";
                input type="number" name="ssh_port" value="22" min="1" max="65535"
                      title=(crate::i18n::tr(
                          lang,
                          "SSH port — 22 (DO) or 2222 (Cloudzy)",
                          "SSH порт — 22 (DO) или 2222 (Cloudzy)",
                      ))
                      style="max-width: 58px;";
                button type="submit"
                       class="ed-abtn ed-abtn--secondary ed-abtn--sm"
                       title=(crate::i18n::tr(
                           lang,
                           "Registers the server with sing-box and only VLESS+REALITY enabled by default, unless SSH uses TCP 443. It does NOT install the deploy key, harden the node or deploy anything — new grants stay paused until SSH access is verified.",
                           "Регистрирует сервер с sing-box и только VLESS+REALITY по умолчанию, если SSH не занимает TCP 443. НЕ устанавливает deploy-ключ, не готовит ноду и ничего не деплоит — новые гранты приостановлены до проверки SSH-доступа.",
                       )) {
                    (icon("plus")) (crate::i18n::tr(lang, "register", "зарегистрировать"))
                }
                span.ed-tip
                    title=(crate::i18n::tr(
                        lang,
                        "Register-only writes inventory defaults. You must still push the deploy key and verify SSH access on the server page before grants can be deployed.",
                        "Регистрация только пишет дефолты в инвентарь. Deploy-ключ всё равно нужно запушить и проверить SSH-доступ на странице сервера, иначе гранты не задеплоятся.",
                    )) { (icon("info")) }
            }
        }

        @if !server_list.is_empty() {
            pre id="deploy-log" hidden
                style="margin: 0 0 16px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 360px; overflow-y: auto; white-space: pre-wrap;" {}
            pre id="update-kernels-log" hidden
                style="margin: 0 0 16px; padding: 10px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; line-height: 1.5; max-height: 360px; overflow-y: auto; white-space: pre-wrap;" {}
        }

        @if server_list.is_empty() {
            p style="font-family: var(--serif); font-style: italic; color: var(--mute); padding: 24px 0;" {
                (crate::i18n::tr(lang, "No servers yet. Click ", "Серверов ещё нет. Кликни "))
                span.ed-mono { (crate::i18n::tr(lang, "add server →", "добавить сервер →")) }
                (crate::i18n::tr(
                    lang,
                    " above and the wizard will bootstrap a fresh node — then refresh.",
                    " выше, и мастер подготовит свежую ноду — затем обнови страницу.",
                ))
            }
        } @else {
            div.ed-grid-wrap {
                table.ed-grid {
                    thead {
                        tr {
                            th style="width: 34px;" { "№" }
                            th { (crate::i18n::tr(lang, "server", "сервер")) }
                            th { (crate::i18n::tr(lang, "endpoint", "адрес")) }
                            th { (crate::i18n::tr(lang, "Availability now", "Доступность сейчас")) }
                            th { (crate::i18n::tr(lang, "SSH access", "SSH-доступ")) }
                            th { (crate::i18n::tr(lang, "hoster", "хостер")) }
                            th.num { (crate::i18n::tr(lang, "grants", "гранты")) }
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
                                (latest_health.get(&s.id), paths.get(&s.id), ssh_access.get(&s.id)),
                                (names.get(&s.id).map(String::as_str), topology.badges(&s.id, &names, lang)),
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

#[cfg(test)]
mod tests {
    use super::hoster_label;
    use crate::i18n::Locale;

    #[test]
    fn hoster_label_localizes_blank_and_generic_providers() {
        assert_eq!(hoster_label(" \t", Locale::En), "not set");
        assert_eq!(hoster_label(" Generic ", Locale::Ru), "не указан");
        assert_eq!(
            hoster_label("Example Hosting", Locale::En),
            "Example Hosting"
        );
    }
}
