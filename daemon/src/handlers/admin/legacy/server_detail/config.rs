use std::collections::HashSet;

use crate::handlers::admin::icons::icon;
use maud::{Markup, html};
use vpnctl_inventory::ServerSubscriptionAudience;

use crate::handlers::admin::helpers::{ServerNames, kernel_priority, operator_server_option_label};
use crate::http_util::path_segment_encode;

pub(super) fn server_detail_subscription_audience_section(
    server: &vpnctl_core::Server,
    audience: &ServerSubscriptionAudience,
    users: &[vpnctl_core::User],
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let server_id = path_segment_encode(&server.id.0);
    let selected_user = match audience {
        ServerSubscriptionAudience::AllGranted => None,
        ServerSubscriptionAudience::Restricted(user) => user.as_ref(),
    };
    html! {
        section id="subscription-audience" class="ed-card" style="margin: 16px 0;" {
            h2 { (tr(lang, "Subscription audience", "Получатели подписки")) }
            p id="subscription-audience-help" class="ed-form-hint" {
                (tr(
                    lang,
                    "Choose who receives this server in subscriptions. To remove existing VPN access, revoke the grant and deploy the updated configuration.",
                    "Выберите, кто получает этот сервер в подписках. Чтобы отозвать доступ к VPN, отзовите грант и примените конфигурацию.",
                ))
            }
            form.ed-form method="post" action=(format!("/admin/servers/{server_id}/subscription-audience")) {
                div.ed-form-row.ed-form-row--inline.ed-form-row--grow {
                    label.ed-form-label for="subscription-audience-select" {
                        (tr(lang, "Deliver profiles to", "Выдавать профили"))
                    }
                    select.ed-field id="subscription-audience-select" name="audience"
                        aria-describedby="subscription-audience-help" required {
                        @match audience {
                            ServerSubscriptionAudience::Restricted(None) => {
                                option value="" selected disabled {
                                    (tr(lang, "No recipients (account deleted)", "Нет получателей (аккаунт удалён)"))
                                }
                            }
                            ServerSubscriptionAudience::Restricted(Some(user)) if !users.iter().any(|eligible| eligible.id == *user) => {
                                option value="" selected disabled {
                                    (user.0) (tr(lang, " (unavailable)", " (недоступен)"))
                                }
                            }
                            _ => {}
                        }
                        option value="all" selected[matches!(audience, ServerSubscriptionAudience::AllGranted)] {
                            (tr(lang, "All granted users", "Все пользователи с доступом"))
                        }
                        @for user in users {
                            option value=(format!("user:{}", user.id.0)) selected[selected_user == Some(&user.id)] {
                                (user.id.0)
                            }
                        }
                    }
                    button.ed-btn-primary type="submit" {
                        (tr(lang, "Save", "Сохранить"))
                    }
                }
            }
        }
    }
}

pub(super) fn server_detail_desktop_subscription_section(
    server: &vpnctl_core::Server,
    core: Option<&str>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let server_id = path_segment_encode(&server.id.0);
    html! {
        section id="desktop-subscription" class="ed-card" style="margin: 16px 0;" {
            h2 { (tr(lang, "Desktop subscription", "Подписка для ПК")) }
            p id="desktop-subscription-help" class="ed-form-hint" {
                (tr(
                    lang,
                    "Enter the minimum core version to offer this server only in desktop VPNRouter subscriptions, including Omarchy; newer managed core versions, including newer fork revisions, also qualify. Leave blank to allow ordinary subscriptions. Previously saved profiles retain access.",
                    "Укажите минимальную версию ядра, чтобы выдавать этот сервер только в настольном VPNRouter, включая Omarchy; более новые версии управляемого ядра, включая новые ревизии форка, также подходят. Пустое поле разрешает обычные подписки. Ранее сохранённые профили сохраняют доступ.",
                ))
            }
            form.ed-form method="post" action=(format!("/admin/servers/{server_id}/desktop-subscription")) {
                div.ed-form-row.ed-form-row--inline.ed-form-row--grow {
                    label.ed-form-label for="desktop-subscription-core" {
                        (tr(lang, "Minimum sing-box-vpnctl version", "Минимальная версия sing-box-vpnctl"))
                    }
                    input.ed-field id="desktop-subscription-core" name="core_version" type="text"
                          value=(core.unwrap_or_default()) maxlength="64" placeholder="1.14.4-vpnctl.4"
                          aria-describedby="desktop-subscription-help" spellcheck="false";
                    button.ed-btn-primary type="submit" {
                        (tr(lang, "Save", "Сохранить"))
                    }
                }
            }
        }
    }
}

pub(super) fn server_detail_kernels_section(
    server: &vpnctl_core::Server,
    registry: &vpnctl_core::Registry,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let enabled: HashSet<&vpnctl_core::KernelId> = server.kernels.iter().collect();
    let mut all_kernels = registry.kernel_ids();
    all_kernels.sort_by(|left, right| {
        kernel_priority(&left.0)
            .cmp(&kernel_priority(&right.0))
            .then_with(|| left.0.cmp(&right.0))
    });
    let sid_enc = path_segment_encode(&server.id.0);
    html! {
        div.ed-rule {}
        div.ed-art-eyebrow { (tr(lang, "Kernels", "Ядра")) }
        p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 8px;" {
            (tr(
                lang,
                "Daemons running on this node. One physical VPS can host multiple (sing-box on 443/TCP + amneziawg on 51820/UDP cohabit cleanly).",
                "Демоны, работающие на этой ноде. Один физический VPS может держать несколько (sing-box на 443/TCP + amneziawg на 51820/UDP уживаются нормально).",
            ))
        }
        div style="padding: 8px 12px; margin: 0 0 12px; background: var(--paper); border-left: 3px solid var(--acc); font-family: var(--serif); font-size: 12px; line-height: 1.5;" {
            b style="color: var(--acc); font-family: var(--mono); letter-spacing: 0.1em; text-transform: uppercase; font-size: 11px;" {
                (icon("triangle-alert"))
                (tr(
                    lang,
                    "Changes are saved and applied automatically to the node.",
                    "Изменения сохраняются и автоматически применяются на ноде.",
                ))
            }
        }
        ul style="list-style: none; padding: 0; font-family: var(--mono); font-size: 12px; line-height: 1.8;" {
            @for kid in &all_kernels {
                @let is_on = enabled.contains(kid);
                @let supported = registry.kernel(kid)
                    .map(|k| k.supported_protocols()
                        .into_iter()
                        .map(|p| p.0)
                        .collect::<Vec<_>>()
                        .join(", "))
                    .unwrap_or_default();
                li style="display: flex; align-items: baseline; gap: 12px; padding: 4px 0; border-bottom: 1px dotted var(--rule);" {
                    span style="flex: 1;" {
                        (kid.0)
                        " "
                        span style="font-size: 10px; color: var(--mute); font-style: italic; font-family: var(--serif);" {
                            (tr(lang, "(runs: ", "(крутит: ")) (supported) ")"
                        }
                    }
                    @if is_on {
                        span style="font-family: var(--mono); font-size: 11px; color: var(--acc); margin-right: 4px;" {
                            (icon("check")) (tr(lang, "on", "вкл"))
                        }
                        form method="post"
                             action=(format!("/admin/servers/{}/kernels/{}/disable", sid_enc, path_segment_encode(&kid.0)))
                             data-confirm=(crate::i18n::tr(lang, "Disable this kernel on the server?", "Отключить это ядро на сервере?"))
                             style="margin: 0; padding: 0;" {
                            @let dis_title = match lang {
                                crate::i18n::Locale::En => format!("Remove {} from {}.kernels. Applied automatically to the node.", kid.0, server.id.0),
                                crate::i18n::Locale::Ru => format!("Убрать {} из {}.kernels. Применяется автоматически на ноде.", kid.0, server.id.0),
                            };
                            button type="submit"
                                   title=(dis_title)
                                   class="ed-abtn ed-abtn--warning ed-abtn--sm" {
                                (icon("pause")) (crate::i18n::t(lang, crate::i18n::K::BtnDisable))
                            }
                        }
                    } @else {
                        span style="font-family: var(--mono); font-size: 11px; color: var(--mute); margin-right: 4px;" {
                            "—"
                        }
                        form method="post"
                             action=(format!("/admin/servers/{}/kernels/{}/enable", sid_enc, path_segment_encode(&kid.0)))
                             style="margin: 0; padding: 0;" {
                            @let en_title = match lang {
                                crate::i18n::Locale::En => format!("Add {} to {}.kernels. Applied automatically to the node.", kid.0, server.id.0),
                                crate::i18n::Locale::Ru => format!("Добавить {} в {}.kernels. Применяется автоматически на ноде.", kid.0, server.id.0),
                            };
                            button type="submit"
                                   title=(en_title)
                                   class="ed-abtn ed-abtn--sm" {
                                (icon("power")) (crate::i18n::t(lang, crate::i18n::K::BtnEnable))
                            }
                        }
                    }
                }
            }
        }
    }
}

pub(super) fn server_detail_push_deploy_key_section(
    server: &vpnctl_core::Server,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    let sid_enc = path_segment_encode(&server.id.0);
    let reference_key = std::env::var("VPNCTLD_REFERENCE_SSH_KEY").ok();
    let reference_ok = reference_key
        .as_ref()
        .is_some_and(|p| std::path::Path::new(p).exists());
    html! {
        div.ed-rule {}
        div #push-deploy-key.ed-art-eyebrow {
            (tr(lang, "Deploy SSH key — push to this server", "Deploy SSH-ключ — запушить на этот сервер"))
        }
        p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 6px 0 14px; max-width: 760px;" {
            (tr(lang, "Daemon needs its pubkey on this server's ", "Демону нужен его pubkey в "))
            span.ed-mono { "~/.ssh/authorized_keys" }
            (tr(
                lang,
                " before probes, deploys, or the Telegram via-server proxy can work. The add-server wizard at ",
                " этого сервера, иначе не работают probe-ы, деплои и Telegram via-server прокси. Мастер добавления сервера на ",
            ))
            span.ed-mono { "/admin/servers/new" }
            (tr(lang, " does this automatically. For servers added via ", " делает это автоматически. Для серверов добавленных через "))
            span.ed-mono { "quick-add" } " / " span.ed-mono { "migrate-from-bash" }
            (tr(
                lang,
                " (or when the wizard's push step failed), use this form. Idempotent — re-clicking after success is a no-op.",
                " (или если шаг push мастера упал), используй эту форму. Идемпотентно — повторный клик после успеха ничего не делает.",
            ))
        }

        form.ed-form method="post" action=(format!("/admin/servers/{sid_enc}/push-deploy-key")) {
            h4 { (tr(lang, "Deploy key already installed", "Deploy-ключ уже установлен")) }
            p class="ed-form-hint" {
                (tr(lang,
                    "Check the existing deploy key and save the SSH user. No password or reference key needed. Non-root users need passwordless sudo. Does not install keys or deploy the server.",
                    "Проверить установленный deploy-ключ и сохранить SSH-пользователя. Пароль и reference-key не нужны. Для non-root необходим sudo без пароля. Ключи не устанавливаются, деплой не запускается."))
            }
            input type="hidden" name="auth_method" value="deploy-key";
            div.ed-form-row.ed-form-row--inline.ed-form-row--grow {
                label.ed-form-label for="verify_ssh_user" { (tr(lang, "SSH user", "SSH-пользователь")) }
                input.ed-field id="verify_ssh_user" type="text" name="ssh_user" value=(server.ssh_user)
                    required autocomplete="username" autocapitalize="none" spellcheck="false"
                    pattern="[A-Za-z0-9_\\-]+" maxlength="32";
                button.ed-btn-primary type="submit" {
                    (tr(lang, "Check key and save", "Проверить ключ и сохранить"))
                }
            }
        }

        @if reference_ok {
            p style="font-family: var(--mono); font-size: 11px; color: var(--ink); margin: 0 0 12px; padding: 8px 12px; background: var(--paper); border-left: 3px solid var(--acc); max-width: 760px;" {
                (icon("check")) b { (tr(lang, "reference SSH key configured", "reference SSH-ключ настроен")) }
                " (" span.ed-mono { (reference_key.as_deref().unwrap_or("")) } "). "
                (tr(lang, "Click ", "Клик "))
                b { (tr(lang, "push deploy key", "запушить deploy-ключ")) }
                (tr(
                    lang,
                    " with password EMPTY — daemon will use the reference key for a silent push. If that key isn't authorised on this specific server, fill in the password to fall back to sshpass.",
                    " с ПУСТЫМ паролем — демон использует reference-key для тихого push. Если этот ключ не авторизован на конкретно этом сервере — заполни пароль для fallback через sshpass.",
                ))
            }
        } @else {
            p style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute); margin: 0 0 12px; max-width: 760px;" {
                (tr(lang, "Tip: set ", "Подсказка: задай ")) span.ed-mono { "VPNCTLD_REFERENCE_SSH_KEY=/path/to/operator_key" }
                (tr(lang, " in the daemon's ", " в "))
                span.ed-mono { "/etc/vpnctl/vpnctld.env" }
                (tr(
                    lang,
                    " (then restart vpnctld) to skip the password input on future pushes — useful when an operator key (claude-dev, etc) is already authorised on every server.",
                    " демона (затем перезапусти vpnctld) — это позволит обходить ввод пароля на будущих push'ах, удобно когда operator-ключ (claude-dev и т.п.) уже авторизован на каждом сервере.",
                ))
            }
        }

        form.ed-form method="post"
             action=(format!("/admin/servers/{sid_enc}/push-deploy-key")) {
            div.ed-form-grid {
                div.ed-form-row {
                    label.ed-form-label for="setup_ssh_user" {
                        (tr(lang, "ssh user", "ssh пользователь"))
                    }
                    input.ed-field id="setup_ssh_user" type="text" name="ssh_user"
                          value=(server.ssh_user)
                          autocomplete="username" autocapitalize="none" spellcheck="false"
                          pattern="[A-Za-z0-9_\\-]+" maxlength="32";
                }
                div.ed-form-row {
                    label.ed-form-label for="setup_ssh_password" {
                        (tr(lang, "ssh password", "ssh-пароль"))
                    }
                    input.ed-field id="setup_ssh_password" type="password"
                          name="root_password"
                          autocomplete="off"
                          placeholder=(if reference_ok {
                              tr(lang, "blank = reference key", "пусто = reference-key")
                          } else {
                              tr(lang, "never stored", "не сохраняется")
                          })
                          title=(if reference_ok {
                              tr(
                                  lang,
                                  "Leave blank to authenticate with the reference key; fill in to force the sshpass fallback. Used once for the SSH connect, then discarded — never stored, never logged.",
                                  "Пусто — аутентификация reference-ключом; заполни, чтобы форсировать sshpass-fallback. Используется один раз для SSH-коннекта и отбрасывается — не хранится и не логируется.",
                              )
                          } else {
                              tr(
                                  lang,
                                  "Used once for the SSH connect, then discarded — never stored, never logged.",
                                  "Используется один раз для SSH-коннекта и отбрасывается — не хранится и не логируется.",
                              )
                          });
                }
            }
            div.ed-form-actions {
                button.ed-btn-primary type="submit"
                       title=(crate::i18n::tr(
                           lang,
                           "Append the daemon's deploy pubkey to ~/.ssh/authorized_keys on this server. With the password filled it connects via sshpass; leave the password empty to use the configured reference key instead.",
                           "Добавить deploy-pubkey демона в ~/.ssh/authorized_keys на этом сервере. С заполненным паролем подключается через sshpass; оставь пароль пустым, чтобы использовать настроенный reference-key.",
                       )) {
                    (icon("key-round")) (crate::i18n::tr(lang, "push deploy key", "запушить deploy-ключ"))
                }
                span style="font-family: var(--serif); font-style: italic; font-size: 12px; color: var(--mute);" {
                    (crate::i18n::tr(lang, "Connects to ", "Подключение к "))
                    span.ed-mono { (server.ssh_user) "@" (server.address) ":" (server.ssh_port) }
                }
            }
        }
    }
}

fn routing_server_options<'a>(
    candidates: &'a [vpnctl_core::Server],
    current: &vpnctl_core::ServerId,
    names: &ServerNames,
    lang: crate::i18n::Locale,
) -> Vec<(&'a vpnctl_core::ServerId, String)> {
    let mut options: Vec<_> = candidates
        .iter()
        .filter(|candidate| candidate.id != *current)
        .map(|candidate| {
            let id = &candidate.id;
            let label = operator_server_option_label(
                id,
                names.configured(id),
                &candidate.address,
                &candidate.hoster,
                lang,
            );
            (id, label)
        })
        .collect();
    options.sort_unstable_by(|(a_id, a), (b_id, b)| a.cmp(b).then_with(|| a_id.0.cmp(&b_id.0)));
    options
}

pub(super) fn server_detail_routing_policy_section(
    server: &vpnctl_core::Server,
    role: vpnctl_inventory::ServerRole,
    candidates: &[vpnctl_core::Server],
    names: &ServerNames,
    routing_error: Option<&str>,
    lang: crate::i18n::Locale,
) -> maud::Markup {
    use crate::i18n::tr;
    let sid = path_segment_encode(&server.id.0);
    maud::html! {
        section id="routing-policy" class="ed-card" style="margin: 16px 0;" {
            h3 { (tr(lang, "Server role and SSH route", "Роль сервера и маршрут SSH")) }
            p class="ed-muted" {
                (tr(
                    lang,
                    "The infrastructure-only role excludes this server from user grants, subscriptions and bulk VPN operations. The controller uses the SSH jump host for management operations.",
                    "Роль «Только инфраструктура» исключает сервер из выдачи доступов, подписок и массовых операций с VPN. Контроллер использует SSH-посредник для управления сервером.",
                ))
            }
            @if let Some(error) = routing_error {
                div class="ed-alert ed-alert--warn" { (tr(lang, "Invalid SSH route", "Некорректный маршрут SSH")) " · " (error) }
            }
            form.ed-form method="post" action=(format!("/admin/servers/{sid}/routing-policy")) {
                div.ed-form-row.ed-form-row--inline {
                    label.ed-form-label for="server-role" { (tr(lang, "Role", "Роль")) }
                    select.ed-field id="server-role" name="role" {
                        option value="vpn-exit" selected[role == vpnctl_inventory::ServerRole::VpnExit] { (tr(lang, "VPN exit", "Выходной VPN-сервер")) }
                        option value="workload-only" selected[role == vpnctl_inventory::ServerRole::WorkloadOnly] { (tr(lang, "Infrastructure only", "Только инфраструктура")) }
                    }
                    label.ed-form-label for="jump-via" { (tr(lang, "SSH jump host", "SSH-посредник")) }
                    select.ed-field id="jump-via" name="jump_via" {
                        option value="" selected[server.jump_via.is_none()] { (tr(lang, "Connect directly", "Напрямую")) }
                        @for (id, label) in routing_server_options(candidates, &server.id, names, lang) {
                            option value=(id.0) selected[server.jump_via.as_ref() == Some(id)] { (label) }
                        }
                    }
                    button.ed-btn-primary type="submit" {
                        (icon("save")) (tr(lang, "Save role and SSH route", "Сохранить роль и маршрут SSH"))
                    }
                }
            }
        }
    }
}

pub(super) fn server_detail_client_detour_section(
    server: &vpnctl_core::Server,
    current_detour: Option<&vpnctl_core::ServerId>,
    candidates: &[vpnctl_core::Server],
    names: &ServerNames,
    lang: crate::i18n::Locale,
) -> maud::Markup {
    use crate::i18n::tr;
    let sid_enc = path_segment_encode(&server.id.0);
    html! {
        section id="client-detour" class="ed-card" style="margin: 16px 0;" {
            h3 { (tr(lang, "Client entry", "Входной сервер")) }
            p class="ed-muted" {
                (tr(
                    lang,
                    "Clients connect to the entry server first, then reach the internet through this server.",
                    "Клиенты подключаются к входному серверу, а в интернет выходят через текущий сервер.",
                ))
            }
            form.ed-form method="post" action=(format!("/admin/servers/{sid_enc}/client-detour")) {
                div.ed-form-row.ed-form-row--inline {
                    label.ed-form-label for="client-detour-via" {
                        (tr(lang, "Client entry", "Входной сервер"))
                    }
                    select.ed-field id="client-detour-via" name="client_detour_via" {
                        option value="" selected[current_detour.is_none()] {
                            (tr(lang, "Direct to this server", "Напрямую к этому серверу"))
                        }
                        @for (id, label) in routing_server_options(candidates, &server.id, names, lang) {
                            option value=(id.0) selected[current_detour == Some(id)] { (label) }
                        }
                    }
                    button.ed-btn-primary type="submit" {
                        (icon("save")) (tr(lang, "save client entry", "сохранить входной сервер"))
                    }
                }
            }
        }
    }
}

pub(super) fn server_detail_fingerprint_section(
    server: &vpnctl_core::Server,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::{K, t, tr};
    let sid_enc = path_segment_encode(&server.id.0);
    html! {
        div.ed-rule {}
        section id="host-fingerprint" aria-labelledby="host-fingerprint-heading" {
            h2.ed-art-eyebrow id="host-fingerprint-heading" { (t(lang, K::EyebrowTrustedFingerprint)) }
            p.ed-form-hint {
                (tr(
                    lang,
                    "When applying settings or checking SSH access, the panel compares the server’s SSH key with the saved fingerprint. If they do not match, the panel refuses the connection.",
                    "При применении настроек и проверке доступа по SSH панель сверяет ключ сервера с сохранённым отпечатком. Если они не совпадают, панель отклоняет подключение.",
                ))
            }
            p.ed-form-hint id="fingerprint-trust-help" {
                (tr(
                    lang,
                    "The SSH access check requires a saved fingerprint. Without one, the first direct connection may trust the key it receives, even if another server answers. Verify the fingerprint in your hosting provider’s console before saving or replacing it.",
                    "Для проверки доступа по SSH нужен сохранённый отпечаток. Без него при первом прямом подключении панель может принять полученный ключ, даже если ответил другой сервер. Перед сохранением или заменой сверьте отпечаток в консоли хостера.",
                ))
            }
            div style="padding: 8px 12px; background: var(--paper-tint); border: 1px solid var(--rule); margin: 12px 0;" {
                @if let Some(fp) = &server.trusted_host_fingerprint {
                    (tr(lang, "Saved fingerprint", "Сохранённый отпечаток"))
                    code.ed-mono style="display: block; user-select: all;" { (fp) }
                } @else {
                    (tr(lang, "No fingerprint saved yet.", "Отпечаток пока не сохранён."))
                }
            }
            form.ed-form method="post" action=(format!("/admin/servers/{sid_enc}/set-fingerprint")) {
                input type="hidden" name="mode" value="keyscan";
                div.ed-form-row.ed-form-row--inline {
                    button.ed-abtn.ed-abtn--recovery.ed-abtn--lg type="submit"
                           aria-describedby="fingerprint-scan-help" {
                        (icon("scan")) (tr(lang, "Fetch and save", "Получить и сохранить"))
                    }
                    span.ed-form-hint id="fingerprint-scan-help" style="flex: 1 1 16rem; min-inline-size: 0;" {
                        (tr(lang, "The panel immediately saves the fingerprint from ", "Панель сразу сохранит отпечаток с адреса "))
                        span.ed-mono { (server.address) ":" (server.ssh_port) }
                        (tr(lang, " without verifying the server’s identity. Compare it with the value in your provider’s console before applying settings.", " без проверки подлинности сервера. Перед применением настроек сравните его со значением в консоли хостера."))
                    }
                }
            }
            form.ed-form method="post" action=(format!("/admin/servers/{sid_enc}/set-fingerprint")) {
                input type="hidden" name="mode" value="manual";
                div.ed-form-row {
                    label.ed-form-label for="trusted-host-fingerprint" {
                        (tr(lang, "SSH host fingerprint", "Отпечаток SSH-ключа сервера"))
                    }
                    div.ed-form-row.ed-form-row--inline.ed-form-row--grow {
                        input.ed-field id="trusted-host-fingerprint" type="text" name="fingerprint" placeholder="SHA256:..."
                              aria-describedby="fingerprint-trust-help"
                              pattern="SHA256:[A-Za-z0-9+\\/=_\\-]{1,44}"
                              title=(tr(lang, "Include the SHA256: prefix.", "Вставьте отпечаток вместе с префиксом SHA256:"));
                        button.ed-abtn.ed-abtn--secondary type="submit" {
                            (icon("shield-check")) (tr(lang, "pin manually", "закрепить вручную"))
                        }
                    }
                }
            }
        }
    }
}

pub(crate) use super::config_protocols::*;

pub(crate) use super::protocol_grid::*;
pub(crate) use super::protocols_section::server_detail_protocols_section;

pub(super) fn server_detail_direct_ipv6_section(
    server: &vpnctl_core::Server,
    entry: Option<&vpnctl_core::ServerId>,
    profile: vpnctl_inventory::sqlite::direct_ipv6::Profile,
    secrets: &std::collections::HashMap<String, String>,
    visible: bool,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    use vpnctl_inventory::sqlite::direct_ipv6::Profile;
    let (kind, anchor) = match profile {
        Profile::Reality => ("VLESS + REALITY", "direct-ipv6"),
        Profile::Grpc => ("VLESS gRPC", "direct-ipv6-grpc"),
    };
    let current = profile.alternate(server, entry, secrets);
    let sid = path_segment_encode(&server.id.0);
    let action = format!("/admin/servers/{sid}/direct-ipv6");
    let version = profile.revision(server, entry, secrets);
    html! {
        @if visible || current.is_some() {
            section.ed-card id=(anchor) style="margin: 16px 0;" {
                h3 { (tr(lang, "Direct IPv6", "Напрямую по IPv6")) " · " (kind) }
                p.ed-form-hint id=(format!("{anchor}-help")) {
                    (tr(lang,
                        "Use a tested public address. Compatible clients get a second profile alongside the original route. Changing the entry removes this option.",
                        "Укажите проверенный публичный адрес. В совместимых приложениях рядом с основным маршрутом появится второй профиль. При смене входного сервера он исчезнет."))
                }
                @if visible {
                    form.ed-form method="post" action=(action) {
                        input type="hidden" name="protocol" value=(profile.protocol());
                        input type="hidden" name="revision" value=(version);
                        div.ed-form-row.ed-form-row--inline.ed-form-row--grow {
                            label.ed-form-label for=(format!("{anchor}-address")) { (tr(lang, "IPv6 address", "Адрес IPv6")) }
                            input.ed-field id=(format!("{anchor}-address")) name="address" maxlength="45" required
                                aria-describedby=(format!("{anchor}-help")) spellcheck="false" autocomplete="off"
                                value=(current.map(|ip| ip.to_string()).unwrap_or_default());
                            button.ed-btn-primary type="submit" { (tr(lang, "Save IPv6", "Сохранить IPv6")) }
                        }
                    }
                } @else {
                    p.ed-muted { (tr(lang, "Protocol unavailable. The profile is hidden.", "Протокол недоступен. Профиль скрыт.")) }
                }
                @if current.is_some() {
                    form.ed-form method="post" action=(action) {
                        input type="hidden" name="protocol" value=(profile.protocol());
                        input type="hidden" name="revision" value=(version);
                        input type="hidden" name="address" value="";
                        button.ed-abtn.ed-abtn--secondary type="submit" { (tr(lang, "Remove IPv6 profile", "Убрать профиль IPv6")) }
                    }
                }
            }
        }
    }
}
