use super::deploy_sse::read_cookie;
use crate::AppState;
use crate::handlers::admin::helpers::{
    bad_request, internal_error, render_page, theme_accent_lang,
};
use crate::handlers::admin::icons::{icon, status};
use crate::http_util::form_field;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
pub(crate) async fn wizard_new(headers: HeaderMap, State(state): State<AppState>) -> Response {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    use crate::i18n::tr;
    let mut callsigns = match state.inv.available_callsigns().await {
        Ok(names) => names,
        Err(e) => return internal_error(anyhow::Error::new(e)),
    };
    if !callsigns.is_empty() {
        let offset = getrandom::u32().unwrap_or_default() as usize % callsigns.len();
        callsigns.rotate_left(offset);
    }
    let body = html! {
        div.ed-art-eyebrow { (tr(lang, "Add server · step 1 of 2", "Добавить сервер · шаг 1 из 2")) }
        h1.ed-art-h1 {
            (tr(lang, "Connect a server ", "Подключение сервера ")) em { (tr(lang, "over SSH", "по SSH")) }
        }
        p.ed-art-deck {
            (tr(
                lang,
                "Enter the address and SSH account from your hosting provider. On the next screen, the wizard installs fail2ban and sing-box, applies the VPN configuration and checks that the service starts. SSH server settings are kept.",
                "Укажите адрес и учётную запись SSH, выданные хостером. На следующем шаге мастер установит fail2ban и sing-box, применит настройки VPN и проверит запуск сервиса. Настройки SSH на сервере сохранятся.",
            ))
        }

        p.ed-muted {
            (tr(lang,
                "Only VLESS+REALITY is enabled by default. Enable other protocols on the server's Protocols page. If SSH uses TCP 443, VLESS stays off until you choose a different listen port there.",
                "По умолчанию включается только VLESS+REALITY. Остальные протоколы включаются на вкладке «Протоколы» сервера. Если SSH занимает TCP 443, VLESS останется выключенным. Сначала выберите для него другой порт на этой вкладке."))
        }

        form method="post" action="/admin/servers/new"
             style="margin: 24px 0; padding: 18px 20px; border: 1px solid var(--rule); background: var(--paper); display: flex; flex-direction: column; gap: 14px;" {
            label.ed-form-label for="callsign" { (tr(lang,"Callsign in subscriptions", "Позывной в подписке")) }
            select.ed-field id="callsign" name="callsign" required {
                @for name in &callsigns { option value=(name) { (name) } }
            }
            @if callsigns.is_empty() {
                p role="alert" { (tr(lang, "No free callsigns remain. Free a name in server setup before continuing.", "Свободных позывных нет. Освободите имя в настройках сервера, чтобы продолжить.")) }
            } @else {
                div data-callsign-picker hidden {
                    span data-callsign-options {}
                    button.ed-abtn type="button" data-callsign-more { (tr(lang, "Suggest others", "Предложить другие")) }
                }
            }
            label.ed-form-label for="hoster" { (tr(lang, "Hosting provider (admin only)", "Хостер (только для администратора)")) }
            input.ed-field id="hoster" name="hoster" type="text" required maxlength="64";
            div style="display: flex; flex-direction: column; gap: 4px;" {
                label for="address"
                      style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase;" {
                    (tr(lang, "address", "адрес"))
                }
                input id="address" name="address" type="text" required="required"
                      placeholder=(tr(lang, "198.51.100.42 or vpn-de1.example.org", "198.51.100.42 или vpn-de1.example.org"))
                      autocomplete="off" autocapitalize="none" spellcheck="false"
                      pattern="[A-Za-z0-9.:_\\-]+"
                      title=(tr(
                          lang,
                          "IPv4, IPv6 or hostname",
                          "IPv4, IPv6 или имя сервера",
                      ))
                      style="padding: 6px 10px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 13px; color: var(--ink);";
                p style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--mute); margin: 0;" {
                    (tr(
                        lang,
                        "DigitalOcean droplets must keep SSH on port 22 (Cloud Firewall blocks the rest). The wizard connects on the port you enter and keeps it — no automatic port change.",
                        "Для серверов DigitalOcean обычно нужен порт SSH 22. Мастер подключится на указанный порт.",
                    ))
                }
            }
            div style="display: flex; flex-direction: column; gap: 4px;" {
                label for="ssh_user"
                      style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase;" {
                    (tr(lang, "SSH user (default root)", "Пользователь SSH (по умолчанию root)"))
                }
                input id="ssh_user" name="ssh_user" type="text" value="root"
                      autocomplete="username" autocapitalize="none" spellcheck="false"
                      pattern="[A-Za-z0-9_\\-]+" maxlength="32"
                      title=(tr(lang, "Examples: root, debian, ubuntu", "Примеры: root, debian, ubuntu"))
                      style="padding: 6px 10px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 13px; color: var(--ink); max-width: 240px;";
                p style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--mute); margin: 0;" {
                    (tr(
                        lang,
                        "For non-root users, passwordless sudo is required. Some hosters provide a user such as debian instead of root.",
                        "Для пользователя не root нужен беспарольный sudo. Некоторые хостеры выдают пользователя вроде debian вместо root.",
                    ))
                }
            }
            div style="display: flex; flex-direction: column; gap: 4px;" {
                label for="root_password"
                      style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase;" {
                    (tr(lang, "SSH password (optional)", "SSH-пароль (необязательно)"))
                }
                input id="root_password" name="root_password" type="password" aria-describedby="wizard-ssh-auth-help"
                      autocomplete="new-password"
                      style="padding: 6px 10px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 13px; color: var(--ink);";
                p #wizard-ssh-auth-help style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--mute); margin: 0;" {
                    (tr(
                        lang,
                        "Leave the password blank if the server accepts the panel’s SSH key or a configured fallback key. Otherwise enter the SSH password for the user above. If your provider only allows key login, add the panel’s public key for that user through the provider’s console.",
                        "Оставьте пароль пустым, если сервер принимает SSH-ключ панели или настроенный резервный ключ. Иначе введите SSH-пароль указанного пользователя. Если хостер разрешает вход только по ключу, добавьте публичный ключ панели для этого пользователя через консоль хостера.",
                    ))
                    " " a href="/admin/settings/system#deploy-ssh-key" target="_blank" rel="noopener" {
                        (tr(lang, "View the panel’s public SSH key", "Посмотреть публичный SSH-ключ панели"))
                    }
                }
                p style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--mute); margin: 0;" {
                    (tr(lang,
                        "If entered, the password is used only for initial setup. It stays in daemon memory, is never written to disk, and does not change the host's password authentication settings.",
                        "Пароль, если указан, используется только для первоначальной настройки. Он хранится в памяти демона, не пишется на диск и не меняет настройки входа по паролю на сервере."))
                }
            }
            div style="display: flex; flex-direction: column; gap: 4px;" {
                label for="ssh_port"
                      style="font-family: var(--mono); font-size: 11px; color: var(--mute); letter-spacing: 0.14em; text-transform: uppercase;" {
                    (tr(lang, "SSH port (optional, default 22)", "Порт SSH (по умолчанию 22)"))
                }
                input id="ssh_port" name="ssh_port" type="text" inputmode="numeric"
                      placeholder="22"
                      autocomplete="off" autocapitalize="none" spellcheck="false"
                      pattern="[0-9]*"
                      title=(tr(lang, "leave blank for 22; Cloudzy ships 2222", "Для порта 22 оставьте поле пустым. У Cloudzy обычно порт 2222."))
                      style="padding: 6px 10px; border: 1px solid var(--rule-s); background: var(--paper); font-family: var(--mono); font-size: 13px; color: var(--ink); max-width: 140px;";
                p style="font-family: var(--serif); font-style: italic; font-size: 11px; color: var(--mute); margin: 0;" {
                    (tr(lang, "Leave blank for 22 (the common case). Cloudzy is ", "Для порта 22 оставьте поле пустым. Cloudzy обычно использует порт "))
                    span.ed-mono { "2222" }
                    (tr(
                        lang,
                        ". If the connection fails, check the port in your hosting provider’s console.",
                        ". Если подключение не удастся, проверьте порт в панели хостера.",
                    ))
                }
            }
            div style="display: flex; gap: 12px; align-items: center; margin-top: 6px;" {
                button.ed-btn-primary type="submit" disabled[callsigns.is_empty()]
                       title=(tr(
                           lang,
                           "Check your entries and start server setup",
                           "Проверить данные и начать настройку сервера",
                       )) {
                    (icon("arrow-right")) (tr(lang, "Start setup", "Начать настройку"))
                }
                a href="/admin/servers"
                  style="font-family: var(--mono); font-size: 11px; color: var(--mute); text-decoration: none; padding: 6px 8px;" {
                    (icon("x")) (tr(lang, "cancel", "отмена"))
                }
            }
        }
    };
    render_page(&state, "servers", &theme, &accent, lang, body)
        .await
        .into_response()
}

pub(crate) async fn wizard_new_submit(State(state): State<AppState>, body: String) -> Response {
    let address_raw = form_field(&body, "address").unwrap_or_default();
    let user_raw = form_field(&body, "ssh_user").unwrap_or_default();
    let password_raw = form_field(&body, "root_password").unwrap_or_default();
    let port_raw = form_field(&body, "ssh_port").unwrap_or_default();

    let address = match crate::wizard::validate_address(&address_raw) {
        Ok(s) => s.to_string(),
        Err(why) => {
            return bad_request(&format!("invalid address — {why}"));
        }
    };
    let user_candidate = if user_raw.trim().is_empty() {
        "root"
    } else {
        user_raw.trim()
    };
    let ssh_user = match crate::wizard::validate_ssh_user(user_candidate) {
        Ok(s) => s.to_string(),
        Err(why) => return bad_request(&format!("invalid ssh_user — {why}")),
    };
    if !password_raw.is_empty()
        && let Err(why) = crate::wizard::validate_password(&password_raw)
    {
        return bad_request(&format!("invalid root password — {why}"));
    }
    let ssh_port = match crate::wizard::validate_ssh_port(&port_raw) {
        Ok(p) => p,
        Err(why) => {
            return bad_request(&format!("invalid ssh_port — {why}"));
        }
    };

    match state.inv.server_id_for_address(&address).await {
        Ok(Some(existing)) => {
            return bad_request(&format!(
                "address '{address}' is already registered to server '{existing}' — one node = one server record; edit '{existing}' instead of bootstrapping a duplicate"
            ));
        }
        Ok(None) => {}
        Err(e) => return internal_error(anyhow::Error::new(e)),
    }

    let chosen = form_field(&body, "callsign");
    let provider = form_field(&body, "hoster");
    let hoster = match (chosen.as_ref(), provider.as_deref()) {
        (None, None) => "generic",
        (_, value) => {
            match vpnctl_inventory::sqlite::validate_server_hoster(value.unwrap_or_default()) {
                Ok(hoster) => hoster,
                Err(error) => return bad_request(&error.to_string()),
            }
        }
    };
    let free = match state.inv.available_callsigns().await {
        Ok(free) => free,
        Err(e) => return internal_error(anyhow::Error::new(e)),
    };
    let callsign = match chosen {
        Some(name) if free.contains(&name) => name,
        Some(_) => {
            return bad_request("callsign unavailable — reopen the wizard and choose a free name");
        }
        None => match free.into_iter().next() {
            Some(name) => name,
            None => return bad_request("no free callsigns remain"),
        },
    };
    let session_id = state.wizard.insert_with_identity(
        address,
        ssh_user,
        password_raw,
        ssh_port,
        Some(crate::wizard::WizardIdentity {
            callsign,
            hoster: hoster.to_owned(),
        }),
    );

    let cookie = format!(
        "{name}={id}; HttpOnly; SameSite=Strict; Path=/admin/servers/new; Max-Age=600",
        name = crate::wizard::COOKIE_NAME,
        id = session_id,
    );
    let mut resp = Redirect::to("/admin/servers/new/step-2").into_response();
    if let Ok(v) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, v);
    }
    resp
}

pub(crate) async fn wizard_step2_stub(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Response {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let session =
        read_cookie(&headers, crate::wizard::COOKIE_NAME).and_then(|id| state.wizard.get(id));

    let session = match session {
        Some(s) => s,
        None => {
            return bad_request(
                "wizard session expired or missing — start over from /admin/servers/new",
            );
        }
    };
    let ssh_auth = if session.root_password.is_empty() {
        crate::i18n::tr(lang, "SSH key login", "вход по SSH-ключу")
    } else {
        crate::i18n::tr(
            lang,
            "password used for setup",
            "пароль для первичной настройки",
        )
    };

    let body = html! {
        div.ed-art-eyebrow {
            (crate::i18n::tr(lang, "Add server · step 2 of 2", "Добавить сервер · шаг 2 из 2"))
        }
        div.ed-headrow {
            h1.ed-sumbar__h {
                (crate::i18n::tr(lang, "Set up ", "Настройка ")) em { (crate::i18n::tr(lang, "the server", "сервера")) }
            }
            span.ed-tip title=(crate::i18n::tr(
                lang,
                "The wizard checks SSH access, installs the panel’s key if needed, and sets up and checks VPN. Setup continues if you close this tab.",
                "Мастер проверит SSH-доступ, при необходимости установит ключ панели, затем настроит и проверит VPN. Настройка продолжится, если закрыть вкладку.",
            )) { (status("info", lang, "Information", "Информация")) }
            span style="font-family: var(--mono); font-size: 11px; color: var(--mute);" {
                (session.address) ":" (session.ssh_port) " · " (session.ssh_user) " · " (ssh_auth)
            }
        }

        div style="display: grid; grid-template-columns: repeat(auto-fit, minmax(min(100%, 300px), 1fr)); gap: 20px; align-items: start; margin-top: 12px;" {
            div {
                div.ed-art-eyebrow { (crate::i18n::tr(lang, "Target", "Цель")) }
                table.ed-feed style="margin: 8px 0 16px;" {
                    tbody {
                        @if let Some(identity) = &session.identity {
                            tr { td.ed-grid__mut { (crate::i18n::tr(lang,"Callsign", "Позывной")) } td { (identity.callsign) } }
                            tr { td.ed-grid__mut { (crate::i18n::tr(lang,"Provider", "Хостер")) } td { (identity.hoster) } }
                        }
                        tr { td.ed-grid__mut style="width: 90px;" { (crate::i18n::tr(lang, "Address", "Адрес")) } td style="overflow-wrap: anywhere;" { (session.address) ":" (session.ssh_port) } }
                        tr { td.ed-grid__mut { (crate::i18n::tr(lang, "SSH user", "Пользователь SSH")) } td { (session.ssh_user) " · " span.ed-grid__mut { (ssh_auth) } } }
                        tr { td.ed-grid__mut { (crate::i18n::tr(lang, "VPN software", "Программа VPN")) } td.ed-grid__sm { "sing-box" } }
                    }
                }
                div.ed-art-eyebrow { (crate::i18n::tr(lang, "Steps", "Шаги")) }
                table.ed-feed id="wizard-steps" style="margin-top: 8px;" {
                    tbody {
                        @let step_row = |phase: &str, label: &str| -> Markup {
                            html! {
                                tr data-step-phase=(phase) {
                                    td.step-mark style="width: 20px; color: var(--mute);" role="img" aria-label=(crate::i18n::tr(lang, "Pending", "Ожидание")) { (icon("circle-dashed")) }
                                    td { (label) }
                                }
                            }
                        };
                        (step_row("setup", crate::i18n::tr(lang, "load panel SSH key", "загрузка SSH-ключа панели")))
                        (step_row("probe", crate::i18n::tr(lang, "check SSH login + sudo", "проверка SSH-входа + sudo")))
                        (step_row("fingerprint", crate::i18n::tr(lang, "pin host fingerprint", "сохранение отпечатка хоста")))
                        (step_row("push-key", crate::i18n::tr(lang, "install panel SSH key", "установка SSH-ключа панели")))
                        (step_row("verify-key", crate::i18n::tr(lang, "verify key login", "проверка входа по SSH-ключу")))
                        (step_row("register", crate::i18n::tr(lang, "register server", "регистрация сервера")))
                        (step_row("secrets", crate::i18n::tr(lang, "mint protocol secrets", "создание секретов протоколов")))
                        (step_row("install", crate::i18n::tr(lang, "install kernels", "установка ядер")))
                        (step_row("apply", crate::i18n::tr(lang, "apply configuration and start services", "применение настроек и запуск сервисов")))
                    }
                }
                div style="margin-top: 12px;" {
                    a id="wizard-restart" href="/admin/servers/new"
                      style="font-family: var(--mono); font-size: 11px; color: var(--mute); text-decoration: none;" {
                        (icon("arrow-left")) (crate::i18n::tr(lang, "start over", "начать заново"))
                    }
                }
            }
            div {
                div.ed-art-eyebrow {
                    (crate::i18n::tr(lang, "Setup log", "Журнал настройки"))
                }
                pre id="wizard-log" role="log"
                    aria-label=(crate::i18n::tr(lang, "Setup log", "Журнал настройки"))
                    data-sse-autostart="/admin/servers/new/step-2/sse"
                    data-steps-box="wizard-steps"
                    style="margin: 8px 0 0; padding: 14px 18px; border: 1px solid var(--rule); background: var(--paper-tint); font-family: var(--mono); font-size: 12px; line-height: 1.5; color: var(--ink); height: 360px; overflow: auto; white-space: pre-wrap; overflow-wrap: anywhere;" {
                    (crate::i18n::tr(lang, "▸ Starting setup…", "▸ Запуск настройки…"))
                }
            }
        }
    };
    render_page(&state, "servers", &theme, &accent, lang, body)
        .await
        .into_response()
}
