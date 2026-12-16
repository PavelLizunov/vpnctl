use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use vpnctl_inventory::TelegramConfig;

use crate::AppState;
use crate::alert_sink::{AlertSinkError, valid_telegram_bot_token, valid_telegram_chat_id};
use crate::handlers::admin::helpers::{
    bad_request, error_resp, format_local_with_pattern, valid_server_id,
};
use crate::i18n::{Locale, tr};

fn revision_mac(secret: &str, cfg: &TelegramConfig) -> Option<Hmac<Sha256>> {
    if secret.is_empty() {
        return None;
    }
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).ok()?;
    mac.update(b"vpnctl.admin.telegram.settings.v1\0");
    // Sign the same nullable fields as the inventory comparison, excluding language.
    for field in [&cfg.token, &cfg.chat_id, &cfg.proxy_via_server_id] {
        if let Some(value) = field {
            mac.update(&[1]);
            mac.update(&u64::try_from(value.len()).ok()?.to_be_bytes());
            mac.update(value.as_bytes());
        } else {
            mac.update(&[0]);
        }
    }
    Some(mac)
}

pub(super) fn telegram_revision(secret: &str, cfg: &TelegramConfig) -> Option<String> {
    Some(URL_SAFE_NO_PAD.encode(revision_mac(secret, cfg)?.finalize().into_bytes()))
}

// A missing field and an explicitly empty value have different effects.
// Reject bare names, then compare decoded names (including encoded duplicates).
fn notification_fields<const N: usize>(
    body: &[u8],
    names: [&str; N],
) -> Option<[Option<String>; N]> {
    if body
        .split(|&b| b == b'&')
        .any(|field| !field.is_empty() && !field.contains(&b'='))
    {
        return None;
    }
    let mut fields = [const { None }; N];
    for (key, value) in url::form_urlencoded::parse(body) {
        let index = names.iter().position(|name| *name == key.as_ref())?;
        if fields[index].is_some() {
            return None;
        }
        fields[index] = Some(value.into_owned());
    }
    Some(fields)
}

fn settings_error(lang: Locale) -> Response {
    error_resp(
        StatusCode::INTERNAL_SERVER_ERROR,
        tr(
            lang,
            "Notification settings are unavailable. Reload the page and try again.",
            "Настройки уведомлений недоступны. Обновите страницу и повторите попытку.",
        ),
    )
}

pub(crate) async fn settings_notification_language(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let lang = Locale::from_request(&headers);
    let Some(language) = notification_fields(&body, ["language"])
        .and_then(|[value]| value)
        .filter(|value| matches!(value.as_str(), "ru" | "en"))
    else {
        return bad_request(tr(
            lang,
            "The notification language must be 'ru' or 'en'. Choose one language.",
            "Выберите один язык уведомлений — русский или английский.",
        ));
    };
    if state
        .inv
        .set_notification_language(Some(&language))
        .await
        .is_err()
    {
        return settings_error(lang);
    }
    Redirect::to("/admin/settings/notifications").into_response()
}

enum TelegramAction {
    Save { token: String, chat: String },
    Disable,
}

struct TelegramForm {
    revision: Option<[u8; 32]>,
    action: TelegramAction,
    proxy: Option<String>,
}

fn telegram_form(body: &[u8]) -> Option<TelegramForm> {
    let [intent, revision, token, chat, proxy] = notification_fields(
        body,
        [
            "intent",
            "revision",
            "telegram_bot_token",
            "telegram_chat_id",
            "proxy_via_server_id",
        ],
    )?;
    let revision = match (intent.as_deref(), revision) {
        (None, None) => None,
        (Some("save" | "disable"), Some(value)) if value.len() == 43 => {
            let tag: [u8; 32] = URL_SAFE_NO_PAD.decode(&value).ok()?.try_into().ok()?;
            if URL_SAFE_NO_PAD.encode(tag) != value {
                return None;
            }
            Some(tag)
        }
        _ => return None,
    };
    let action = match (intent.as_deref(), token, chat) {
        (Some("disable"), None, None) if proxy.is_none() => TelegramAction::Disable,
        // Only legacy direct POSTs use two empty fields to request a reset.
        (None, Some(token), Some(chat)) if token.trim().is_empty() && chat.trim().is_empty() => {
            TelegramAction::Disable
        }
        (None | Some("save"), Some(token), Some(chat)) => TelegramAction::Save { token, chat },
        _ => return None,
    };
    Some(TelegramForm {
        revision,
        action,
        proxy,
    })
}

pub(crate) async fn settings_telegram(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let lang = Locale::from_request(&headers);
    let Some(form) = telegram_form(&body) else {
        return bad_request(tr(
            lang,
            "The Telegram form is incomplete or invalid. Reload the page and try again.",
            "В форме Telegram пропущены поля или есть неверные данные. Обновите страницу и повторите попытку.",
        ));
    };
    let Ok(Some(expected)) = state.inv.get_telegram_config().await else {
        return settings_error(lang);
    };
    if let Some(revision) = form.revision {
        let Some(mac) = revision_mac(&state.admin_session_secret, &expected) else {
            return settings_error(lang);
        };
        if mac.verify_slice(&revision).is_err() {
            return error_resp(
                StatusCode::CONFLICT,
                tr(
                    lang,
                    "Telegram settings have changed since you opened this page. Nothing was saved. Reload the page and review the current settings.",
                    "Настройки Telegram изменились с тех пор, как вы открыли страницу. Изменения не сохранены. Обновите страницу и проверьте текущие настройки.",
                ),
            );
        }
    }
    let proxy = form.proxy.as_deref().map(str::trim);
    if proxy.is_some_and(|id| !id.is_empty() && !valid_server_id(id)) {
        return bad_request(tr(
            lang,
            "Choose a server from the «egress» list or select direct delivery.",
            "Выберите сервер в поле «выход» или отправку напрямую.",
        ));
    }
    let (token, chat_id, route) = match &form.action {
        TelegramAction::Disable => (None, None, None),
        TelegramAction::Save { token, chat } => {
            let token = match token.trim() {
                "" => expected.token.as_deref(),
                value => Some(value),
            };
            let chat = chat.trim();
            let route = match proxy {
                None => expected.proxy_via_server_id.as_deref(),
                Some("") => None,
                Some(id) => Some(id),
            };
            (token, (!chat.is_empty()).then_some(chat), route)
        }
    };
    if token.is_some_and(|value| !valid_telegram_bot_token(value)) {
        return bad_request(tr(
            lang,
            "Enter a valid bot token from @BotFather.",
            "Введите действующий токен бота, полученный у @BotFather.",
        ));
    }
    if chat_id.is_some_and(|value| !valid_telegram_chat_id(value)) {
        return bad_request(tr(
            lang,
            "Enter a numeric chat ID or the public channel name starting with @.",
            "Укажите числовой ID чата или имя публичного канала, которое начинается с @.",
        ));
    }
    match state
        .inv
        .set_admin_telegram_config(&expected, token, chat_id, route)
        .await
    {
        Ok(true) => {
            Redirect::to("/admin/settings/notifications#telegram-notifications").into_response()
        }
        Ok(false) => error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "Telegram settings changed or the selected server is no longer available. Nothing was saved. Reload the page and check «egress».",
                "Настройки Telegram изменились или выбранный сервер больше недоступен. Изменения не сохранены. Обновите страницу и проверьте поле «выход».",
            ),
        ),
        Err(_) => settings_error(lang),
    }
}

fn telegram_unavailable(lang: Locale) -> Response {
    bad_request(tr(
        lang,
        "Telegram is not configured or the selected server is unavailable. In Notifications, fill in both fields, check «egress» and save.",
        "Telegram не настроен или выбранный сервер недоступен. В разделе «Уведомления» заполните оба поля, проверьте «выход» и сохраните настройки.",
    ))
}

// Show only known categories and bounded codes. Tool diagnostics can contain private data.
fn delivery_problem(lang: Locale, error: &AlertSinkError) -> String {
    match error {
        AlertSinkError::NonZeroExit {
            tool: "telegram-api",
            code,
            stderr,
        } => {
            if let Some(api_code) = stderr
                .strip_prefix("Telegram rejected the request (API code ")
                .and_then(|s| s.strip_suffix(')'))
                .and_then(|s| s.parse::<u16>().ok())
                .filter(|n| (100..=599).contains(n))
            {
                return format!(
                    "{} {api_code}.",
                    tr(
                        lang,
                        "Telegram rejected the message. API code",
                        "Telegram отклонил сообщение. Код ошибки"
                    )
                );
            }
            if let Some(status @ 400..=599) = code {
                return format!(
                    "{} {status}.",
                    tr(lang, "Telegram returned error", "Telegram вернул ошибку")
                );
            }
            tr(
                lang,
                "Telegram did not confirm delivery.",
                "Telegram не подтвердил доставку.",
            )
        }
        AlertSinkError::NonZeroExit {
            code: Some(5..=7), ..
        } => tr(
            lang,
            "The server could not connect to Telegram.",
            "Не удалось подключиться к Telegram.",
        ),
        AlertSinkError::NonZeroExit { code: Some(28), .. } => tr(
            lang,
            "Telegram did not respond in time.",
            "Telegram не ответил вовремя.",
        ),
        _ => tr(
            lang,
            "Check the selected server and try again.",
            "Проверьте выбранный сервер и повторите попытку.",
        ),
    }
    .to_owned()
}

pub(crate) async fn settings_digest_now(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let lang = Locale::from_request(&headers);
    match crate::node_probe_poller::send_digest(&state.inv, true).await {
        Ok(true) => {}
        Ok(false) => return telegram_unavailable(lang),
        Err(error) => {
            let Some(problem) = error.downcast_ref::<AlertSinkError>() else {
                return settings_error(lang);
            };
            return error_resp(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "{} {}",
                    tr(
                        lang,
                        "Telegram digest delivery failed.",
                        "Не удалось отправить сводку в Telegram."
                    ),
                    delivery_problem(lang, problem)
                ),
            );
        }
    }
    if state
        .inv
        .audit("admin", "settings.digest.send", None, None)
        .await
        .is_err()
    {
        tracing::warn!(
            target = "vpnctld::admin::settings_digest_now",
            "could not record the sent digest in the audit log"
        );
    }
    Redirect::to("/admin/settings/notifications#telegram-notifications").into_response()
}

pub(crate) async fn settings_telegram_test(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let lang = Locale::from_request(&headers);
    let sink = match crate::node_probe_poller::build_alert_sink(&state.inv).await {
        Ok(Some(s)) => s,
        Ok(None) => return telegram_unavailable(lang),
        Err(_) => return settings_error(lang),
    };
    let Ok(Some(cfg)) = state.inv.get_telegram_config().await else {
        return settings_error(lang);
    };
    let loc = Locale::from_lang_code(cfg.language.as_deref());
    let time_local = format_local_with_pattern(chrono::Utc::now(), "%d.%m %H:%M");
    let sample = crate::alert_text::RenderedAlert {
        icon: "🟢",
        title: tr(loc, "Telegram connected — vpnctl", "Telegram подключён — vpnctl").to_string(),
        body: tr(
            loc,
            "This is a test message. Alerts will tell you what happened and what you can do.",
            "Это тестовое сообщение. В уведомлениях мы расскажем, что произошло и что вы можете сделать.",
        ).to_string(),
        action: None,
    };
    let text = crate::alert_text::to_telegram_html(&sample, loc, &time_local, false);
    let send_result = sink
        .send_text("test", "info", &text, true)
        .await
        .map_err(|error| delivery_problem(lang, &error));

    let audit_payload = match &send_result {
        Ok(_) => serde_json::json!({"success": true}),
        Err(problem) => serde_json::json!({"success": false, "error": problem}),
    };
    if state
        .inv
        .audit(
            "admin",
            "settings.telegram.test_send",
            None,
            Some(&audit_payload),
        )
        .await
        .is_err()
    {
        tracing::warn!(
            target = "vpnctld::admin::settings_telegram_test",
            success = send_result.is_ok(),
            "could not record the Telegram test in the audit log"
        );
    }
    match send_result {
        Ok(_) => {
            Redirect::to("/admin/settings/notifications#telegram-notifications").into_response()
        }
        Err(problem) => {
            let prefix = tr(
                lang,
                "Telegram test-send failed.",
                "В Telegram не удалось отправить тестовое сообщение.",
            );
            let hint = tr(
                lang,
                "Open the bot in Telegram and press Start. Check the chat ID and «egress» on /admin/settings/notifications.",
                "Откройте бота в Telegram и нажмите «Старт». Проверьте ID чата и поле «выход» на странице /admin/settings/notifications.",
            );
            error_resp(
                StatusCode::BAD_GATEWAY,
                &format!("{prefix} {problem} {hint}"),
            )
        }
    }
}
