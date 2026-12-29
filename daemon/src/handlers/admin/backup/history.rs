use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use vpnctl_inventory::backup::HistoryRetention;

use crate::AppState;
use crate::handlers::admin::helpers::{bad_request, error_resp};
use crate::i18n::{Locale, tr};

// Only the fixed ASCII names and positive decimal ids emitted by the form.
// Reject ambiguous/extra fields even if a client bypasses HTML validation.
fn change(headers: &HeaderMap, body: &[u8]) -> Option<(bool, i64)> {
    let media_type = crate::http_util::single_header(headers, header::CONTENT_TYPE.as_str())?
        .split(';')
        .next()?
        .trim();
    if !media_type.eq_ignore_ascii_case("application/x-www-form-urlencoded") || body.len() > 128 {
        return None;
    }
    let mut action = None;
    let mut confirmed = false;
    for field in std::str::from_utf8(body).ok()?.split('&') {
        let (key, value) = field.split_once('=')?;
        match key {
            "history_enable" | "history_disable" if action.is_none() => {
                let id = value.parse::<i64>().ok()?;
                if id <= 0 || value != id.to_string() {
                    return None;
                }
                action = Some((key == "history_enable", id));
            }
            "restore_confirmed" if !confirmed && value == "yes" => confirmed = true,
            _ => return None,
        }
    }
    action.filter(|(enable, _)| *enable == confirmed)
}

pub(super) async fn submit(state: &AppState, headers: &HeaderMap, body: &[u8]) -> Response {
    let lang = Locale::from_request(headers);
    let Some((enable, id)) = change(headers, body) else {
        return bad_request(tr(
            lang,
            "Use the history form in Settings → Backups and confirm the restore check before enabling cleanup.",
            "Откройте форму очистки истории в разделе «Настройки → Бэкапы». Для включения подтвердите проверку восстановления.",
        ));
    };
    if enable && !state.inventory_backups {
        return super::snapshots_disabled(headers);
    }
    let result = if enable {
        state
            .inv
            .enable_history_retention(id, &vpnctl_inventory::backup_dir_from_env())
            .await
    } else {
        state.inv.disable_history_retention(id).await
    };
    match result {
        Ok(true) => Redirect::to("/admin/settings/backups#history-retention").into_response(),
        Ok(false) => error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "The settings or the checked snapshot changed, or the confirmation expired. Refresh Backups and check a fresh snapshot before enabling cleanup.",
                "Настройки или снимок изменились либо истёк срок подтверждения. Обновите страницу «Бэкапы». Для включения проверьте свежий снимок.",
            ),
        ),
        Err(_) => error_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                lang,
                "Could not save history cleanup settings. Refresh Backups and check the current setting before retrying.",
                "Не удалось сохранить настройки очистки истории. Обновите страницу «Бэкапы» и проверьте текущее состояние перед повтором.",
            ),
        ),
    }
}

pub(crate) fn history_retention_section(
    lang: Locale,
    policy: Option<HistoryRetention>,
    inventory_backups: bool,
) -> Markup {
    html! {
        h2 #history-retention.ed-art-eyebrow style="margin-top: 20px;" {
            (tr(lang, "History older than 90 days", "История старше 90 дней"))
        }
        @if !inventory_backups {
            p.ed-form-hint {
                (tr(lang, "Cleanup is paused because there are no new verified database snapshots.",
                    "Очистка приостановлена. Для неё нужны новые проверенные снимки базы."))
            }
        } @else {
            p.ed-form-hint {
                (tr(lang,
                    "After a successful hourly snapshot check, the panel removes old audit events, completed Suflyor P100 requests and local Telegram delivery records in small batches. Suflyor keeps the current decision. Access, delivery and replay protection records survive. Messages in Telegram and existing backups stay unchanged.",
                    "После успешной проверки часового снимка панель небольшими порциями удаляет старые записи журнала, закрытые заявки Suflyor P100 и местные записи о доставке сообщений Telegram. Сохраняются последнее решение по заявке и сведения, необходимые для доступа, доставки и защиты от повторов. Сообщения в самом Telegram и старые резервные копии останутся без изменений.",
                ))
            }
        }
        @match policy {
            None => p role="alert" {
                (tr(lang, "Could not read the setting. Reload this page.", "Не удалось прочитать настройку. Обновите страницу."))
            },
            Some(policy) if policy.enabled => {
                @if inventory_backups {
                    p { strong { (tr(lang, "Automatic cleanup is on.", "Автоматическая очистка включена.")) } }
                } @else {
                    p { (tr(lang, "The saved setting will resume cleanup if inventory backups are restored.",
                        "При возврате к снимкам базы очистка возобновится по сохранённой настройке.")) }
                }
                form method="post" action="/admin/backup/self-test" {
                    input type="hidden" name="history_disable" value=(policy.revision);
                    button.ed-btn-quiet type="submit" { (tr(lang, "Turn off cleanup", "Отключить очистку")) }
                }
            },
            Some(_) if !inventory_backups => {},
            Some(policy) => {
                p { strong { (tr(lang, "Automatic cleanup is off.", "Автоматическая очистка выключена.")) } }
                @if let Some(check) = policy.confirmation {
                    form method="post" action="/admin/backup/self-test" {
                        input type="hidden" name="history_enable" value=(check);
                        label {
                            input type="checkbox" name="restore_confirmed" value="yes" required;
                            " " (tr(lang,
                                "I reviewed the successful backup check and understand that deleted records can only be recovered from a backup.",
                                "Проверка копии прошла успешно. Я понимаю, что вернуть удалённые записи можно только из резервной копии.",
                            ))
                        }
                        p.ed-form-hint {
                            (tr(lang,
                                "Confirmation expires 15 minutes after the check. The panel will restore the same snapshot to a temporary database before enabling cleanup.",
                                "Подтверждение действует 15 минут после проверки. Перед включением очистки панель проверит восстановление из этого снимка во временной базе.",
                            ))
                        }
                        button.ed-btn-primary type="submit" { (tr(lang, "Enable automatic cleanup", "Включить автоматическую очистку")) }
                    }
                } @else {
                    p.ed-form-hint {
                        (tr(lang,
                            "Create a local snapshot and run the restore self-test. You can enable cleanup only after a check passes without warnings.",
                            "Создайте локальный снимок и нажмите «Проверить снимок». Включить очистку можно после проверки без предупреждений.",
                        ))
                    }
                }
            }
        }
    }
}
