use crate::handlers::admin::icons::icon;
use axum::extract::State;
use axum::http::HeaderMap;
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};

use crate::AppState;
use crate::handlers::admin::helpers::{
    bad_request, format_msk_iso, render_page, set_display_tz_cache, theme_accent_lang,
};
use crate::handlers::admin::legacy::detail_tabs;
use crate::http_util::path_segment_encode;
use vpnctl_core::humanize::format_size_bytes;

use super::backups::settings_disaster_recovery_section;
use super::system::{
    display_setting_field, display_settings_error, settings_geoip_section,
    settings_public_address_section,
};

pub(crate) async fn settings_timezone_set(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> Response {
    let lang = crate::i18n::Locale::from_request(&headers);
    let Some(tz) =
        display_setting_field(&body, "tz").and_then(|name| name.parse::<chrono_tz::Tz>().ok())
    else {
        return bad_request(crate::i18n::tr(
            lang,
            "Choose one timezone from the list.",
            "Выберите один часовой пояс из списка.",
        ));
    };
    // Keep concurrent saves and updates of the process-wide display cache in commit order.
    static SAVE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
    let _guard = SAVE.lock().await;
    if state.inv.set_display_timezone(tz.name()).await.is_err() {
        return display_settings_error(lang);
    }
    set_display_tz_cache(tz);
    Redirect::to("/admin/settings/appearance#timezone-section").into_response()
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SettingsTab {
    Appearance,
    Backups,
    Notifications,
    System,
}

impl SettingsTab {
    fn slug(self) -> &'static str {
        match self {
            SettingsTab::Appearance => "appearance",
            SettingsTab::Backups => "backups",
            SettingsTab::Notifications => "notifications",
            SettingsTab::System => "system",
        }
    }
}

pub(crate) async fn settings(headers: HeaderMap, State(state): State<AppState>) -> Markup {
    settings_render(headers, state, SettingsTab::Appearance).await
}

pub(crate) async fn settings_backups(headers: HeaderMap, State(state): State<AppState>) -> Markup {
    settings_render(headers, state, SettingsTab::Backups).await
}

pub(crate) async fn settings_notifications(
    headers: HeaderMap,
    State(state): State<AppState>,
) -> Markup {
    settings_render(headers, state, SettingsTab::Notifications).await
}

pub(crate) async fn settings_system(headers: HeaderMap, State(state): State<AppState>) -> Markup {
    settings_render(headers, state, SettingsTab::System).await
}

async fn settings_render(headers: HeaderMap, state: AppState, tab: SettingsTab) -> Markup {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let deploy_key_path = crate::app::deploy_key_path();
    let deploy_pubkey = crate::ssh_subprocess::read_public_key(&deploy_key_path);

    let public_base_url = state
        .inv
        .get_public_base_url()
        .await
        .map_err(|e| e.to_string());
    let backup_dir = vpnctl_inventory::backup_dir_from_env();
    let snapshots = vpnctl_inventory::list_snapshots(&backup_dir).map_err(|e| e.to_string());

    let history_policy = if tab == SettingsTab::Backups {
        state.inv.history_retention().await.ok()
    } else {
        None
    };
    let last_self_test = state
        .inv
        .recent_audit_paginated(1, 0, None, Some("backup.self_test"), None, None)
        .await
        .ok()
        .and_then(|rows| rows.into_iter().next());

    let display_tz_current = state.inv.get_display_timezone().await;

    let (telegram_cfg, servers_for_proxy_dropdown) = match (
        state.inv.get_telegram_config().await,
        state.inv.list_scheduled_servers().await,
    ) {
        (Ok(cfg), Ok(servers)) => (cfg, servers),
        _ => (None, Vec::new()),
    };
    let route = telegram_cfg
        .as_ref()
        .and_then(|cfg| cfg.proxy_via_server_id.as_deref());
    let unavailable = route.filter(|id| !servers_for_proxy_dropdown.iter().any(|s| s.id.0 == *id));
    let valid_token = telegram_cfg
        .as_ref()
        .and_then(|cfg| cfg.token.as_deref())
        .is_some_and(crate::alert_sink::valid_telegram_bot_token);
    let valid_chat = telegram_cfg
        .as_ref()
        .and_then(|cfg| cfg.chat_id.as_deref())
        .is_some_and(crate::alert_sink::valid_telegram_chat_id);
    let telegram_configured = valid_token && valid_chat && unavailable.is_none();

    let geo_loaded = tab == SettingsTab::System && state.geo.ready().await.is_loaded();
    let body = html! {
            div.ed-art-eyebrow { (crate::i18n::t(lang, crate::i18n::K::PageSettings)) }
            h1.ed-art-h1 {
                (crate::i18n::tr(lang, "fleet ", "Управление "))
                em { (crate::i18n::tr(lang, "controls", "панелью")) }
            }
            p.ed-art-deck {
                (crate::i18n::tr(
                    lang,
                    "Configure the admin panel, backups, notifications and system settings here.",
                    "Здесь можно настроить панель управления, резервное копирование, уведомления и параметры системы.",
                ))
            }

    (detail_tabs("/admin/settings", tab.slug(), &[("appearance", crate::i18n::tr(lang, "Appearance", "Внешний вид")), ("backups", crate::i18n::tr(lang, "Backups", "Бэкапы")), ("notifications", crate::i18n::tr(lang, "Notifications", "Уведомления")), ("system", crate::i18n::tr(lang, "System", "Система"))], lang))
    @if tab == SettingsTab::Appearance {
            @let t = |en, ru| crate::i18n::tr(lang, en, ru);
            h2.ed-art-eyebrow style="margin-top: 14px;" { (t("Appearance — theme + accent", "Внешний вид — тема и цвет")) }
            p.ed-form-hint style="margin-bottom: 12px;" {
                (t(
                    "Choose a background theme and an accent colour. This browser remembers your choices in cookies.",
                    "Выберите тему оформления и цвет выделения. Этот браузер сохранит ваш выбор в файлах cookie.",
                ))
            }
            (crate::handlers::admin::legacy::shell::tweaks_inline(&theme, &accent, lang))

            div.ed-rule {}
            div #timezone-section {
                h2.ed-art-eyebrow { (t("Display timezone", "Часовой пояс панели")) }
                @if let Ok(current) = &display_tz_current {
                    p.ed-form-hint id="timezone-help" style="margin-bottom: 12px;" {
                        (t(
                            "Choose the timezone for dates and times in the panel. It applies to all browsers the next time they load a page. Daylight saving time is automatic.",
                            "Выберите часовой пояс для дат и времени в панели. Во всех браузерах изменения появятся при следующей загрузке страницы. Переход на летнее время учитывается автоматически.",
                        ))
                    }
                    form.ed-form-inline method="post" action="/admin/settings/timezone" {
                        label.ed-form-label for="admin-timezone" { (t("Timezone", "Часовой пояс")) }
                        @let common_tzs: &[&str] = &[
                            "UTC",
                            "Europe/Moscow",
                            "Europe/London",
                            "Europe/Berlin",
                            "Europe/Helsinki",
                            "Europe/Istanbul",
                            "Asia/Dubai",
                            "Asia/Tbilisi",
                            "Asia/Bangkok",
                            "Asia/Shanghai",
                            "Asia/Tokyo",
                            "America/New_York",
                            "America/Los_Angeles",
                        ];
                        @let other_tzs: Vec<_> = chrono_tz::TZ_VARIANTS.iter()
                            .map(|zone| zone.name())
                            .filter(|name| !common_tzs.contains(name))
                            .collect();
                        select.ed-field #admin-timezone name="tz" aria-describedby="timezone-help"
                               style="flex: 0 1 20rem; min-inline-size: 0; max-inline-size: 100%;" {
                            @for (label, zones) in [
                                (t("Suggested", "Рекомендуемые"), common_tzs),
                                (t("Other timezones", "Другие часовые пояса"), other_tzs.as_slice()),
                            ] {
                                optgroup label=(label) {
                                    @for &tz in zones {
                                        @if tz == current.as_str() {
                                            option value=(tz) selected="selected" { (tz) }
                                        } @else {
                                            option value=(tz) { (tz) }
                                        }
                                    }
                                }
                            }
                        }
                        button.ed-btn-primary type="submit" {
                            (icon("save")) (t("save", "сохранить"))
                        }
                    }
                } @else {
                    p role="alert" style="color: var(--red);" {
                        (t(
                            "Could not read the timezone. Reload the page and try again.",
                            "Не удалось прочитать часовой пояс. Обновите страницу и повторите попытку.",
                        ))
                    }
                }
            }
    }
    @if tab == SettingsTab::Backups {
            h2 #backups-section.ed-art-eyebrow style="margin-top: 14px;" {
                (crate::i18n::tr(lang, "Backups — inventory snapshots", "Резервные копии базы данных"))
            }
            @if state.inventory_backups {
                p.ed-form-hint {
                    (crate::i18n::tr(lang, "Every hour vpnctld saves a SQLite snapshot of the database (default path ", "Каждый час vpnctld сохраняет снимок базы SQLite (по умолчанию "))
                    span.ed-mono { "/var/lib/vpnctl/inv.db" }
                    (crate::i18n::tr(lang, ") in ", ") в каталоге "))
                    span.ed-mono { (backup_dir.display()) }
                    "."
                }
            } @else {
                section #configuration-only {
                    strong { (crate::i18n::tr(lang, "Configuration only", "Только настройки")) }
                    p.ed-form-hint {
                        (crate::i18n::tr(lang,
                            "Hourly and manual database snapshots are off. The separate encrypted configuration archive cannot restore users, subscription links or history. This panel does not check the archive.",
                            "Часовые и ручные снимки базы отключены. Из отдельной зашифрованной копии настроек нельзя восстановить пользователей, ссылки подписок и историю. Панель не проверяет эту копию."))
                    }
                }
            }
            div.ed-alert.ed-alert--warn id="snapshot-download-warning" {
                strong { (crate::i18n::tr(lang, "Downloaded snapshots are not encrypted.", "Скачанный снимок не зашифрован.")) }
                (crate::i18n::tr(
                    lang,
                    " They contain access keys and subscription tokens. Encrypt the file before transferring it and restrict access to it.",
                    " В нём есть ключи доступа и токены подписок. Ограничьте доступ к файлу и зашифруйте его перед передачей.",
                ))
            }
            @if state.inventory_backups {
                p.ed-form-hint {
                    (crate::i18n::tr(
                        lang,
                        "Off-site is operator-driven only for snapshots you download here. A separate service creates encrypted archives and sends them to the configured destinations. ",
                        "Скачанные снимки вы переносите в другое хранилище самостоятельно. Зашифрованные архивы создаёт и отправляет отдельная служба. ",
                    ))
                    a href="#disaster-recovery" { (crate::i18n::tr(lang, "How to restore from an archive", "Как восстановить систему из архива")) }
                }
                div.ed-form-actions style="margin: 14px 0 6px;" {
                    form method="post" action="/admin/backup/snapshot" style="min-inline-size: 0; max-inline-size: 100%;" {
                        button type="submit"
                               title=(crate::i18n::tr(
                                   lang,
                                   "Create an extra local SQLite snapshot without changing the hourly schedule.",
                                   "Создать дополнительный локальный снимок SQLite. Расписание останется прежним.",
                               ))
                               class="ed-abtn ed-abtn--secondary ed-abtn--lg" {
                            (icon("archive")) (crate::i18n::tr(lang, "snapshot now", "Создать снимок"))
                        }
                    }
                    (super::backups::snapshot_check_form(lang))
                }
                p #snapshot-check-scope.ed-form-hint style="margin-bottom: 14px;" {
                    (crate::i18n::tr(
                        lang,
                        "The check uses a temporary copy of the latest local snapshot. It does not replace the live database, test encrypted archives or confirm that the whole system can be restored.",
                        "Проверка идёт на временной копии последнего локального снимка. Она не заменяет рабочую базу, не проверяет зашифрованные архивы и не подтверждает, что всю систему удастся восстановить.",
                    ))
                }
            }
            @match snapshots {
                Ok(list) if list.is_empty() && !state.inventory_backups => {
                    p.ed-form-hint { (crate::i18n::tr(lang, "No previous database snapshots.", "Прежних снимков базы нет.")) }
                }
                Ok(list) if list.is_empty() => {
                    p.ed-form-hint {
                        (crate::i18n::tr(
                            lang,
                            "No snapshots yet. The first one is scheduled about a minute after vpnctld starts. To check a snapshot sooner, select ",
                            "Снимков пока нет. Первый снимок запланирован через минуту после запуска vpnctld. Чтобы начать проверку раньше, нажмите ",
                        ))
                        b { (crate::i18n::tr(lang, "snapshot now", "Создать снимок")) }
                        (crate::i18n::tr(lang, ", then run the check.", ", затем проверьте снимок."))
                    }
                }
                Ok(list) => {
                    div style="max-height: 360px; overflow-y: auto; border: 1px solid var(--rule);" {
                        table style="width: 100%; border-collapse: collapse; font-family: var(--mono); font-size: 11px;" {
                            thead style="position: sticky; top: 0; background: var(--paper); z-index: 1;" {
                                tr {
                                    th style="text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--rule); color: var(--mute); font-weight: normal; letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" {
                                        (crate::i18n::tr(lang, "created", "дата создания"))
                                    }
                                    th style="text-align: right; padding: 6px 8px; border-bottom: 1px solid var(--rule); color: var(--mute); font-weight: normal; letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" {
                                        (crate::i18n::tr(lang, "size", "размер"))
                                    }
                                    th style="text-align: left; padding: 6px 8px; border-bottom: 1px solid var(--rule); color: var(--mute); font-weight: normal; letter-spacing: 0.10em; text-transform: uppercase; font-size: 10px;" {
                                        (crate::i18n::tr(lang, "action", "действие"))
                                    }
                                }
                            }
                            tbody {
                                @for snap in list.iter().take(60) {
                                    @let created = crate::handlers::admin::backup::validate_download_name(&snap.file_name, lang).ok();
                                    tr {
                                        td style="padding: 4px 8px; border-bottom: 1px dotted var(--rule);" {
                                            @match created {
                                                Some(ts) => (format_msk_iso(ts)),
                                                None => span.ed-grid__mut
                                                    title=(crate::i18n::tr(
                                                        lang,
                                                        "This filename does not match the snapshot format.",
                                                        "Имя файла не соответствует формату снимка.",
                                                    )) {
                                                    (snap.file_name)
                                                },
                                            }
                                        }
                                        td style="padding: 4px 8px; border-bottom: 1px dotted var(--rule); text-align: right; color: var(--soft);" {
                                            (format_size_bytes(snap.size_bytes))
                                        }
                                        td style="padding: 4px 8px; border-bottom: 1px dotted var(--rule);" {
                                            @if created.is_some() {
                                                a href=(format!("/admin/backup/download/{}", path_segment_encode(&snap.file_name)))
                                                   download=(&snap.file_name)
                                                   aria-describedby="snapshot-download-warning"
                                                   title=(crate::i18n::tr(
                                                       lang,
                                                       "Download this unencrypted SQLite snapshot",
                                                       "Скачать незашифрованный снимок SQLite",
                                                   ))
                                                   style="color: var(--ink); text-decoration: underline;" {
                                                    (icon("download")) (crate::i18n::tr(lang, "download", "скачать"))
                                                }
                                            } @else {
                                                (crate::i18n::tr(lang, "Unavailable", "Недоступно"))
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    @if list.len() > 60 {
                        p.ed-form-hint style="margin-top: 8px;" {
                            (crate::i18n::tr(lang, "Showing the latest 60 snapshots. Older snapshots hidden: ", "Показаны последние 60 снимков. Скрыто более ранних снимков: "))
                            (list.len() - 60)
                        }
                    }
                }
                Err(_) => {
                    p.ed-form-hint style="color: var(--red);" {
                        (crate::i18n::tr(lang, "Could not list snapshots in ", "Не удалось получить список снимков в каталоге "))
                        span.ed-mono { (backup_dir.display()) }
                        (crate::i18n::tr(
                            lang,
                            ". Check that vpnctld can read this directory, then ",
                            ". Убедитесь, что vpnctld может читать каталог, затем ",
                        ))
                        a href="/admin/settings/backups#backups-section" { (crate::i18n::tr(lang, "refresh the list", "обновите список")) }
                        "."
                    }
                }
            }

            (crate::handlers::admin::backup::history_retention_section(lang, history_policy, state.inventory_backups))
            @if state.inventory_backups {
                (settings_disaster_recovery_section(lang, last_self_test.as_ref()))
            }

    }
    @if tab == SettingsTab::Notifications {
        @let t = |en, ru| crate::i18n::tr(lang, en, ru);
        @let revision = telegram_cfg.as_ref().and_then(|cfg| {
            super::telegram::telegram_revision(&state.admin_session_secret, cfg)
        });
        section aria-labelledby="telegram-notifications" style="max-inline-size: 760px; min-width: 0; overflow-wrap: anywhere;" {
            div #telegram-notifications.ed-art-eyebrow style="margin-top: 14px;" {
                (t("Notifications — Telegram bot", "Уведомления — Telegram-бот"))
            }
            @if let (Some(cfg), Some(revision)) = (&telegram_cfg, revision) {
                p.ed-form-hint style="margin: 6px 0 12px;" {
                    (t(
                        "Get alerts about server problems and a daily summary in one Telegram chat. Create a bot with @BotFather, then open your bot and press Start.",
                        "Получайте сообщения о проблемах на серверах и ежедневную сводку в одном чате Telegram. Создайте бота через @BotFather, затем откройте своего бота и нажмите «Старт».",
                    ))
                }
                p role="status" style="margin: 0 0 12px;" {
                    (t("Status: ", "Статус: "))
                    @if let Some(id) = unavailable {
                        b style="color: var(--red);" { (t("disabled", "выключено")) }
                        (t(". The saved server ", ". Сохранённый сервер ")) b { (id) }
                        (t(
                            " is unavailable. Choose another server or direct delivery and save.",
                            " недоступен. Выберите другой сервер или отправку напрямую и сохраните настройки.",
                        ))
                    } @else if telegram_configured {
                        b { (t("enabled", "включено")) }
                        (t(" · chat ", " · чат ")) (cfg.chat_id.as_deref().unwrap_or(""))
                    } @else if cfg.is_enabled() {
                        b style="color: var(--red);" { (t("disabled", "выключено")) }
                        (t(
                            ". Check the saved token and chat ID before sending messages.",
                            ". Проверьте сохранённый токен и ID чата перед отправкой сообщений.",
                        ))
                    } @else if cfg.token.is_some() || cfg.chat_id.is_some() {
                        b style="color: var(--red);" { (t("partial configuration", "настройка не завершена")) }
                        @if cfg.token.is_none() {
                            (t(". Bot token missing. Enter it and save to enable alerts.", ". Укажите токен бота и сохраните настройки, чтобы включить уведомления."))
                        } @else {
                            (t(" — chat-id missing. Enter it and save to enable alerts.", ". Укажите ID чата и сохраните настройки, чтобы включить уведомления."))
                        }
                    } @else {
                        b { (t("disabled", "выключено")) }
                        (t(". Fill in both fields and save to enable alerts.", ". Заполните оба поля и сохраните настройки, чтобы включить уведомления."))
                    }
                }

                form.ed-form method="post" action="/admin/settings/telegram" {
                    input type="hidden" name="intent" value="save";
                    input type="hidden" name="revision" value=(revision.as_str());
                    div.ed-form-grid {
                        div.ed-form-row {
                            label for="telegram_bot_token" class="ed-form-label" { (t("bot token", "bot-токен")) }
                            input.ed-field type="password" id="telegram_bot_token" name="telegram_bot_token"
                                autocomplete="off" autocapitalize="none" spellcheck="false"
                                aria-describedby="telegram-token-help"
                                placeholder=(if valid_token {
                                    t("Token saved", "Токен сохранён")
                                } else {
                                    t("Token from @BotFather", "Токен от @BotFather")
                                });
                            p.ed-form-hint #telegram-token-help {
                                @if valid_token {
                                    (t("Saved token ", "Сохранённый токен ")) span.ed-mono { "••••" (cfg.token_last4()) }
                                    (t(
                                        ". To keep the token, leave this field blank even if the chat ID is empty. Enter a new token to replace it.",
                                        ". Чтобы сохранить токен, оставьте это поле пустым, даже если ID чата не указан. Для замены введите новый токен.",
                                    ))
                                } @else {
                                    (t("Paste the token from @BotFather. Keep it private.", "Вставьте токен от @BotFather. Никому его не передавайте."))
                                }
                            }
                        }
                        div.ed-form-row {
                            label for="telegram_chat_id" class="ed-form-label" { "chat-id" }
                            input.ed-field type="text" id="telegram_chat_id" name="telegram_chat_id"
                                value=(cfg.chat_id.as_deref().unwrap_or("")) autocomplete="off" autocapitalize="none" spellcheck="false"
                                aria-describedby="telegram-chat-help" placeholder="123456789 / @channel";
                            p.ed-form-hint #telegram-chat-help {
                                (t(
                                    "Enter the numeric ID of a chat or group, or a public @channel name. For your own ID, message @userinfobot.",
                                    "Укажите числовой ID чата или группы либо имя публичного канала с @. Чтобы узнать свой ID, напишите @userinfobot.",
                                ))
                            }
                        }
                        div.ed-form-row.ed-form-row--wide style="grid-template-columns: minmax(0, 1fr);" {
                            label for="proxy_via_server_id" class="ed-form-label" { (t("egress", "выход")) }
                            select.ed-field name="proxy_via_server_id" id="proxy_via_server_id" aria-describedby="telegram-route-help" {
                                @if let Some(id) = unavailable {
                                    option value=(id) selected disabled {
                                        (id) (t(" (unavailable)", " (недоступен)"))
                                    }
                                }
                                option value="" selected[route.is_none()] {
                                    (t("direct (local network)", "напрямую (локальная сеть)"))
                                }
                                @for s in &servers_for_proxy_dropdown {
                                    option value=(s.id.0) selected[route == Some(s.id.0.as_str())] {
                                        (t("via server: ", "через сервер: ")) (s.id.0) " (" (s.address) ")"
                                    }
                                }
                            }
                            p.ed-form-hint #telegram-route-help {
                                @if servers_for_proxy_dropdown.is_empty() {
                                    @if unavailable.is_none() {
                                        (t("No servers in inventory yet. ", "Вы ещё не добавили серверы. "))
                                    }
                                    (t("For delivery through a server, ", "Для отправки через сервер "))
                                    a href="/admin/servers" {
                                        (t("add a server", "добавьте сервер"))
                                    }
                                    (t(" and select it here.", " и выберите его здесь."))
                                } @else {
                                    (t(
                                        "If Telegram is unreachable directly, choose a server that can reach it.",
                                        "Если Telegram недоступен напрямую, выберите сервер с доступом к Telegram.",
                                    ))
                                }
                            }
                        }
                    }
                    div.ed-form-actions {
                        button.ed-btn-primary type="submit" {
                            (icon("save")) (crate::i18n::t(lang, crate::i18n::K::BtnSave))
                        }
                        p.ed-form-hint {
                            (t(
                                "You can save the settings in stages. Clearing the chat ID pauses messages and keeps the token.",
                                "Настройки можно сохранять по частям. Если вы очистите ID чата и сохраните настройки, сообщения перестанут приходить, а токен сохранится.",
                            ))
                        }
                    }
                }

                @if telegram_configured {
                    p.ed-form-hint {
                        (t(
                            "Critical failures and new SSH key warnings arrive immediately. The summary groups network checks by server. SSH warnings wait while recent VPN traffic is visible.",
                            "Критические сбои и новые предупреждения о ключах SSH приходят сразу. Проверки сети собраны в сводке по серверам. Пока виден свежий трафик VPN, сбои управления по SSH остаются в сводке.",
                        ))
                    }
                    p.ed-form-hint style="margin: 16px 0 8px;" {
                        (t(
                            "These buttons use the saved settings. Send a test message to check delivery or get today's summary now.",
                            "Кнопки используют сохранённые настройки. Отправьте тестовое сообщение для проверки или получите сегодняшнюю сводку сразу.",
                        ))
                    }
                    div.ed-form-actions {
                        form method="post" action="/admin/settings/telegram/test" {
                            button.ed-btn-quiet type="submit" {
                                (icon("send")) (t("send test message", "отправить тестовое сообщение"))
                            }
                        }
                        form method="post" action="/admin/settings/digest-now" {
                            button.ed-btn-quiet type="submit" {
                                (icon("send")) (t("send digest now", "отправить сводку сейчас"))
                            }
                        }
                    }
                } @else if unavailable.is_none() {
                    p.ed-form-hint style="margin-top: 10px;" {
                        (t(
                            "The Test-send button appears after both fields are saved with valid values.",
                            "Когда вы сохраните действующий токен и ID чата, появится кнопка проверки.",
                        ))
                    }
                }

                @if cfg.token.is_some() || cfg.chat_id.is_some() || route.is_some() {
                    form.ed-form-actions method="post" action="/admin/settings/telegram" style="margin-top: 18px;" {
                        input type="hidden" name="intent" value="disable";
                        input type="hidden" name="revision" value=(revision.as_str());
                        button.ed-btn.ed-btn--danger type="submit" aria-describedby="telegram-disable-help" {
                            (t("Disable Telegram", "Отключить Telegram"))
                        }
                        p.ed-form-hint #telegram-disable-help {
                            (t(
                                "To disable Telegram, use this button. It removes the saved token, chat ID and server selection.",
                                "Чтобы отключить Telegram, нажмите эту кнопку. Она удалит сохранённый токен и ID чата и сбросит выбор сервера.",
                            ))
                        }
                    }
                }

                @let notif_lang = crate::i18n::Locale::from_lang_code(cfg.language.as_deref());
                div.ed-art-eyebrow style="margin: 20px 0 8px;" {
                    (t("Alert language", "Язык уведомлений"))
                }
                div.ed-form-actions {
                    @for (code, label, active) in [
                        ("ru", "Русский", notif_lang == crate::i18n::Locale::Ru),
                        ("en", "English", notif_lang == crate::i18n::Locale::En),
                    ] {
                        form method="post" action="/admin/settings/notification-language" {
                            input type="hidden" name="language" value=(code);
                            button type="submit" disabled[active] aria-pressed=(if active { "true" } else { "false" })
                                class=(if active { "ed-btn-primary" } else { "ed-btn-quiet" }) {
                                (icon("languages")) (label)
                            }
                        }
                    }
                    p.ed-form-hint {
                        (t(
                            "Choosing a language saves it immediately for Telegram messages only.",
                            "Язык сохранится сразу после выбора. Он меняется только для сообщений в Telegram.",
                        ))
                    }
                }
            } @else {
                p role="alert" style="color: var(--red);" {
                    (t(
                        "Could not load notification settings. Reload the page and try again.",
                        "Не удалось загрузить настройки уведомлений. Обновите страницу и повторите попытку.",
                    ))
                }
            }
        }
    }
    @if tab == SettingsTab::System {
            @let t = |en, ru| crate::i18n::tr(lang, en, ru);
            @let interval = |seconds: u64| {
                if seconds.is_multiple_of(60) {
                    format!("{} {}", seconds / 60, t("min", "мин"))
                } else {
                    format!("{seconds} {}", t("sec", "с"))
                }
            };
            h2.ed-art-eyebrow { (t("System", "Система")) }
            @let row_heading = "width: 160px; padding: 5px 8px; vertical-align: baseline; text-align: left; font-weight: 500; overflow-wrap: anywhere;";
            @let divided_heading = format!("{row_heading} border-bottom: 1px solid var(--paper-3);");
            table.ed-feed tabindex="0" aria-label=(t("System settings", "Настройки системы")) style="margin: 8px 0 16px;" {
                tbody {
                    tr {
                        th.ed-grid__mut scope="row" style=(divided_heading) { (t("Server check interval", "Интервал проверки серверов")) }
                        td { b { (interval(crate::config::parse_positive_secs("VPNCTLD_NODE_PROBE_INTERVAL_SECS", 600))) } }
                        td.ed-mono.ed-grid__mut.ed-grid__sm { "VPNCTLD_NODE_PROBE_INTERVAL_SECS" }
                    }
                    tr {
                        th.ed-grid__mut scope="row" style=(divided_heading) { (t("Traffic polling interval", "Интервал сбора статистики трафика")) }
                        td { b { (interval(crate::clash_poller::poll_interval_secs())) } }
                        td.ed-mono.ed-grid__mut.ed-grid__sm { "VPNCTLD_POLL_INTERVAL_SECS" }
                    }
                    tr id="system-telegram" {
                        th.ed-grid__mut scope="row" style=(divided_heading) { (t("Telegram configuration", "Настройка Telegram")) }
                        td {
                            @if telegram_cfg.is_none() {
                                b style="color: var(--red);" { (t("Could not read settings", "Не удалось прочитать настройки")) }
                            } @else if unavailable.is_some() {
                                b style="color: var(--red);" { (t("Selected server unavailable", "Выбранный сервер недоступен")) }
                            } @else if telegram_configured {
                                b style="color: var(--green);" { (t("Configured", "Настроено")) }
                            } @else if telegram_cfg.as_ref().is_some_and(|cfg| cfg.token.is_some() || cfg.chat_id.is_some()) {
                                b style="color: var(--red);" { (t("Check bot and chat settings", "Проверьте настройки бота и чата")) }
                            } @else {
                                b.ed-grid__mut { (t("Not configured", "Не настроено")) }
                            }
                        }
                        td.num.ed-grid__mut.ed-grid__sm {
                            a href="/admin/settings/notifications" style="color: var(--acc);" {
                                (icon("settings-2")) (t("Notifications", "Уведомления"))
                            }
                        }
                    }
                    tr {
                        th.ed-grid__mut scope="row" style=(row_heading) { (t("Request limits", "Ограничения частоты запросов")) }
                        td.ed-grid__sm {
                            (t(
                                "The service limits requests by subscription or device. A separate limit applies to client IP addresses, except for known VPN exit addresses.",
                                "Служба ограничивает частоту запросов для каждой подписки или устройства. Отдельный лимит по IP не действует для известных выходных адресов VPN.",
                            ))
                        }
                        td.ed-mono.ed-grid__mut.ed-grid__sm { "/sub · /api/v1/app/config" }
                    }
                }
            }

            div.ed-rule {}
            (settings_public_address_section(public_base_url.as_ref().map(|v| v.as_deref()).map_err(String::as_str), lang))

            div.ed-rule {}
            (settings_geoip_section(lang, geo_loaded))

            div.ed-rule {}
            h2 #deploy-ssh-key.ed-art-eyebrow {
                (t("Deploy SSH key", "SSH-ключ панели"))
            }
            p.ed-form-hint {
                (t(
                    "The panel uses this key to apply settings to VPN servers. Configured private key path",
                    "Панель использует этот ключ для применения настроек на VPN-серверах. Путь к закрытому ключу в настройках",
                ))
                " · " span.ed-mono { (deploy_key_path.display()) }
            }
            @match deploy_pubkey {
                Ok(pk) if !pk.is_empty() => {
                    pre.ed-mono style="font-size: 12px; padding: 12px 14px; background: var(--paper); border: 1px solid var(--rule); white-space: pre-wrap;" {
                        (pk)
                    }
                    p.ed-form-hint {
                        (t("To check access, select a server in ", "Чтобы проверить доступ, выберите сервер в разделе "))
                        a href="/admin/servers" { (t("Servers", "«Серверы»")) }
                        (t(
                            " and open Setup. Select “Check key and save”. If the public key is missing on that server, install it on the same tab.",
                            " и откройте вкладку «Настройка». Нажмите «Проверить ключ и сохранить». Если на сервере нет открытого ключа панели, установите его на той же вкладке.",
                        ))
                    }
                }
                _ => {
                    p role="alert" style="color: var(--red);" {
                        (t("Could not read a public key from ", "Не удалось прочитать открытый ключ из файла "))
                        span.ed-mono { (crate::ssh_subprocess::public_key_path(&deploy_key_path).display()) }
                        (t(
                            ". Check that the file exists, contains the public key and is readable by vpnctld. Then reload the page.",
                            ". Убедитесь, что файл существует, содержит открытый ключ и доступен службе vpnctld для чтения. Затем обновите страницу.",
                        ))
                    }
                }
            }
    }
        };
    render_page(&state, "settings", &theme, &accent, lang, body).await
}
