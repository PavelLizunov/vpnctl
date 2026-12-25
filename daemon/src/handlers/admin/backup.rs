use crate::handlers::admin::audit::sanitize_header_filename;
use crate::handlers::admin::icons::icon;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use vpnctl_inventory::{CheckResult, CheckStatus, SelfTestReport};

use super::helpers::{
    bad_request, error_resp, internal_error, not_found, render_page, theme_accent_lang,
};
use crate::AppState;
use crate::i18n::{Locale, tr};

pub(crate) async fn backup_snapshot_now(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let backup_dir = vpnctl_inventory::backup_dir_from_env();
    let snapshot_result = vpnctl_inventory::snapshot_now(&state.inv, &backup_dir).await;
    let snapshot_path: Option<String> = snapshot_result
        .as_ref()
        .ok()
        .map(|p| p.display().to_string());
    let snapshot_err: Option<String> = snapshot_result.as_ref().err().map(|e| e.to_string());

    if let Err(e) = state
        .inv
        .audit(
            "admin",
            "backup.snapshot",
            None,
            Some(&serde_json::json!({
                "trigger": "manual",
                "snapshot_path": snapshot_path,
                "snapshot_err": snapshot_err,
            })),
        )
        .await
    {
        tracing::warn!(
            target = "vpnctld::backup",
            error = %e,
            "audit write failed for manual backup.snapshot"
        );
    }
    if let Err(e) = snapshot_result {
        tracing::error!(target = "vpnctld::backup", error = %e, "manual snapshot failed");
        return error_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                Locale::from_request(&headers),
                "Could not create a local snapshot. Check free space and write access to the backup folder for vpnctld, then select “snapshot now” again.",
                "Не удалось создать локальный снимок. Проверьте свободное место и права vpnctld на запись в каталог снимков. Затем снова нажмите «Создать снимок».",
            ),
        );
    }
    Redirect::to("/admin/settings/backups#backups-section").into_response()
}

pub(crate) async fn backup_download(Path(name): Path<String>, headers: HeaderMap) -> Response {
    let lang = Locale::from_request(&headers);
    if !is_safe_snapshot_name(&name) {
        return bad_request(tr(
            lang,
            "Invalid snapshot name. Open Settings → Backups and use the download link in the snapshot list.",
            "Неверное имя снимка. Откройте «Настройки → Бэкапы» и нажмите «скачать» в строке нужного снимка.",
        ));
    }
    let backup_dir = vpnctl_inventory::backup_dir_from_env();
    let path = backup_dir.join(&name);
    let canon_dir = match std::fs::canonicalize(&backup_dir) {
        Ok(p) => p,
        Err(e) => return download_error(&headers, e),
    };
    let canon_path = match std::fs::canonicalize(&path) {
        Ok(p) => p,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return not_found(tr(
                lang,
                "Snapshot not found. Refresh Settings → Backups and choose an available snapshot.",
                "Снимок не найден. Обновите страницу «Настройки → Бэкапы» и выберите доступный снимок.",
            ));
        }
        Err(e) => return download_error(&headers, e),
    };
    if !canon_path.starts_with(&canon_dir) {
        return bad_request(tr(
            lang,
            "This link points outside the backup folder. Choose another snapshot in Settings → Backups.",
            "Ссылка ведёт за пределы каталога снимков. Выберите другой снимок в разделе «Настройки → Бэкапы».",
        ));
    }
    let bytes = match std::fs::read(&canon_path) {
        Ok(b) => b,
        Err(e) => return download_error(&headers, e),
    };
    let mut resp = (StatusCode::OK, bytes).into_response();
    let headers = resp.headers_mut();
    if let Ok(v) = HeaderValue::from_str("application/octet-stream") {
        headers.insert(header::CONTENT_TYPE, v);
    }
    let safe_name = sanitize_header_filename(&name);
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

fn download_error(headers: &HeaderMap, error: std::io::Error) -> Response {
    let lang = Locale::from_request(headers);
    // Keep the established opaque 500 body for English plain-text download clients.
    if lang == Locale::En
        && !headers
            .get(header::ACCEPT)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|accept| accept.contains("text/html"))
    {
        return internal_error(anyhow::Error::new(error));
    }
    tracing::error!(target = "vpnctld::backup", %error, "snapshot download failed");
    error_resp(
        StatusCode::INTERNAL_SERVER_ERROR,
        tr(
            lang,
            "Could not read the snapshot. Refresh Settings → Backups and try downloading an available snapshot again.",
            "Не удалось прочитать снимок. Обновите страницу «Настройки → Бэкапы» и повторите скачивание доступного снимка.",
        ),
    )
}

fn latest_snapshot(
    dir: &std::path::Path,
    lang: Locale,
) -> Result<vpnctl_inventory::SnapshotInfo, Response> {
    let snapshots = vpnctl_inventory::list_snapshots(dir).map_err(|error| {
        tracing::error!(target = "vpnctld::backup", %error, "could not list snapshots for self-test");
        error_resp(
            StatusCode::INTERNAL_SERVER_ERROR,
            tr(
                lang,
                "Could not list local snapshots. Check that vpnctld can read the backup folder, then select “run restore self-test” again.",
                "Не удалось получить список локальных снимков. Проверьте права vpnctld на чтение каталога снимков и снова нажмите «Проверить снимок».",
            ),
        )
    })?;
    snapshots.into_iter().next().ok_or_else(|| {
        error_resp(
            StatusCode::CONFLICT,
            tr(
                lang,
                "No local snapshots yet. Open /admin/settings/backups and select “snapshot now”, then “run restore self-test”.",
                "Локальных снимков пока нет. Откройте «Настройки → Бэкапы» (/admin/settings/backups), нажмите «Создать снимок», затем «Проверить снимок».",
            ),
        )
    })
}

pub(crate) async fn backup_self_test(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    let (theme, accent, lang) = theme_accent_lang(&headers);
    let latest = match latest_snapshot(&vpnctl_inventory::backup_dir_from_env(), lang) {
        Ok(snapshot) => snapshot,
        Err(response) => return response,
    };
    let verify_result = vpnctl_inventory::verify_snapshot(&latest.path).await;
    match &verify_result {
        Ok(report) => {
            if let Err(e) = state
                .inv
                .audit(
                    "admin",
                    "backup.self_test",
                    Some(&latest.file_name),
                    Some(&serde_json::json!({
                        "snapshot_path": &report.snapshot_path,
                        "snapshot_age_seconds": report.snapshot_age_seconds,
                        "overall": report.overall.label(),
                        "duration_ms": report.duration_ms,
                        "user_count": report.user_count,
                        "server_count": report.server_count,
                        "grant_count": report.grant_count,
                    })),
                )
                .await
            {
                tracing::warn!(
                    target = "vpnctld::backup",
                    error = %e,
                    "audit write failed for backup.self_test"
                );
            }
        }
        Err(err) => {
            if let Err(e) = state
                .inv
                .audit(
                    "admin",
                    "backup.self_test",
                    Some(&latest.file_name),
                    Some(&serde_json::json!({
                        "overall": "error",
                        "error": err.to_string(),
                    })),
                )
                .await
            {
                tracing::warn!(
                    target = "vpnctld::backup",
                    error = %e,
                    "audit write failed for backup.self_test (err branch)"
                );
            }
        }
    }

    let report = match verify_result {
        Ok(r) => r,
        Err(e) => {
            tracing::error!(target = "vpnctld::backup", error = %e, "snapshot self-test could not finish");
            if e.to_string().contains("stat snapshot") {
                return error_resp(
                    StatusCode::CONFLICT,
                    tr(
                        lang,
                        "The latest snapshot is no longer available. Refresh the snapshot list and select “run restore self-test” again.",
                        "Последний снимок уже недоступен. Обновите список снимков и снова нажмите «Проверить снимок».",
                    ),
                );
            }
            return error_resp(
                StatusCode::INTERNAL_SERVER_ERROR,
                tr(
                    lang,
                    "Could not finish the check. Do not rely on this snapshot for recovery. In Settings → Backups, select “snapshot now”, then “run restore self-test”.",
                    "Не удалось завершить проверку. Не используйте этот снимок для восстановления. В разделе «Настройки → Бэкапы» нажмите «Создать снимок», затем «Проверить снимок».",
                ),
            );
        }
    };

    let body = render_self_test_report(&report, lang);
    render_page(&state, "settings", &theme, &accent, lang, body)
        .await
        .into_response()
}

fn status_color(status: &CheckStatus) -> &'static str {
    match status {
        CheckStatus::Ok => "var(--green)",
        CheckStatus::Warn => "var(--warm)",
        CheckStatus::Fail => "var(--red)",
    }
}

fn snapshot_age(seconds: Option<i64>, lang: Locale) -> String {
    match seconds {
        None => tr(lang, "Unknown", "Неизвестен").into(),
        Some(s) if s < 0 => format!(
            "{} {}",
            s.unsigned_abs(),
            tr(lang, "s in the future", "с в будущем"),
        ),
        Some(s) if s < 60 => format!("{s} {}", tr(lang, "s", "с")),
        Some(s) if s < 3600 => format!("{} {}", s / 60, tr(lang, "min", "мин")),
        Some(s) if s < 86400 => format!("{} {}", s / 3600, tr(lang, "h", "ч")),
        Some(s) => format!(
            "{} {} {} {}",
            s / 86400,
            tr(lang, "d", "дн."),
            s / 3600 % 24,
            tr(lang, "h", "ч"),
        ),
    }
}

fn render_self_test_report(report: &SelfTestReport, lang: Locale) -> Markup {
    let (overall_label, advice) = match report.overall {
        CheckStatus::Ok => (
            tr(lang, "PASS", "ПРОЙДЕНО"),
            tr(
                lang,
                "Compare the record counts below with the data you expect.",
                "Сверьте количество записей с ожидаемыми данными.",
            ),
        ),
        CheckStatus::Warn => (
            tr(
                lang,
                "PASS · with warnings",
                "ПРОЙДЕНО · с предупреждениями",
            ),
            tr(
                lang,
                "Review the warnings below. If any data is missing unexpectedly, check the live inventory before using this snapshot.",
                "Проверьте предупреждения ниже. Если вы ожидали увидеть больше записей, сверьте данные с рабочей базой перед восстановлением.",
            ),
        ),
        CheckStatus::Fail => (
            tr(lang, "FAIL", "НЕ ПРОЙДЕНО"),
            tr(
                lang,
                "Do not use this snapshot for recovery. Resolve the problem below, then open Backups and select “snapshot now”, followed by “run restore self-test”.",
                "Не используйте этот снимок для восстановления. Устраните причину ошибки, откройте «Бэкапы» и нажмите «Создать снимок», затем «Проверить снимок».",
            ),
        ),
    };
    let color = status_color(&report.overall);
    html! {
        h1.ed-art-h1 { (tr(lang, "Local snapshot check", "Проверка локального снимка")) }
        p.ed-art-deck #snapshot-check-scope {
            (tr(lang,
                "The check uses a temporary copy of the latest local snapshot. It leaves the live database unchanged. It does not verify delivery of encrypted archives or confirm that the whole system can be restored.",
                "Проверка идёт на временной копии последнего локального снимка. Рабочая база остаётся без изменений. Проверка не подтверждает доставку зашифрованных архивов и возможность полного восстановления системы.",
            ))
        }
        div.ed-alert style=(format!("border-color: {color}; overflow-wrap: anywhere; font-size: 13px;")) {
            strong style=(format!("color: {color};")) { (overall_label) }
            p { (advice) }
        }
        div.ed-fact-grid {
            div.ed-fact {
                div.ed-fact__k { (tr(lang, "Snapshot file", "Файл снимка")) }
                div.ed-fact__v { (report.snapshot_path) }
            }
            div.ed-fact {
                div.ed-fact__k { (tr(lang, "Snapshot age", "Возраст снимка")) }
                div.ed-fact__v { (snapshot_age(report.snapshot_age_seconds, lang)) }
            }
            div.ed-fact {
                div.ed-fact__k { (tr(lang, "Check duration", "Время проверки")) }
                div.ed-fact__v { (report.duration_ms) (tr(lang, " ms", " мс")) }
            }
        }
        table.ed-table style="display: table; table-layout: fixed; overflow-wrap: anywhere; white-space: normal; font-family: var(--sans); font-size: 13px;" {
            caption.ed-art-eyebrow style="text-align: left;" { (tr(lang, "Per-check results", "Результаты проверок")) }
            thead {
                tr {
                    th scope="col" style="width: 42%;" { (tr(lang, "Check", "Проверка")) }
                    th scope="col" { (tr(lang, "Result", "Результат")) }
                }
            }
            tbody {
                @for check in &report.checks {
                    @let status = match check.status {
                        CheckStatus::Ok => tr(lang, "Passed", "Пройдено"),
                        CheckStatus::Warn => tr(lang, "Warning", "Предупреждение"),
                        CheckStatus::Fail => tr(lang, "Failed", "Ошибка"),
                    };
                    tr {
                        th scope="row" style="vertical-align: top;" {
                            (check_title(check.name, lang))
                            code.ed-mono style="display: block; font-size: 11px; font-weight: 400; color: var(--mute); overflow-wrap: anywhere;" {
                                (check.name)
                            }
                        }
                        td style="vertical-align: top;" {
                            strong style=(format!("color: {};", status_color(&check.status))) { (status) }
                            div { (self_test_check_detail(check, lang)) }
                        }
                    }
                }
            }
        }
        div.ed-form-actions style="margin-top: 18px;" {
            form method="post" action="/admin/backup/self-test" style="min-inline-size: 0; max-inline-size: 100%;" {
                button.ed-abtn.ed-abtn--recovery.ed-abtn--lg type="submit" aria-describedby="snapshot-check-scope" {
                    (icon("rotate-cw"))
                    span style="min-inline-size: 0; overflow-wrap: anywhere;" { (tr(lang, "run restore self-test", "Проверить снимок")) }
                }
            }
            a.ed-abtn.ed-abtn--secondary.ed-abtn--lg href="/admin/settings/backups#backups-section" style="min-inline-size: 0;" {
                (icon("arrow-left"))
                span style="min-inline-size: 0; overflow-wrap: anywhere;" { (tr(lang, "Back to Backups", "К резервным копиям")) }
            }
        }
    }
}

fn check_title(name: &str, lang: Locale) -> &'static str {
    match name {
        "sqlite_master_non_empty" => tr(lang, "Snapshot format", "Формат снимка"),
        "integrity_check" => tr(lang, "Database integrity", "Целостность базы"),
        "foreign_key_check" => tr(lang, "Table relationships", "Связи между таблицами"),
        "schema_migrations_match_binary" => tr(lang, "Schema compatibility", "Совместимость схемы"),
        "users_present" => tr(lang, "Users", "Пользователи"),
        "servers_present" => tr(lang, "Servers", "Серверы"),
        "grants_present" => tr(lang, "Access grants", "Выданные доступы"),
        "users_have_sub_tokens" => tr(lang, "Subscription tokens", "Токены подписки"),
        "snapshot_freshness" => tr(lang, "Snapshot freshness", "Актуальность снимка"),
        _ => tr(lang, "Additional check", "Дополнительная проверка"),
    }
}

// verify_snapshot also puts driver errors and SQL in detail. Only render known
// results and validated numbers, never a query or the text of an exception.
fn self_test_check_detail(check: &CheckResult, lang: Locale) -> String {
    use crate::i18n::n_of;

    let detail = check.detail.as_str();
    let count = |suffix: &str| detail.strip_suffix(suffix)?.parse::<u64>().ok();
    match check.name {
        "sqlite_master_non_empty" => tr(
            lang,
            "The file has no database tables. The check stopped before creating a temporary copy.",
            "В файле нет таблиц базы данных. Проверка остановилась до создания временной копии.",
        ),
        "integrity_check" if check.status == CheckStatus::Ok => {
            tr(lang, "SQLite found no corruption.", "Повреждений базы не обнаружено.")
        }
        "integrity_check" if detail.starts_with("integrity_check failed (") => {
            tr(lang, "SQLite reported an integrity problem.", "Нарушена целостность базы.")
        }
        "integrity_check" => tr(
            lang, "Could not check database integrity.", "Не удалось проверить целостность базы.",
        ),
        "foreign_key_check" => match count(" foreign key violation(s)") {
            Some(0) => tr(lang, "All linked records are present.", "Все связанные записи на месте."),
            Some(n) => return format!("{} {n}.", tr(lang, "Broken links between records —", "Нарушенных связей между записями —")),
            None => tr(lang, "Could not check links between records.", "Не удалось проверить связи между записями."),
        },
        "users_present" | "servers_present" | "grants_present" => {
            if let Some((value, noun)) = detail.split_once(' ')
                && check.name.strip_suffix("_present") == Some(noun)
                && let Ok(n) = value.parse::<u64>()
            {
                return match noun {
                    "users" => n_of(lang, n, "user", "users", "пользователь", "пользователя", "пользователей"),
                    "servers" => n_of(lang, n, "server", "servers", "сервер", "сервера", "серверов"),
                    _ => n_of(lang, n, "grant", "grants", "разрешение доступа", "разрешения доступа", "разрешений доступа"),
                };
            }
            tr(lang, "Could not count records.", "Не удалось подсчитать записи.")
        }
        "users_have_sub_tokens" => {
            if let Some((with_token, total)) = detail
                .strip_suffix(" users have sub_token")
                .and_then(|s| s.split_once('/'))
                && let (Ok(with_token), Ok(total)) = (with_token.parse::<u64>(), total.parse::<u64>())
            {
                if total == 0 {
                    return tr(lang, "No users to check.", "Нет пользователей для проверки.").into();
                }
                if check.status == CheckStatus::Warn {
                    return format!(
                        "{with_token}/{total} {}",
                        tr(lang,
                            "users have sub_token. Check the subscriptions of the remaining users.",
                            "пользователей имеют sub_token. Проверьте подписки остальных пользователей.",
                        ),
                    );
                }
                return format!("{} {with_token}/{total}", tr(lang, "Users with a token —", "Пользователей с токеном —"));
            }
            tr(lang, "Could not count users with subscription tokens.", "Не удалось подсчитать пользователей с токенами подписки.")
        }
        "schema_migrations_match_binary" => {
            if let Some(n) = count(" migrations applied (matches binary)") {
                return format!("{} {n}.", tr(lang,
                    "The schema matches this version of vpnctld. Migrations applied —",
                    "Схема соответствует этой версии vpnctld. Применено миграций —",
                ));
            }
            if let Some((applied, expected)) = detail
                .strip_prefix("snapshot has ")
                .and_then(|s| s.strip_suffix(" (snapshot from older/newer vpnctld?)"))
                .and_then(|s| s.split_once(" migrations, binary expects "))
                && let (Ok(applied), Ok(expected)) = (applied.parse::<u64>(), expected.parse::<u64>())
            {
                return match lang {
                    Locale::En => format!("snapshot has {applied} migrations, binary expects {expected} (snapshot from older/newer vpnctld?)"),
                    Locale::Ru => format!("Миграций в снэпшоте: {applied}, программа ожидает {expected} (снэпшот от другой версии vpnctld?)"),
                };
            }
            if detail.starts_with("migration replay failed:") {
                tr(lang, "Could not update the schema of the temporary copy.", "Не удалось обновить схему временной копии.")
            } else {
                tr(lang, "Could not verify the schema version.", "Не удалось сверить версию схемы.")
            }
        }
        "snapshot_freshness" => return freshness_detail(check, lang),
        // Unrecognized warnings keep a stable diagnostic marker, never the raw detail.
        _ if check.status == CheckStatus::Warn => tr(lang, "Details unavailable (unknown diagnostic).", "Описание недоступно (unknown diagnostic)."),
        _ => tr(lang, "Details unavailable.", "Описание результата недоступно."),
    }.to_owned()
}

fn freshness_detail(check: &CheckResult, lang: Locale) -> String {
    use crate::i18n::n_of;
    if let Some(seconds) = check
        .detail
        .strip_prefix("snapshot timestamp is ")
        .and_then(|s| s.strip_suffix(" seconds in the future (clock skew?)"))
        .and_then(|s| s.parse::<u64>().ok())
    {
        let offset = n_of(
            lang,
            seconds,
            "second",
            "seconds",
            "секунду",
            "секунды",
            "секунд",
        );
        return match lang {
            Locale::En => format!(
                "snapshot timestamp is {offset} in the future (clock skew?) Check the panel server’s clock."
            ),
            Locale::Ru => format!(
                "Время снэпшота на {offset} в будущем (сбой часов?) Проверьте время на сервере панели."
            ),
        };
    }
    let Some(hours) = check
        .detail
        .strip_prefix("snapshot is ")
        .and_then(|s| s.strip_suffix(" hours old"))
        .and_then(|s| s.parse::<u64>().ok())
    else {
        return tr(
            lang,
            "Could not determine snapshot age.",
            "Не удалось определить возраст снимка.",
        )
        .into();
    };
    if hours == 0 {
        return tr(lang, "Less than an hour old.", "Снимку меньше часа.").into();
    }
    let age = n_of(lang, hours, "hour", "hours", "час", "часа", "часов");
    match (lang, &check.status) {
        (Locale::Ru, CheckStatus::Warn) => {
            format!("Возраст снэпшота: {age}. Проверьте, почему нет более свежего снимка.")
        }
        (Locale::En, CheckStatus::Warn) => {
            format!("snapshot is {age} old. Check why no newer snapshot is available.")
        }
        (Locale::Ru, CheckStatus::Fail) => {
            format!("Снимок устарел. Ему уже {age}. Создайте и проверьте новый снимок.")
        }
        (Locale::En, CheckStatus::Fail) => {
            format!("The snapshot is too old ({age}). Create and check a new snapshot.")
        }
        (Locale::Ru, CheckStatus::Ok) => format!("Снимку {age}."),
        (Locale::En, CheckStatus::Ok) => format!("The snapshot is {age} old."),
    }
}

fn is_safe_snapshot_name(name: &str) -> bool {
    if name.is_empty() || name.len() > 128 {
        return false;
    }
    if name
        .chars()
        .any(|c| c.is_control() || matches!(c, '/' | '\\' | '\0' | '"' | '\'' | '`'))
    {
        return false;
    }
    vpnctl_inventory::parse_snapshot_filename(name).is_some()
}
