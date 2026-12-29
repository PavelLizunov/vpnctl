use crate::handlers::admin::audit::sanitize_header_filename;
use crate::handlers::admin::icons::icon;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Redirect, Response};
use maud::{Markup, html};
use tokio::io::AsyncReadExt;
use vpnctl_inventory::{CheckResult, CheckStatus, SelfTestReport};

use super::helpers::{
    bad_request, error_resp, internal_error, not_found, render_page, theme_accent_lang,
};
use crate::AppState;
use crate::i18n::{Locale, tr};

mod history;
pub(crate) use history::history_retention_section;

fn snapshots_disabled(headers: &HeaderMap) -> Response {
    error_resp(
        StatusCode::CONFLICT,
        tr(
            Locale::from_request(headers),
            "Database snapshots and history cleanup are disabled in configuration-only mode.",
            "В режиме резервирования настроек снимки базы и очистка истории отключены.",
        ),
    )
}

pub(crate) async fn backup_snapshot_now(
    State(state): State<AppState>,
    headers: HeaderMap,
) -> Response {
    if !state.inventory_backups {
        return snapshots_disabled(&headers);
    }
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

pub(crate) async fn backup_download(
    State(state): State<AppState>,
    Path(name): Path<String>,
    method: Method,
    headers: HeaderMap,
) -> Response {
    let lang = Locale::from_request(&headers);
    if let Err(message) = validate_download_name(&name, lang) {
        return bad_request(message);
    }
    let dir = vpnctl_inventory::backup_dir_from_env();
    let filename = name.clone();
    let opened = tokio::task::spawn_blocking(move || open_snapshot(&dir, &filename)).await;
    let (file, size) = match opened {
        Ok(Ok(opened)) => opened,
        Ok(Err(OpenError::Missing)) => {
            return not_found(tr(
                lang,
                "Snapshot not found. Refresh Settings → Backups and choose an available snapshot.",
                "Снимок не найден. Обновите страницу «Настройки → Бэкапы» и выберите доступный снимок.",
            ));
        }
        Ok(Err(OpenError::Unsafe)) => {
            return bad_request(tr(
                lang,
                "This is not a regular snapshot in the backup folder. Choose another snapshot in Settings → Backups.",
                "В каталоге снимков нет обычного файла с этим именем. Выберите другой снимок в разделе «Настройки → Бэкапы».",
            ));
        }
        Ok(Err(OpenError::Io(error))) => return download_error(&headers, error),
        Err(_) => {
            return download_error(&headers, std::io::Error::other("snapshot open task failed"));
        }
    };

    // Axum dispatches HEAD to the GET handler. Only an actual release of
    // the body requires an audit. A client can still disconnect afterwards.
    let body = if method == Method::HEAD {
        Body::empty()
    } else {
        if state
            .inv
            .audit("admin", "backup.download", Some(&name), None)
            .await
            .is_err()
        {
            return download_error(
                &headers,
                std::io::Error::other("snapshot download audit failed"),
            );
        }
        let reader = tokio::fs::File::from_std(file).take(size);
        Body::from_stream(tokio_util::io::ReaderStream::with_capacity(
            reader,
            64 * 1024,
        ))
    };
    let mut resp = body.into_response();
    let headers = resp.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(size));
    let safe_name = sanitize_header_filename(&name);
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{safe_name}\"")) {
        headers.insert(header::CONTENT_DISPOSITION, v);
    }
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    resp
}

pub(super) fn validate_download_name(
    name: &str,
    lang: Locale,
) -> Result<chrono::DateTime<chrono::Utc>, &'static str> {
    // The listing parser also accepts arbitrary timestamp suffixes. Never
    // copy untrusted text into an audit target or Content-Disposition.
    if name.len() <= 128
        && let Some(ts) = vpnctl_inventory::parse_snapshot_filename(name)
        && let Ok(at) = chrono::DateTime::parse_from_rfc3339(&ts)
        && vpnctl_inventory::snapshot_filename_at(at.with_timezone(&chrono::Utc)) == name
    {
        return Ok(at.with_timezone(&chrono::Utc));
    }
    Err(tr(
        lang,
        "Invalid snapshot name. Open Settings → Backups and use the download link in the snapshot list.",
        "Неверное имя снимка. Откройте «Настройки → Бэкапы» и нажмите «скачать» в строке нужного снимка.",
    ))
}

enum OpenError {
    Missing,
    Unsafe,
    Io(std::io::Error),
}

// Anchor the already validated single component at a directory descriptor.
// Neither a path replacement during audit nor a FIFO can redirect/stall reads.
fn open_snapshot(dir: &std::path::Path, name: &str) -> Result<(std::fs::File, u64), OpenError> {
    use nix::errno::Errno;
    use nix::fcntl::{AtFlags, OFlag, open, openat};
    use nix::sys::stat::{Mode, fstatat};
    use std::os::unix::fs::MetadataExt;

    // The operator-configured directory may itself be a symlink. Pin the
    // directory it resolves to, then never follow a link from a request.
    let dir = open(
        dir,
        OFlag::O_CLOEXEC | OFlag::O_DIRECTORY | OFlag::O_PATH,
        Mode::empty(),
    )
    .map_err(|e| OpenError::Io(e.into()))?;
    let fd = openat(
        &dir,
        name,
        OFlag::O_NOFOLLOW
            | OFlag::O_CLOEXEC
            | OFlag::O_RDONLY
            | OFlag::O_NONBLOCK
            | OFlag::O_NOCTTY,
        Mode::empty(),
    )
    .map_err(|e| match e {
        Errno::ENOENT => OpenError::Missing,
        Errno::ELOOP => OpenError::Unsafe,
        _ => OpenError::Io(e.into()),
    })?;
    let file = std::fs::File::from(fd);
    let meta = file.metadata().map_err(OpenError::Io)?;
    // The scheduler's verified pin is the only legitimate second link.
    let links_ok = meta.nlink() == 1
        || (meta.nlink() == 2
            && fstatat(&dir, "last-verified.db", AtFlags::AT_SYMLINK_NOFOLLOW)
                .is_ok_and(|pin| pin.st_dev == meta.dev() && pin.st_ino == meta.ino()));
    if !meta.is_file() || !links_ok {
        return Err(OpenError::Unsafe);
    }
    Ok((file, meta.len()))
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
    body: axum::body::Bytes,
) -> Response {
    if !body.is_empty() {
        return history::submit(&state, &headers, &body).await;
    }
    if !state.inventory_backups {
        return snapshots_disabled(&headers);
    }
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

    let policy = state.inv.history_retention().await.ok();
    let body = html! {
        (render_self_test_report(&report, lang))
        @if report.overall == CheckStatus::Ok {
            (history_retention_section(lang, policy, state.inventory_backups))
        }
    };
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::{
        download_error, latest_snapshot, render_self_test_report, self_test_check_detail,
        snapshot_age, validate_download_name,
    };
    use crate::i18n::Locale;
    use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
    use axum::response::Response;
    use vpnctl_inventory::{CheckResult, CheckStatus, SelfTestReport};

    async fn error_body(response: Response, expected_status: StatusCode) -> String {
        assert_eq!(response.status(), expected_status);
        let bytes = axum::body::to_bytes(response.into_body(), 8192)
            .await
            .unwrap();
        let body = String::from_utf8(bytes.to_vec()).unwrap();
        assert!(body.starts_with("vpnctl admin: "));
        assert!(body.ends_with('\n'));
        assert_eq!(body.lines().count(), 1);
        body
    }

    #[tokio::test]
    async fn empty_and_unreadable_snapshot_lists_give_localized_recovery_steps() {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join("private-test-file");
        std::fs::write(&file, b"").unwrap();
        for (lang, create, verify) in [
            (Locale::Ru, "Создать снимок", "Проверить снимок"),
            (Locale::En, "snapshot now", "run restore self-test"),
        ] {
            let empty = latest_snapshot(directory.path(), lang).unwrap_err();
            let body = error_body(empty, StatusCode::CONFLICT).await;
            assert!(body.contains("/admin/settings/backups"));
            assert!(body.find(create).unwrap() < body.find(verify).unwrap());
            assert!(!body.contains("scheduler"));

            let unreadable = latest_snapshot(&file, lang).unwrap_err();
            let body = error_body(unreadable, StatusCode::INTERNAL_SERVER_ERROR).await;
            assert!(body.contains(verify));
            assert!(!body.contains("private-test-file"));
            assert!(!body.contains("read backup dir"));
        }
    }

    #[tokio::test]
    async fn download_errors_keep_untrusted_names_and_filesystem_details_out_of_responses() {
        for (cookie, invalid, read) in [
            (
                "vpnctl_lang=ru",
                "Неверное имя снимка",
                "Не удалось прочитать снимок",
            ),
            (
                "vpnctl_lang=en",
                "Invalid snapshot name",
                "Could not read the snapshot",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, HeaderValue::from_static(cookie));
            headers.insert(header::ACCEPT, HeaderValue::from_static("text/html"));
            let rejected =
                validate_download_name("../private-test-name", Locale::from_request(&headers))
                    .unwrap_err();
            let body = error_body(super::bad_request(rejected), StatusCode::BAD_REQUEST).await;
            assert!(body.contains(invalid));
            assert!(!body.contains("private-test-name"));
            let failure = download_error(&headers, std::io::Error::other("private-test-path"));
            let body = error_body(failure, StatusCode::INTERNAL_SERVER_ERROR).await;
            assert!(body.contains(read));
            assert!(!body.contains("private-test-path"));
        }
        let failure = download_error(
            &HeaderMap::new(),
            std::io::Error::other("private-test-path"),
        );
        assert_eq!(
            error_body(failure, StatusCode::INTERNAL_SERVER_ERROR).await,
            "vpnctl admin: internal error — please retry the action\n"
        );
    }

    #[tokio::test]
    async fn empty_inventory_report_uses_real_verifier_results_in_both_languages() {
        let dir = tempfile::tempdir().unwrap();
        let inv = vpnctl_inventory::SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let path = vpnctl_inventory::snapshot_now(&inv, dir.path())
            .await
            .unwrap();
        let report = vpnctl_inventory::verify_snapshot(&path).await.unwrap();
        assert_eq!(report.overall, CheckStatus::Warn);
        let ru = render_self_test_report(&report, Locale::Ru).into_string();
        let en = render_self_test_report(&report, Locale::En).into_string();
        for html in [&ru, &en] {
            assert!(!html.contains("cron"));
            assert!(html.contains(&report.snapshot_path));
            for check in &report.checks {
                assert!(html.contains(&format!(">{}</code>", check.name)));
            }
            assert!(html.contains(r#"action="/admin/backup/self-test""#));
            assert!(html.contains(r#"href="/admin/settings/backups#backups-section""#));
            assert!(html.contains(r#"aria-describedby="snapshot-check-scope""#));
            assert!(html.contains("table-layout: fixed"));
            assert!(html.contains("overflow-wrap: anywhere"));
            assert!(html.contains(r#"class="ed-form-actions""#));
        }
        assert!(ru.contains(&format!("{} мс", report.duration_ms)));
        assert!(en.contains(&format!("{} ms", report.duration_ms)));
        for text in [
            "временной копии последнего локального снимка",
            "не подтверждает доставку зашифрованных архивов",
            "полного восстановления системы",
            "Целостность базы",
            "Связи между таблицами",
            "Совместимость схемы",
            "Токены подписки",
            "0 пользователей",
            "0 серверов",
            "0 разрешений доступа",
            "Нет пользователей для проверки.",
            ">Пройдено<",
            ">Предупреждение<",
            ">Проверить снимок<",
        ] {
            assert!(ru.contains(text), "missing Russian result: {text}");
        }
        for text in [
            "temporary copy of the latest local snapshot",
            "does not verify delivery of encrypted archives",
            "whole system can be restored",
            "0 users",
            "0 servers",
            "0 grants",
            ">Passed<",
            ">Warning<",
            ">run restore self-test<",
        ] {
            assert!(en.contains(text), "missing English result: {text}");
            assert!(!ru.contains(text), "English text in Russian report: {text}");
        }
        for check in &report.checks {
            assert!(!ru.contains(&check.detail), "raw detail for {}", check.name);
        }
    }

    #[test]
    fn age_units_and_clock_skew_are_localized() {
        for (age, en, ru) in [
            (None, "Unknown", "Неизвестен"),
            (Some(-120), "120 s in the future", "120 с в будущем"),
            (Some(0), "0 s", "0 с"),
            (Some(59), "59 s", "59 с"),
            (Some(60), "1 min", "1 мин"),
            (Some(3600), "1 h", "1 ч"),
            (Some(26 * 3600), "1 d 2 h", "1 дн. 2 ч"),
        ] {
            assert_eq!(snapshot_age(age, Locale::Ru), ru);
            assert_eq!(snapshot_age(age, Locale::En), en);
        }
    }

    #[test]
    fn check_details_distinguish_failed_checks_from_query_errors() {
        for (name, detail, en, ru) in [
            (
                "sqlite_master_non_empty",
                "snapshot has empty sqlite_master — not a vpnctl backup",
                "no database tables",
                "нет таблиц",
            ),
            (
                "integrity_check",
                "integrity_check failed (2 result rows)",
                "integrity problem",
                "Нарушена целостность",
            ),
            (
                "foreign_key_check",
                "2 foreign key violation(s)",
                "Broken links between records — 2",
                "Нарушенных связей между записями — 2",
            ),
            (
                "schema_migrations_match_binary",
                "migration count query failed: private-test-db",
                "Could not verify the schema version",
                "Не удалось сверить версию схемы",
            ),
            (
                "snapshot_freshness",
                "snapshot is 73 hours old",
                "too old (73 hours)",
                "Снимок устарел. Ему уже 73 часа",
            ),
        ] {
            let check = CheckResult {
                name,
                status: CheckStatus::Fail,
                detail: detail.into(),
            };
            for (lang, expected) in [(Locale::En, en), (Locale::Ru, ru)] {
                let text = self_test_check_detail(&check, lang);
                assert!(text.contains(expected), "wrong reason for {name}");
                assert!(!text.contains("private-test-db"));
            }
        }
    }

    #[test]
    fn report_explains_failures_without_exposing_driver_errors_or_raw_queries() {
        let cases = [
            (
                "integrity_check",
                "integrity_check query failed: private-test-db",
            ),
            (
                "foreign_key_check",
                "foreign_key_check query failed: private-test-db",
            ),
            (
                "schema_migrations_match_binary",
                "migration replay failed: private-test-db",
            ),
            (
                "users_present",
                "query `SELECT COUNT(*) FROM users` failed: private-test-db",
            ),
            (
                "servers_present",
                "query `SELECT COUNT(*) FROM servers` failed: private-test-db",
            ),
            (
                "grants_present",
                "query `SELECT COUNT(*) FROM grants` failed: private-test-db",
            ),
            (
                "users_have_sub_tokens",
                "could not run check (one of the count queries failed above)",
            ),
            ("additional_check", "network error: private-test-host"),
        ];
        let report = SelfTestReport {
            snapshot_path: "/tmp/local.bak".into(),
            snapshot_size_bytes: 4096,
            snapshot_age_seconds: None,
            schema_migrations_applied: 0,
            user_count: -1,
            server_count: -1,
            grant_count: -1,
            users_with_sub_token: -1,
            started_at: chrono::Utc::now(),
            duration_ms: 42,
            overall: CheckStatus::Fail,
            checks: cases
                .iter()
                .map(|&(name, detail)| CheckResult {
                    name,
                    status: CheckStatus::Fail,
                    detail: detail.into(),
                })
                .collect(),
        };
        for (lang, advice, failed, create) in [
            (
                Locale::Ru,
                "Не используйте этот снимок для восстановления.",
                ">Ошибка<",
                "Создать снимок",
            ),
            (
                Locale::En,
                "Do not use this snapshot for recovery.",
                ">Failed<",
                "snapshot now",
            ),
        ] {
            let html = render_self_test_report(&report, lang).into_string();
            assert!(html.contains(advice));
            assert!(html.contains(create));
            assert_eq!(html.matches(failed).count(), cases.len());
            for (name, detail) in cases {
                assert!(html.contains(&format!(">{name}</code>")));
                assert!(!html.contains(detail), "raw error for {name}");
            }
            for leaked in [
                "private-test-",
                "SELECT COUNT",
                "network error",
                "query failed",
            ] {
                assert!(!html.contains(leaked), "exposed diagnostic: {leaked}");
            }
        }
    }

    #[test]
    fn only_recognized_numeric_fields_reach_the_report() {
        for (name, detail) in [
            ("users_present", "private-test-db users"),
            (
                "users_have_sub_tokens",
                "1/private-test-db users have sub_token",
            ),
            (
                "schema_migrations_match_binary",
                "snapshot has private-test-db migrations, binary expects 43 (snapshot from older/newer vpnctld?)",
            ),
            (
                "snapshot_freshness",
                "snapshot is private-test-db hours old",
            ),
            (
                "snapshot_freshness",
                "snapshot timestamp is private-test-db seconds in the future (clock skew?)",
            ),
            ("unknown_check", "private-test-db"),
        ] {
            let check = CheckResult {
                name,
                status: CheckStatus::Warn,
                detail: detail.into(),
            };
            for lang in [Locale::En, Locale::Ru] {
                assert!(!self_test_check_detail(&check, lang).contains("private-test-db"));
            }
        }
    }

    #[test]
    fn self_test_report_translates_all_warning_reasons() {
        let cases = [
            ("grants_present", "0 grants", "0 разрешений доступа"),
            (
                "users_have_sub_tokens",
                "1/3 users have sub_token",
                "1/3 пользователей имеют sub_token",
            ),
            (
                "schema_migrations_match_binary",
                "snapshot has 42 migrations, binary expects 43 (snapshot from older/newer vpnctld?)",
                "Миграций в снэпшоте: 42, программа ожидает 43 (снэпшот от другой версии vpnctld?)",
            ),
            (
                "snapshot_freshness",
                "snapshot timestamp is 120 seconds in the future (clock skew?)",
                "Время снэпшота на 120 секунд в будущем (сбой часов?)",
            ),
            (
                "snapshot_freshness",
                "snapshot is 26 hours old",
                "Возраст снэпшота: 26 часов",
            ),
            ("future_check", "unknown diagnostic", "unknown diagnostic"),
        ];
        let report = SelfTestReport {
            snapshot_path: "/tmp/inv.db.bak".into(),
            snapshot_size_bytes: 4096,
            snapshot_age_seconds: Some(26 * 3600),
            schema_migrations_applied: 42,
            user_count: 3,
            server_count: 1,
            grant_count: 0,
            users_with_sub_token: 1,
            started_at: chrono::Utc::now(),
            duration_ms: 1,
            overall: CheckStatus::Warn,
            checks: cases
                .iter()
                .map(|&(name, detail, _)| CheckResult {
                    name,
                    status: CheckStatus::Warn,
                    detail: detail.into(),
                })
                .collect(),
        };
        let en = render_self_test_report(&report, Locale::En).into_string();
        let ru = render_self_test_report(&report, Locale::Ru).into_string();
        assert!(ru.contains("ПРОЙДЕНО · с предупреждениями"));
        for (name, detail, translated) in cases {
            assert!(en.contains(detail), "English reason changed for {name}");
            assert!(ru.contains(translated), "missing Russian reason for {name}");
            if detail != translated {
                assert!(!ru.contains(detail), "untranslated reason for {name}");
            }
        }
    }
}
