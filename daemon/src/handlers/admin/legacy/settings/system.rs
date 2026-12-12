use crate::handlers::admin::icons::icon;
use maud::Markup;

use crate::handlers::admin::helpers::format_msk_iso;

pub(crate) fn settings_geoip_section(lang: crate::i18n::Locale, loaded: bool) -> Markup {
    let configured_dir = std::env::var_os("VPNCTLD_GEOIP_DIR").map(std::path::PathBuf::from);
    geoip_section_for_dir(lang, configured_dir.as_deref(), loaded)
}

fn geoip_section_for_dir(
    lang: crate::i18n::Locale,
    configured_dir: Option<&std::path::Path>,
    loaded: bool,
) -> Markup {
    use std::path::Path;
    let t = |en, ru| crate::i18n::tr(lang, en, ru);
    // The updater has a default destination. GeoLookup requires an explicit directory.
    let dir = match configured_dir {
        None => Path::new("/var/lib/vpnctl/geoip"),
        Some(path) if path.as_os_str().is_empty() => Path::new("."),
        Some(path) => path,
    };
    maud::html! {
        h2 #geoip.ed-art-eyebrow {
            (t("GeoIP — IP enrichment", "GeoIP — страна и сеть по IP-адресу"))
        }
        p.ed-form-hint {
            (t(
                "Local databases can add a country and network number (ASN) to new subscription log entries. Lookups stay on this server. Existing entries do not change.",
                "По локальным базам панель может определить страну и номер сети (ASN) для новых записей в журнале подписок. IP-адреса для этого не отправляются во внешние службы. Старые записи не меняются.",
            ))
        }
        div.ed-alert id="geoip-files" style="overflow-wrap: anywhere;" {
            div {
                (t("Download directory", "Каталог загрузки")) " · "
                span.ed-mono { (dir.display()) }
            }
            @for filename in ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"] {
                p {
                    span.ed-mono { (filename) } " · "
                    @match std::fs::metadata(dir.join(filename)) {
                        Ok(meta) if meta.is_file() => {
                            @if meta.len() == 0 {
                                strong { (t("empty file", "пустой файл")) }
                            } @else {
                                (t("present on disk", "есть на диске"))
                            }
                            " · " (meta.len()) (t(" bytes", " байт"))
                            @if let Ok(modified) = meta.modified() {
                                " · " (t("modified ", "изменён ")) (format_msk_iso(modified.into()))
                            }
                        }
                        Ok(_) => { (t("not a regular file", "по этому пути нет обычного файла")) }
                        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                            (t("(missing — use the “update now” button)", "файл отсутствует — нажмите «обновить сейчас»"))
                        }
                        Err(_) => { (t("file details unavailable", "не удалось получить сведения о файле")) }
                    }
                }
            }
        }
        (geoip_lookup_status(lang, configured_dir.is_some(), loaded))
        p.ed-form-hint id="geoip-update-help" style="margin-top: 8px;" {
            (t(
                "The button downloads DB-IP Lite files (CC BY 4.0). It does not restart the service. GeoIP support, a configured directory and readable, valid files are required. The new databases are used after vpnctld restarts.",
                "Кнопка загружает файлы DB-IP Lite (CC BY 4.0) без перезапуска службы. Для поиска нужны поддержка GeoIP, настроенный каталог и корректные файлы, доступные для чтения. Новые базы используются после перезапуска vpnctld.",
            ))
        }
        div style="margin: 14px 0;" {
            button.ed-abtn.ed-abtn--secondary id="geoip-update-now-btn"
                   type="button"
                   data-sse-url="/admin/settings/geoip/update-now"
                   data-log="geoip-update-now-log"
                   aria-controls="geoip-update-now-log"
                   aria-describedby="geoip-update-help"
                   data-busy-label=(t("downloading…", "загрузка…"))
                   data-retry-label=(t("retry download", "повторить загрузку"))
                   title=(t("Download the City and ASN databases and show progress here.", "Скачать базы City и ASN и показать ход загрузки.")) {
                (icon("rotate-cw")) span data-icon-label { (t("update now", "обновить сейчас")) }
            }
            pre id="geoip-update-now-log" hidden role="log" aria-label=(t("GeoIP download log", "Журнал загрузки GeoIP"))
                style="margin: 10px 0 0; padding: 8px 12px; background: var(--paper-tint); border: 1px solid var(--rule); font-family: var(--mono); font-size: 11px; max-height: 320px; overflow-y: auto; white-space: pre-wrap;" {}
        }
    }
}

fn geoip_lookup_status(lang: crate::i18n::Locale, configured: bool, loaded: bool) -> Markup {
    let t = |en, ru| crate::i18n::tr(lang, en, ru);
    maud::html! {
        p.ed-form-hint {
            @if loaded {
                (t("vpnctld loaded at least one database at startup. Files on disk may have changed since then.", "При запуске vpnctld загрузил хотя бы одну базу. С тех пор файлы на диске могли измениться."))
            } @else if !cfg!(feature = "geoip") {
                (t("This build of vpnctld does not support GeoIP lookups.", "Эта сборка vpnctld не поддерживает поиск по базам GeoIP."))
            } @else if !configured {
                (t("Lookups are disabled. To use the downloaded files, set ", "Поиск отключён. Чтобы использовать скачанные файлы, укажите каталог загрузки в "))
                span.ed-mono { "VPNCTLD_GEOIP_DIR" }
                (t(" to the download directory in the vpnctld service settings. A restart alone will not enable lookups.", " в настройках службы vpnctld. Одного перезапуска недостаточно."))
            } @else {
                (t("vpnctld did not load a database at startup. Check that the files are valid and readable by the service.", "При запуске vpnctld не загрузил ни одной базы. Проверьте формат файлов и права службы на чтение."))
            }
        }
    }
}

// Both forms have one field. A bare field name must never become an explicit clear.
pub(super) fn display_setting_field(body: &[u8], expected: &str) -> Option<String> {
    use percent_encoding::percent_decode_str;

    if body.contains(&b'&')
        || body.split(|&b| b == b'%').skip(1).any(
            |tail| !matches!(tail, [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()),
        )
    {
        return None;
    }
    let form = std::str::from_utf8(body).ok()?.replace('+', " ");
    let (key, value) = form.split_once('=')?;
    if percent_decode_str(key).decode_utf8().ok()? != expected {
        return None;
    }
    Some(percent_decode_str(value).decode_utf8().ok()?.into_owned())
}

pub(crate) fn normalize_public_base_url(raw: &str) -> Result<Option<String>, String> {
    const MAX_BYTES: usize = 512;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    let invalid = || "invalid public base URL".to_string();
    // A URL parser can repair a missing authority and silently discard tabs or newlines.
    let (scheme, rest) = trimmed.split_once("://").ok_or_else(invalid)?;
    let authority = rest.split('/').next().unwrap_or_default();
    if trimmed.len() > MAX_BYTES
        || !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http"))
        || authority.is_empty()
        || authority.contains('@')
        || trimmed.contains('\\')
        || trimmed.chars().any(char::is_control)
    {
        return Err(invalid());
    }
    let url = url::Url::parse(trimmed).map_err(|_| invalid())?;
    if url.host_str().is_none_or(str::is_empty)
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(invalid());
    }
    let canonical = url.as_str().trim_end_matches('/');
    if canonical.len() > MAX_BYTES {
        return Err(invalid());
    }
    Ok(Some(canonical.to_owned()))
}

pub(super) fn display_settings_error(lang: crate::i18n::Locale) -> axum::response::Response {
    crate::handlers::admin::helpers::error_resp(
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        crate::i18n::tr(
            lang,
            "Could not save the setting. Reload the page and try again.",
            "Не удалось сохранить настройку. Обновите страницу и повторите попытку.",
        ),
    )
}

pub(crate) async fn settings_public_url_set(
    axum::extract::State(state): axum::extract::State<crate::AppState>,
    headers: axum::http::HeaderMap,
    body: axum::body::Bytes,
) -> axum::response::Response {
    use crate::handlers::admin::helpers::bad_request;
    use crate::i18n::{Locale, tr};
    use axum::response::IntoResponse;

    let lang = Locale::from_request(&headers);
    let Some(raw) = display_setting_field(&body, "public_base_url") else {
        return bad_request(tr(
            lang,
            "Submit one public address field. Leave it empty to clear the address.",
            "Отправьте одно поле публичного адреса. Чтобы удалить адрес, оставьте поле пустым.",
        ));
    };
    let Ok(normalized) = normalize_public_base_url(&raw) else {
        return bad_request(tr(
            lang,
            "Enter an HTTP or HTTPS address with a host, up to 512 bytes. Omit credentials, query parameters and fragments.",
            "Укажите адрес с http:// или https:// и именем сервера. Весь адрес должен занимать не более 512 байт. Уберите логин, пароль, параметры запроса и фрагмент адреса.",
        ));
    };
    if state
        .inv
        .update_public_base_url_audited("admin", normalized.as_deref())
        .await
        .is_err()
    {
        return display_settings_error(lang);
    }
    axum::response::Redirect::to("/admin/settings/system#public-address").into_response()
}

pub(crate) fn settings_public_address_section(
    current: Result<Option<&str>, &str>,
    lang: crate::i18n::Locale,
) -> Markup {
    use crate::i18n::tr;
    maud::html! {
        h2 #public-address.ed-art-eyebrow {
            (tr(lang, "Public address", "Публичный адрес"))
        }
        @if let Ok(value) = current {
            p.ed-form-hint id="public-address-help" style="margin-bottom: 10px;" {
                (tr(
                    lang,
                    "Use the address users can reach for subscription links, QR codes and app configuration. Include http:// or https:// and the host. You can add a port and path. Omit credentials, query parameters and fragments.",
                    "Укажите доступный пользователям адрес для ссылок на подписку, QR-кодов и настроек приложений. Начните с http:// или https:// и укажите имя сервера. Можно добавить порт и путь. Уберите логин, пароль, параметры запроса и фрагмент адреса.",
                ))
            }
            form.ed-form-inline method="post" action="/admin/settings/public-url" {
                label.ed-form-label for="public-base-url" {
                    (tr(lang, "Public URL", "Публичный адрес"))
                }
                input.ed-field #public-base-url type="url" name="public_base_url"
                      value=(value.unwrap_or(""))
                      aria-describedby="public-address-help public-address-clear"
                      placeholder="https://vpn.example.com"
                      autocapitalize="none" spellcheck="false"
                      style="flex: 1 1 18rem; min-inline-size: 0; max-inline-size: 100%;";
                button.ed-btn-primary type="submit" {
                    (icon("save")) (tr(lang, "save", "сохранить"))
                }
            }
            p.ed-form-hint id="public-address-clear" style="margin-top: 8px;" {
                (tr(
                    lang,
                    "Save an empty field to clear the address. New links will then use HTTP and the host and port from the panel request. A local address may be unreachable for users.",
                    "Чтобы удалить адрес, очистите поле и сохраните изменения. Новые ссылки будут использовать HTTP, имя сервера и порт из запроса к панели. Локальный адрес может быть недоступен пользователям.",
                ))
            }
        } @else {
            p role="alert" style="color: var(--red);" {
                (tr(
                    lang,
                    "Could not read the public address. Reload the page and try again.",
                    "Не удалось прочитать публичный адрес. Обновите страницу и повторите попытку.",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        display_setting_field, geoip_lookup_status, geoip_section_for_dir,
        normalize_public_base_url, settings_public_address_section,
    };
    use crate::i18n::Locale;

    #[test]
    fn display_forms_require_one_explicit_valid_field_and_decode_it_once() {
        assert_eq!(
            display_setting_field(b"t%7A=Etc%2FGMT%2B3", "tz").as_deref(),
            Some("Etc/GMT+3")
        );
        assert_eq!(
            display_setting_field(b"%74z=one+two%252F%26%3D", "tz").as_deref(),
            Some("one two%2F&=")
        );
        assert_eq!(
            display_setting_field(b"public_base_url=", "public_base_url").as_deref(),
            Some("")
        );
        for body in [
            b"".as_slice(),
            b"tz",
            b"tz%3DUTC",
            b"wrong=UTC",
            b"tz=UTC&tz=UTC",
            b"%74z=UTC&tz=UTC",
            b"tz=UTC&extra",
            b"tz=UTC&extra=1",
            b"tz=UTC&",
            b"tz=%",
            b"tz=%A",
            b"tz=%GG",
            b"tz=%FF",
            b"tz=\xff",
        ] {
            assert!(display_setting_field(body, "tz").is_none());
        }
    }

    #[test]
    fn public_base_url_normalizes_and_rejects_bad_input() {
        assert_eq!(normalize_public_base_url("  "), Ok(None));
        assert_eq!(
            normalize_public_base_url("https://vpn.example.com/"),
            Ok(Some("https://vpn.example.com".into()))
        );
        assert_eq!(
            normalize_public_base_url("https://example.com/vpn/"),
            Ok(Some("https://example.com/vpn".into()))
        );
        assert!(normalize_public_base_url("ftp://example.com").is_err());
        assert!(normalize_public_base_url("https://example.com/?a=1").is_err());
        assert!(normalize_public_base_url("https://u:p@example.com").is_err());
        assert!(normalize_public_base_url("not a url").is_err());
        for address in [
            "http:unspecified",
            "https:/example.org",
            "https:///example.org",
            "https:////example.org",
            "http://",
            "http://:443",
            "https://@example.org",
            "https://user@example.org",
            "https://example.org?private-sentinel",
            "https://example.org/#private-sentinel",
            "https://example.org\\private-sentinel",
            "https://exam\nple.org",
            "https://example.org/a\rb",
            "https://example.org/a\tb",
            "http://example.org/a\0b",
            "https://example.org/a\u{0085}b",
        ] {
            let result = normalize_public_base_url(address);
            assert!(result.is_err_and(|message| !message.contains("private-sentinel")));
        }
        for (address, expected) in [
            (" HTTPS://Example.Com:443/a/// ", "https://example.com/a"),
            (
                "http://[2001:db8::1]:8080/vpn/",
                "http://[2001:db8::1]:8080/vpn",
            ),
            (
                "https://example.org:8443/a@b/%2F/",
                "https://example.org:8443/a@b/%2F",
            ),
        ] {
            assert_eq!(
                normalize_public_base_url(address),
                Ok(Some(expected.into()))
            );
        }
        let prefix = "https://example.org/";
        let limit = format!("{prefix}{}", "x".repeat(512 - prefix.len()));
        assert_eq!(normalize_public_base_url(&limit), Ok(Some(limit.clone())));
        assert!(normalize_public_base_url(&format!("{limit}x")).is_err());
    }

    #[test]
    fn public_base_url_byte_limit_applies_to_the_serialized_path_on_resave() {
        let prefix = "https://example.org/";
        let expanded = format!("{prefix}{}", "я".repeat(100));
        assert!(expanded.len() < 512);
        assert!(normalize_public_base_url(&expanded).is_err());

        // Each letter takes six bytes after percent encoding. Trailing slashes are removed first.
        let input = format!("{prefix}{}///", "я".repeat(82));
        let canonical = format!("{prefix}{}", "%D1%8F".repeat(82));
        assert_eq!(canonical.len(), 512);
        assert_eq!(
            normalize_public_base_url(&input),
            Ok(Some(canonical.clone()))
        );
        assert_eq!(normalize_public_base_url(&canonical), Ok(Some(canonical)));
    }

    #[test]
    fn unreadable_public_address_does_not_expose_errors_or_an_empty_form() {
        for (lang, message) in [
            (Locale::En, "Could not read the public address"),
            (Locale::Ru, "Не удалось прочитать публичный адрес"),
        ] {
            let page = settings_public_address_section(Err("private-storage-diagnostic"), lang)
                .into_string();
            assert!(page.contains(message));
            assert!(!page.contains("private-storage-diagnostic"));
            assert!(!page.contains("<form"));
        }
    }

    #[test]
    fn geoip_default_download_directory_does_not_enable_lookups() {
        for (lang, unconfigured, unsupported) in [
            (
                Locale::En,
                "A restart alone will not enable lookups",
                "does not support GeoIP",
            ),
            (
                Locale::Ru,
                "Одного перезапуска недостаточно",
                "не поддерживает поиск по базам GeoIP",
            ),
        ] {
            let status = geoip_lookup_status(lang, false, false).into_string();
            if cfg!(feature = "geoip") {
                assert!(status.contains("VPNCTLD_GEOIP_DIR") && status.contains(unconfigured));
            } else {
                assert!(status.contains(unsupported));
            }
        }
    }

    #[test]
    fn geoip_distinguishes_disk_files_from_databases_loaded_at_startup() -> std::io::Result<()> {
        let dir = tempfile::tempdir()?;
        let city = dir.path().join("GeoLite2-City.mmdb");
        let asn = dir.path().join("GeoLite2-ASN.mmdb");
        std::fs::write(&city, b"placeholder")?;
        std::fs::create_dir(&asn)?;
        for (lang, present, invalid, empty, missing, loaded) in [
            (
                Locale::En,
                "present on disk",
                "not a regular file",
                "empty file",
                "(missing",
                "loaded at least one database at startup",
            ),
            (
                Locale::Ru,
                "есть на диске",
                "нет обычного файла",
                "пустой файл",
                "файл отсутствует",
                "загрузил хотя бы одну базу",
            ),
        ] {
            let page = geoip_section_for_dir(lang, Some(dir.path()), false).into_string();
            assert!(page.contains(present) && page.contains(invalid));
            assert!(!page.contains(loaded));
            assert!(page.contains(r#"aria-describedby="geoip-update-help""#));
            assert!(page.contains(r#"role="log""#));
            std::fs::write(&city, b"")?;
            std::fs::remove_dir(&asn)?;
            let page = geoip_section_for_dir(lang, Some(dir.path()), true).into_string();
            assert!(page.contains(empty) && page.contains(missing) && page.contains(loaded));
            std::fs::write(&city, b"placeholder")?;
            std::fs::create_dir(&asn)?;
        }
        Ok(())
    }
}
