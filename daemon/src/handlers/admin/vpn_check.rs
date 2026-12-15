//! Operator observations are independent of automatic path and deployment state.
use super::helpers::{bad_request, error_resp, format_msk_iso, internal_error, not_found};
use crate::AppState;
use crate::http_util::path_segment_encode;
use crate::i18n::{Locale, tr};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Redirect, Response};
use chrono::{DateTime, Duration, Utc};
use maud::{Markup, html};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use vpnctl_core::{Server, ServerId};

const ACTION: &str = "server.vpn_check";
const CHOICES: &[(&str, &str, &str)] = &[
    ("direct", "Direct VPN works", "VPN работает напрямую"),
    (
        "partial",
        "VPN partially available",
        "VPN работает частично",
    ),
    (
        "relay",
        "VPN via relay only",
        "VPN только через другой сервер",
    ),
    (
        "ipv6",
        "Direct IPv6 works · direct IPv4 failed",
        "Напрямую только по IPv6",
    ),
    ("failed", "VPN connection failed", "VPN не подключается"),
    ("stopped", "Stopped by provider", "Выключен у хостера"),
];

fn label(code: &str, lang: Locale) -> Option<&'static str> {
    CHOICES
        .iter()
        .find(|item| item.0 == code)
        .map(|item| tr(lang, item.1, item.2))
}

fn endpoint(server: &Server) -> String {
    let mut hash = Sha256::new();
    hash.update(&server.id.0);
    hash.update([0]);
    hash.update(&server.address);
    hash.update([0]);
    hash.update(
        server
            .trusted_host_fingerprint
            .as_deref()
            .unwrap_or_default(),
    );
    format!("{:x}", hash.finalize())
}

#[derive(Deserialize)]
struct ResultData {
    endpoint: String,
    status: String,
    note: String,
}

pub(super) struct Report {
    revision: i64,
    result: Option<(DateTime<Utc>, ResultData)>,
}

pub(super) async fn load(state: &AppState, server: &Server) -> Option<Report> {
    let row = state
        .inv
        .latest_audit_for_target_action(&server.id.0, ACTION)
        .await
        .ok()?;
    let revision = row.as_ref().map_or(0, |entry| entry.id);
    let result = row.and_then(|entry| {
        let data: ResultData = serde_json::from_value(entry.payload?).ok()?;
        (data.endpoint == endpoint(server) && label(&data.status, Locale::En).is_some())
            .then_some((entry.ts, data))
    });
    Some(Report { revision, result })
}

pub(super) fn badge(report: Option<&Report>, lang: Locale) -> Markup {
    let Some((at, data)) = report.and_then(|r| r.result.as_ref()) else {
        return html! {};
    };
    let stale = !(Duration::zero()..Duration::hours(24)).contains(&(Utc::now() - *at));
    html! {
        span.ed-vpn-report data-vpn-check=(data.status) data-stale=(stale.to_string()) {
            b { (label(&data.status, lang).unwrap_or_default()) }
            @if !data.note.is_empty() { span { (data.note) } }
            time datetime=(at.to_rfc3339()) {
                (tr(lang, "Manual check · ", "Вручную · ")) (format_msk_iso(*at))
                @if stale { " · " (tr(lang, "Check again", "Проверить снова")) }
            }
        }
    }
}

pub(super) fn editor(server: &Server, report: Option<&Report>, lang: Locale) -> Markup {
    let Some(report) = report else {
        return html! { p { (tr(lang, "Could not load the manual VPN check.", "Не удалось загрузить отметку о проверке VPN.")) } };
    };
    let action = format!(
        "/admin/servers/{}/vpn-check",
        path_segment_encode(&server.id.0)
    );
    html! {
        section #vpn-check.ed-card {
            (badge(Some(report), lang))
            details {
                summary { (tr(lang, "Record a VPN check", "Отметить результат проверки VPN")) }
                p.ed-form-hint {
                    (tr(lang, "Records a manual observation in the audit log. Leave out secrets and personal data. Routes and subscriptions stay unchanged.",
                        "Результат ручной проверки попадёт в журнал. Не указывайте ключи и личные данные. Маршруты и подписки останутся прежними."))
                }
                form.ed-form method="post" action=(action) {
                    input type="hidden" name="endpoint" value=(endpoint(server));
                    input type="hidden" name="previous" value=(report.revision);
                    div.ed-form-grid {
                        div.ed-form-row {
                            label.ed-form-label for="vpn-result" { (tr(lang, "Result", "Результат")) }
                            select.ed-field id="vpn-result" name="status" required {
                                option value="" { (tr(lang, "Choose a result", "Выберите результат")) }
                                @for &(code, en, ru) in CHOICES {
                                    option value=(code) { (tr(lang, en, ru)) }
                                }
                                @if report.result.is_some() {
                                    option value="clear" { (tr(lang, "Clear the mark", "Снять отметку")) }
                                }
                            }
                        }
                        div.ed-form-row {
                            label.ed-form-label for="vpn-note" { (tr(lang, "Network or protocol (optional)", "Сеть или протокол (необязательно)")) }
                            input.ed-field id="vpn-note" name="note" maxlength="120";
                        }
                    }
                    button.ed-abtn.ed-abtn--secondary type="submit" { (tr(lang, "Save result", "Сохранить результат")) }
                }
            }
        }
    }
}

pub(crate) async fn save(
    State(state): State<AppState>,
    Path(id): Path<String>,
    body: String,
) -> Response {
    let server = match state.inv.get_server(&ServerId(id.clone())).await {
        Ok(Some(server)) => server,
        Ok(None) => return not_found(&format!("no such server '{id}'")),
        Err(error) => return internal_error(error.into()),
    };
    let mut fields = std::collections::HashMap::new();
    for (key, value) in url::form_urlencoded::parse(body.as_bytes()) {
        if fields.insert(key, value).is_some() {
            return bad_request("duplicate VPN check field");
        }
    }
    let status = fields.get("status").map_or("", |s| s.as_ref());
    let note = fields.get("note").map_or("", |s| s.trim());
    if status != "clear" && label(status, Locale::En).is_none() {
        return bad_request("expected direct, partial, relay, ipv6, failed, stopped or clear");
    }
    if note.chars().count() > 120 || note.chars().any(char::is_control) {
        return bad_request("VPN check note must be one line of at most 120 characters");
    }
    let Some(previous) = fields.get("previous").and_then(|s| s.parse::<i64>().ok()) else {
        return bad_request("missing or invalid previous VPN check");
    };
    let key = endpoint(&server);
    let conflict = || {
        error_resp(
            StatusCode::CONFLICT,
            "server or result changed, reload before saving",
        )
    };
    if fields.get("endpoint").map(|v| v.as_ref()) != Some(key.as_str()) {
        return conflict();
    }
    if status == "clear" {
        match load(&state, &server).await {
            Some(report) if report.result.is_some() && report.revision == previous => {}
            _ => return conflict(),
        }
    }
    let payload = serde_json::json!({
        "endpoint": key, "status": status, "note": if status == "clear" { "" } else { note }
    });
    match state
        .inv
        .record_vpn_check(&server, previous, &payload)
        .await
    {
        Ok(true) => Redirect::to(&format!(
            "/admin/servers/{}/status#vpn-check",
            path_segment_encode(&id)
        ))
        .into_response(),
        Ok(false) => conflict(),
        Err(error) => internal_error(error.into()),
    }
}
