use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use vpnctl_core::ServerId;
use vpnctl_inventory::{
    BillingCycle, ServerBillingInput, ServerMeteredBillingInput, SqliteInventoryError,
};

use super::super::helpers::{bad_request, error_resp, internal_error, not_found};
use crate::AppState;
use crate::http_util::form_field;
use crate::i18n::{Locale, tr};

pub(crate) async fn server_set_billing(
    Path(server_id): Path<String>,
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let sid = ServerId(server_id.clone());

    match state.inv.get_server(&sid).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(&format!("no such server '{server_id}'")),
        Err(e) => return internal_error(anyhow::Error::new(e)),
    }

    let return_to = safe_return_to(form_field(&body, "return_to"));
    match form_field(&body, "billing_mode").as_deref() {
        Some(mode @ ("clear-calendar" | "clear-metered")) => {
            if let Err(e) = state
                .inv
                .clear_server_billing(&sid, mode == "clear-metered")
                .await
            {
                return save_billing_error(e);
            }
            return Redirect::to(&return_to).into_response();
        }
        Some("metered") => {
            let input = match parse_metered_billing(&body) {
                Ok(input) => input,
                Err(message) => return bad_request(message),
            };
            if let Err(e) = state.inv.set_server_metered_billing(&sid, &input).await {
                return save_billing_error(e);
            }
            return Redirect::to(&return_to).into_response();
        }
        Some("calendar") | None => {}
        Some(_) => return bad_request("invalid billing mode"),
    }

    let Some(due_date) = form_field(&body, "due_date") else {
        return bad_request("due_date is required");
    };
    if vpnctl_inventory::validate_due_date(&due_date).is_err() {
        return bad_request("due_date must be in YYYY-MM-DD format");
    }

    let cycle_str = form_field(&body, "billing_cycle").unwrap_or_else(|| "monthly".into());
    let Ok(cycle) = cycle_str.parse::<BillingCycle>() else {
        return bad_request("invalid billing_cycle");
    };

    let amount_str = form_field(&body, "amount").unwrap_or_default();
    let amount_cents = match parse_amount_to_cents(&amount_str) {
        Ok(c) => c,
        Err(error) => return bad_request(error.message(Locale::from_request(&headers))),
    };

    let currency = form_field(&body, "currency")
        .unwrap_or_else(|| "EUR".into())
        .trim()
        .to_uppercase();
    if currency.is_empty() || currency.len() > 8 {
        return bad_request("currency must be 1-8 characters");
    }

    let auto_renew = matches!(
        form_field(&body, "auto_renew").as_deref(),
        Some("1") | Some("true") | Some("on")
    );

    let billing_url = form_field(&body, "billing_url")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    if let Some(ref u) = billing_url
        && !u.starts_with("http://")
        && !u.starts_with("https://")
    {
        return bad_request("billing_url must start with http:// or https://");
    }

    let notes = form_field(&body, "notes")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let initial_payments_count = form_field(&body, "initial_payments_count")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&n| n > 0);

    let input = ServerBillingInput {
        due_date,
        billing_cycle: cycle,
        amount_cents,
        currency,
        auto_renew,
        billing_url,
        notes,
        initial_payments_count,
    };

    if let Err(e) = state.inv.set_server_billing(&sid, &input).await {
        return save_billing_error(e);
    }

    Redirect::to(&return_to).into_response()
}

fn save_billing_error(error: SqliteInventoryError) -> Response {
    match error {
        SqliteInventoryError::Invalid(message) => bad_request(&message),
        error => internal_error(anyhow::Error::new(error)),
    }
}

fn parse_metered_billing(body: &str) -> Result<ServerMeteredBillingInput, &'static str> {
    let cadence = form_field(body, "cadence")
        .and_then(|value| value.parse().ok())
        .ok_or("billing cadence must be hourly or ten-minutes")?;
    let currency = form_field(body, "currency")
        .unwrap_or_default()
        .trim()
        .to_ascii_uppercase();
    let monthly_estimate_micros = form_field(body, "monthly_estimate")
        .and_then(|value| parse_amount_to_micros(&value))
        .ok_or("monthly estimate must be a positive decimal with up to six places")?;
    let hourly_rate_micros = form_field(body, "hourly_rate")
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            parse_amount_to_micros(&value)
                .ok_or("hourly rate must be a positive decimal with up to six places")
        })
        .transpose()?;
    Ok(ServerMeteredBillingInput {
        currency,
        monthly_estimate_micros,
        hourly_rate_micros,
        cadence,
    })
}

fn parse_amount_to_micros(value: &str) -> Option<i64> {
    let amount = value.trim();
    let (whole, fraction) = amount.split_once(['.', ',']).unwrap_or((amount, ""));
    if (whole.is_empty() && fraction.is_empty())
        || fraction.len() > 6
        || !whole
            .bytes()
            .chain(fraction.bytes())
            .all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let units: i64 = if whole.is_empty() {
        0
    } else {
        whole.parse().ok()?
    };
    let micros = if fraction.is_empty() {
        0
    } else {
        fraction.parse::<i64>().ok()? * 10_i64.pow(6 - fraction.len() as u32)
    };
    let result = units.checked_mul(1_000_000)?.checked_add(micros)?;
    (result > 0).then_some(result)
}

pub(crate) async fn server_advance_billing(
    Path(server_id): Path<String>,
    State(state): State<AppState>,
    body: String,
) -> Response {
    let sid = ServerId(server_id.clone());

    match state.inv.get_server(&sid).await {
        Ok(Some(_)) => {}
        Ok(None) => return not_found(&format!("no such server '{server_id}'")),
        Err(e) => return internal_error(anyhow::Error::new(e)),
    }

    if let Err(e) = state.inv.advance_server_billing_cycle(&sid).await {
        return internal_error(anyhow::Error::new(e));
    }

    let return_to = safe_return_to(form_field(&body, "return_to"));
    Redirect::to(&return_to).into_response()
}

pub(crate) async fn billing_update_settings(
    State(state): State<AppState>,
    body: String,
) -> Response {
    let display_currency = form_field(&body, "display_currency")
        .map(|s| s.trim().to_uppercase())
        .filter(|s| !s.is_empty() && s.len() <= 8);

    let default_markup_bps = form_field(&body, "markup_coeff").and_then(|s| {
        let clean = s.trim().replace(',', ".");
        clean
            .parse::<f64>()
            .ok()
            .map(|f| (f * 10_000.0).round() as i64)
    });

    let auto_refresh =
        form_field(&body, "auto_refresh").map(|v| matches!(v.as_str(), "1" | "true" | "on"));

    let input = vpnctl_inventory::CurrencySettingsInput {
        display_currency,
        default_markup_bps,
        markup_overrides: None,
        rate_overrides: None,
        auto_refresh,
    };

    if let Err(e) = state.inv.set_currency_settings(&input).await {
        return internal_error(anyhow::Error::new(e));
    }

    let return_to = safe_return_to(form_field(&body, "return_to"));
    Redirect::to(&return_to).into_response()
}

pub(crate) async fn billing_refresh_rates(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: String,
) -> Response {
    let result = crate::exchange_rate_poller::refresh_exchange_rates(&state.inv).await;
    billing_refresh_response(&headers, &body, result)
}

fn billing_refresh_response(
    headers: &HeaderMap,
    body: &str,
    result: anyhow::Result<usize>,
) -> Response {
    if result.is_ok_and(|stored| stored > 0) {
        let return_to = safe_return_to(form_field(body, "return_to"));
        return Redirect::to(&return_to).into_response();
    }

    tracing::warn!(
        target = "vpnctld::currency",
        "manual exchange rate refresh failed"
    );
    error_resp(
        StatusCode::SERVICE_UNAVAILABLE,
        tr(
            Locale::from_request(headers),
            "Could not refresh exchange rates. Any saved rates are unchanged. Go back and click “Refresh rates” again in a few minutes.",
            "Не удалось обновить курсы валют. Ранее сохранённые курсы не изменились. Вернитесь назад и через несколько минут снова нажмите «Обновить курсы».",
        ),
    )
}

fn safe_return_to(raw: Option<String>) -> String {
    match raw {
        Some(r)
            if (r == "/admin/servers"
                || r.starts_with("/admin/servers/")
                || r.starts_with("/admin/servers?")
                || r.starts_with("/admin/servers#"))
                && !r.contains("//")
                && !r.contains("..")
                && !r.contains('\\')
                && !r
                    .chars()
                    .any(|c| c.is_ascii_control() || c.is_ascii_whitespace()) =>
        {
            r
        }
        _ => "/admin/servers/billing".to_string(),
    }
}

#[derive(Debug, PartialEq, Eq)]
enum AmountError {
    Invalid,
    ExcessPrecision,
    OutOfRange,
}

impl AmountError {
    fn message(&self, lang: Locale) -> &'static str {
        match self {
            Self::Invalid => tr(
                lang,
                "Enter a nonnegative amount such as 12.50 or 12,50. Enter 0 for free billing.",
                "Введите неотрицательную сумму, например 12,50 или 12.50. Для бесплатного тарифа укажите 0.",
            ),
            Self::ExcessPrecision => tr(
                lang,
                "Enter an amount with at most two decimal places.",
                "Укажите не более двух цифр после запятой или точки в сумме.",
            ),
            Self::OutOfRange => tr(
                lang,
                "Enter an amount no greater than 92233720368547758.07.",
                "Введите сумму не больше 92233720368547758,07.",
            ),
        }
    }
}

fn parse_amount_to_cents(value: &str) -> Result<i64, AmountError> {
    let amount = value.trim();
    if amount.is_empty() {
        return Ok(0);
    }
    let (whole, fraction) = amount.split_once(['.', ',']).unwrap_or((amount, ""));
    let digits = whole.bytes().chain(fraction.bytes());
    if (whole.is_empty() && fraction.is_empty()) || !digits.clone().all(|b| b.is_ascii_digit()) {
        return Err(AmountError::Invalid);
    }
    if fraction.len() > 2 {
        return Err(AmountError::ExcessPrecision);
    }

    // Append any missing hundredths and accumulate the exact integer value.
    digits
        .chain(std::iter::repeat_n(b'0', 2 - fraction.len()))
        .try_fold(0_i64, |value, digit| {
            value.checked_mul(10)?.checked_add(i64::from(digit - b'0'))
        })
        .ok_or(AmountError::OutOfRange)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use axum::http::header;

    #[test]
    fn calendar_amounts_preserve_free_billing_and_exact_hundredths() {
        for (value, cents) in [
            ("", 0),
            ("  ", 0),
            ("0", 0),
            ("0,00", 0),
            (".5", 50),
            (",05", 5),
            (" 0007,3 ", 730),
            ("12.", 1200),
            ("12", 1200),
            ("12.34", 1234),
            ("92233720368547758", i64::MAX - 7),
            ("92233720368547758.06", i64::MAX - 1),
            ("92233720368547758.07", i64::MAX),
            ("92233720368547758,07", i64::MAX),
        ] {
            assert_eq!(parse_amount_to_cents(value), Ok(cents), "{value:?}");
        }
    }

    #[test]
    fn calendar_amounts_reject_malformed_excess_precision_and_overflow() {
        for value in [
            ".", ",", " . ", "-1", "+1", "1 000", "1e2", "1..2", "1,2.3", "0.2x", "１２",
        ] {
            assert_eq!(
                parse_amount_to_cents(value),
                Err(AmountError::Invalid),
                "{value:?}"
            );
        }
        for value in [".001", "1.234", "1,000", "92233720368547758.070"] {
            assert_eq!(
                parse_amount_to_cents(value),
                Err(AmountError::ExcessPrecision),
                "{value}"
            );
        }
        for value in [
            "92233720368547758.08",
            "92233720368547758,1",
            "92233720368547759",
            "999999999999999999999999",
        ] {
            assert_eq!(
                parse_amount_to_cents(value),
                Err(AmountError::OutOfRange),
                "{value}"
            );
        }
    }

    #[tokio::test]
    async fn invalid_calendar_amounts_do_not_change_billing_payments_or_audit() {
        use std::sync::Arc;
        use vpnctl_core::{KernelId, Registry, Server};
        use vpnctl_inventory::SqliteInventory;

        let dir = tempfile::tempdir().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("billing.db"))
            .await
            .unwrap();
        let sid = ServerId("billing-fixture".into());
        inv.add_server(&Server {
            id: sid.clone(),
            address: "192.0.2.25".into(),
            ssh_port: 22,
            ssh_user: "fixture".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![],
            trusted_host_fingerprint: None,
            hoster: "fixture".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        })
        .await
        .unwrap();
        let (state, writer) =
            crate::app::make_app_state_for_tests(inv.clone(), Arc::new(Registry::new()));
        let submit = |headers, body| {
            server_set_billing(Path(sid.0.clone()), State(state.clone()), headers, body)
        };

        for (field, expected) in [
            ("", 0),
            ("&amount=.5", 50),
            ("&amount=0", 0),
            ("&amount=92233720368547758%2C07", i64::MAX),
        ] {
            let body = format!("due_date=2027-02-01&billing_cycle=annual{field}");
            assert_eq!(
                submit(HeaderMap::new(), body).await.status(),
                StatusCode::SEE_OTHER
            );
            assert_eq!(
                inv.get_server_billing(&sid)
                    .await
                    .unwrap()
                    .unwrap()
                    .amount_cents,
                expected
            );
        }
        let before = inv.get_server_billing(&sid).await.unwrap();
        let audit = inv.audit_counts(None, None, None, None).await.unwrap();
        for (amount, cookie, guidance) in [
            (".", "vpnctl_lang=en", "12.50"),
            ("1.235", "vpnctl_lang=ru", "не более двух цифр"),
            (
                "92233720368547758.08",
                "vpnctl_lang=en",
                "92233720368547758.07",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookie.parse().unwrap());
            let body = format!(
                "billing_mode=calendar&due_date=2027-03-01&initial_payments_count=1&amount={amount}"
            );
            let response = submit(headers, body).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let bytes = axum::body::to_bytes(response.into_body(), 1024)
                .await
                .unwrap();
            assert!(std::str::from_utf8(&bytes).unwrap().contains(guidance));
            assert_eq!(inv.get_server_billing(&sid).await.unwrap(), before);
            assert!(inv.list_server_payments(&sid).await.unwrap().is_empty());
            assert_eq!(
                inv.audit_counts(None, None, None, None).await.unwrap(),
                audit
            );
        }
        writer.abort();
    }

    #[test]
    fn manual_rate_refresh_redirects_to_a_safe_target_only_after_saving() {
        for (body, target) in [
            (
                "return_to=%2Fadmin%2Fservers%3Ftab%3Dbilling",
                "/admin/servers?tab=billing",
            ),
            (
                "return_to=https%3A%2F%2Fexample.invalid",
                "/admin/servers/billing",
            ),
        ] {
            let response = billing_refresh_response(&HeaderMap::new(), body, Ok(2));
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(response.headers()[header::LOCATION], target);
        }
    }

    #[tokio::test]
    async fn manual_rate_refresh_failure_is_localized_actionable_and_opaque() {
        for (cookie, saved, retry) in [
            (
                "vpnctl_lang=en",
                "saved rates are unchanged",
                "Refresh rates",
            ),
            (
                "vpnctl_lang=ru",
                "сохранённые курсы не изменились",
                "Обновить курсы",
            ),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::COOKIE, cookie.parse().unwrap());
            for result in [
                Err(anyhow::anyhow!("private error https://example.invalid")),
                Ok(0),
            ] {
                let response =
                    billing_refresh_response(&headers, "return_to=/admin/servers", result);
                assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
                assert!(!response.headers().contains_key(header::LOCATION));
                let bytes = axum::body::to_bytes(response.into_body(), 1024)
                    .await
                    .unwrap();
                let text = std::str::from_utf8(&bytes).unwrap();
                assert!(text.contains(saved) && text.contains(retry));
                assert!(!text.contains("private error") && !text.contains("example.invalid"));
            }
        }
    }

    #[test]
    fn metered_amount_parser_preserves_millionths_and_rejects_overflow() {
        assert_eq!(parse_amount_to_micros("12,345678"), Some(12_345_678));
        assert_eq!(parse_amount_to_micros(".000001"), Some(1));
        assert_eq!(parse_amount_to_micros("15"), Some(15_000_000));
        assert_eq!(
            parse_amount_to_micros("9223372036854.775807"),
            Some(i64::MAX)
        );
        for invalid in [
            "",
            ".",
            "0",
            "-1",
            "1e3",
            "1,2.3",
            "1.2345678",
            "9223372036854.775808",
        ] {
            assert_eq!(parse_amount_to_micros(invalid), None);
        }
    }

    #[test]
    fn safe_return_to_validation() {
        assert_eq!(
            safe_return_to(Some("/admin/servers".into())),
            "/admin/servers"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers/billing".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers/123".into())),
            "/admin/servers/123"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers?tab=billing".into())),
            "/admin/servers?tab=billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers#details".into())),
            "/admin/servers#details"
        );

        assert_eq!(
            safe_return_to(Some("/admin/servers_evil".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/serversfoo".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers//evil.com".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers/../users".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers\\evil".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers\r\nLocation: http://evil.com".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers\tjavascript:alert(1)".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers/123\0evil".into())),
            "/admin/servers/billing"
        );
        assert_eq!(
            safe_return_to(Some("/admin/servers evil".into())),
            "/admin/servers/billing"
        );
        assert_eq!(safe_return_to(None), "/admin/servers/billing");
    }

    #[test]
    fn safe_return_to_rejects_ascii_controls_inside_allowed_targets() {
        for byte in (0u8..=b' ').chain(std::iter::once(0x7f)) {
            for target in [
                format!("/admin/servers/123{}tail", char::from(byte)),
                format!("/admin/servers?name=a{}b", char::from(byte)),
                format!("/admin/servers#section{}tail", char::from(byte)),
            ] {
                assert_eq!(
                    safe_return_to(Some(target)),
                    "/admin/servers/billing",
                    "byte {byte:#04x}"
                );
            }
        }
        for target in [
            "/admin/servers?name=two%20words#details",
            "/admin/servers/123?value=%09%00%7F",
        ] {
            assert_eq!(safe_return_to(Some(target.to_string())), target);
        }
    }
}
