use axum::extract::{Path, State};
use axum::response::{IntoResponse, Redirect, Response};
use vpnctl_core::ServerId;
use vpnctl_inventory::{
    BillingCycle, ServerBillingInput, ServerMeteredBillingInput, SqliteInventoryError,
};

use super::super::helpers::{bad_request, internal_error, not_found};
use crate::AppState;
use crate::http_util::form_field;

pub(crate) async fn server_set_billing(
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
        Err(e) => return bad_request(&format!("invalid amount: {e}")),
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

pub(crate) async fn billing_refresh_rates(State(state): State<AppState>, body: String) -> Response {
    if let Err(e) = crate::exchange_rate_poller::refresh_exchange_rates(&state.inv).await {
        tracing::warn!(target = "vpnctld::currency", error = %e, "manual refresh_exchange_rates failed");
    }

    let return_to = safe_return_to(form_field(&body, "return_to"));
    Redirect::to(&return_to).into_response()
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

fn parse_amount_to_cents(s: &str) -> std::result::Result<i64, String> {
    let s = s.trim().replace(',', ".");
    if s.is_empty() {
        return Ok(0);
    }
    if s.starts_with('-') {
        return Err("amount cannot be negative".into());
    }
    let parts: Vec<&str> = s.split('.').collect();
    match parts.len() {
        1 => {
            if !parts[0].chars().all(|c| c.is_ascii_digit()) {
                return Err("invalid amount number".into());
            }
            let units: i64 = parts[0].parse().map_err(|_| "invalid number".to_string())?;
            Ok(units.saturating_mul(100))
        }
        2 => {
            let units: i64 = if parts[0].is_empty() {
                0
            } else {
                if !parts[0].chars().all(|c| c.is_ascii_digit()) {
                    return Err("invalid amount number".into());
                }
                parts[0].parse().map_err(|_| "invalid number".to_string())?
            };
            let dec = parts[1];
            if !dec.chars().all(|c| c.is_ascii_digit()) {
                return Err("invalid decimal digits".into());
            }
            let digits: String = dec.chars().take(2).collect();
            let cents: i64 = match digits.len() {
                1 => {
                    digits
                        .parse::<i64>()
                        .map_err(|_| "invalid decimal".to_string())?
                        * 10
                }
                2 => digits
                    .parse::<i64>()
                    .map_err(|_| "invalid decimal".to_string())?,
                _ => 0,
            };
            Ok(units.saturating_mul(100).saturating_add(cents))
        }
        _ => Err("invalid decimal format".into()),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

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
