#![allow(clippy::unwrap_used)]

use super::*;

fn camp(balance: f64, hourly: f64, monthly: f64, runway: Option<f64>) -> ServersCampSummary {
    serde_json::from_value::<ServersCampSummary>(serde_json::json!({
        "paid_balance_eur": balance,
        "hourly_eur": hourly,
        "monthly_eur": monthly,
        "runway_days": runway,
    }))
    .unwrap()
    .validate()
    .unwrap()
}

#[test]
fn serverscamp_warns_on_either_seven_day_threshold_and_distinguishes_zero() {
    let by_reserve = serverscamp_balance(&camp(42.0, 0.125, 21.0, Some(14.0)), Locale::En).0;
    assert!(by_reserve.contains("Top up soon"));
    assert!(by_reserve.contains("7.00 d"));
    assert!(by_reserve.contains("14.00 d"));
    assert!(by_reserve.contains("one month of the current VPS fleet cost"));

    let by_provider = serverscamp_balance(&camp(42.0, 0.125, 10.0, Some(7.0)), Locale::En).0;
    assert!(by_provider.contains("Top up soon"));

    let funded = serverscamp_balance(&camp(43.0, 0.125, 21.0, Some(14.0)), Locale::En).0;
    assert!(!funded.contains("Top up"));

    let zero = serverscamp_balance(&camp(0.0, 0.0, 0.0, None), Locale::En).0;
    assert!(zero.contains("0.00 EUR"));
    assert!(zero.contains("No current hourly VPS spend."));
    assert!(zero.contains("Top up now"));
    assert!(!zero.contains("Top up soon"));
}

#[test]
fn provider_rows_keep_other_balances_visible_and_localize_status() {
    let panel = Balances {
        serverscamp: Err(ReadIssue::RequestFailed),
        serverspace: Ok(ServerspaceBalance {
            project_id: 42,
            balance: 0.0,
            currency: "EUR".into(),
            runway_days: None,
        }),
    };
    let english = panel.render(Locale::En).0;
    assert!(english.contains("Provider balances"));
    assert!(english.contains("Could not load the balance from the API."));
    assert!(english.contains("Project 42"));
    assert!(english.contains("Top up now"));
    assert!(!english.contains("Estimated runway"));
    assert!(english.contains("Balance unavailable through the API."));
    assert!(english.contains("https://portal.clouding.io/"));
    assert_eq!(english.matches("0.00 EUR").count(), 1);

    let russian = panel.render(Locale::Ru).0;
    assert!(russian.contains("Балансы у провайдеров"));
    assert!(russian.contains("Не удалось получить баланс через API."));
    assert!(russian.contains("Проект 42"));
    assert!(russian.contains("0,00 EUR"));
    assert!(russian.contains("Пополните баланс сейчас"));
    assert!(russian.contains("Баланс недоступен через API."));
}

#[test]
fn serverspace_shows_low_runway_at_verified_historical_spend() {
    let balance = ServerspaceBalance {
        project_id: 42,
        balance: 14.0,
        currency: "EUR".into(),
        runway_days: Some(7.0),
    };
    let rendered = serverspace_balance(&balance, Locale::En).0;
    assert!(rendered.contains("average spend over seven completed days"));
    assert!(rendered.contains("7.00 d"));
    assert!(rendered.contains("Top up soon"));
}
