#![allow(clippy::unwrap_used)]

use super::*;

#[test]
fn serverscamp_requires_valid_rates_and_explicit_runway() {
    let mut wire = serde_json::json!({
        "paid_balance_eur": 42.0,
        "hourly_eur": 0.125,
        "monthly_eur": 21.0,
        "runway_days": 14.0,
    });
    let parse = |value| {
        serde_json::from_value::<ServersCampSummary>(value)
            .map_err(|_| ReadIssue::InvalidResponse)?
            .validate()
    };
    let summary = parse(wire.clone()).unwrap();
    assert_eq!(summary.runway_days, Some(14.0));
    assert_eq!(summary.reserve_days(), Some(7.0));

    wire["paid_balance_eur"] = 8.into();
    assert_eq!(parse(wire.clone()).unwrap().reserve_days(), Some(0.0));

    wire["runway_days"] = serde_json::Value::Null;
    assert!(parse(wire.clone()).is_err());
    wire["hourly_eur"] = 0.into();
    let idle = parse(wire.clone()).unwrap();
    assert_eq!(idle.runway_days, None);
    assert_eq!(idle.reserve_days(), None);

    wire["monthly_eur"] = (-1).into();
    assert!(parse(wire.clone()).is_err());
    wire["monthly_eur"] = 0.into();
    wire["runway_days"] = (-1).into();
    assert!(parse(wire.clone()).is_err());
    wire.as_object_mut().unwrap().remove("runway_days");
    assert!(parse(wire).is_err());
}

fn week() -> (NaiveDate, NaiveDate) {
    (
        NaiveDate::from_ymd_opt(2026, 1, 29).unwrap(),
        NaiveDate::from_ymd_opt(2026, 2, 4).unwrap(),
    )
}

fn consumption() -> Consumption {
    consumption_with_costs("14.0", ["2.0"; CONSUMPTION_DAYS])
}

// Feed the original numbers to the production decoder. Going through a JSON
// Value first would already round some of the large decimal fixtures to f64.
fn consumption_with_costs(weekly: &str, daily: [&str; CONSUMPTION_DAYS]) -> Consumption {
    let (from, to) = week();
    let days = daily
        .into_iter()
        .enumerate()
        .rev()
        .map(|(offset, cost)| {
            let date = from + Days::new(offset as u64);
            format!(r#"{{"date":"{date}","total":{cost}}}"#)
        })
        .collect::<Vec<_>>()
        .join(",");
    let wire = format!(
        r#"{{
        "consumption": {{
            "from": "{from}",
            "to": "{to}",
            "currency": "EUR",
            "is_final": true,
            "total": {weekly},
            "days": [{days}]
        }}
    }}"#
    );
    serde_json::from_str::<ConsumptionResponse>(&wire)
        .unwrap()
        .consumption
}

fn project(currency: &str) -> Project {
    let wire = serde_json::json!({
        "project": { "id": 42, "balance": 14.0, "currency": currency, "state": "active" },
    });
    serde_json::from_value::<ProjectResponse>(wire)
        .unwrap()
        .project
}

#[test]
fn serverspace_requires_the_configured_project_and_well_formed_money() {
    let (from, to) = week();
    assert!(matches!(
        project("EUR").verified_balance(43, Some(consumption()), from, to),
        Err(ReadIssue::ProjectMismatch)
    ));
    for invalid_currency in ["euR", "EUR ", "€", "EU", "E1R"] {
        assert!(matches!(
            project(invalid_currency).verified_balance(42, None, from, to),
            Err(ReadIssue::InvalidResponse)
        ));
    }
    let balance = project("EUR")
        .verified_balance(42, Some(consumption()), from, to)
        .unwrap();
    assert_eq!(balance.balance, 14.0);
    assert_eq!(balance.runway_days, Some(7.0));
}

#[test]
fn serverspace_checks_weekly_cost_against_the_seven_daily_costs() {
    let (from, to) = week();
    for (weekly, runway) in [
        ("13.95", None),
        ("13.96", Some(7.0)),
        ("14.01", Some(7.0)),
        ("14.04", Some(7.0)),
        ("14.05", None),
        ("140.0", None),
    ] {
        let history = consumption_with_costs(weekly, ["2.0"; CONSUMPTION_DAYS]);
        let balance = project("EUR")
            .verified_balance(42, Some(history), from, to)
            .unwrap();
        assert_eq!(balance.balance, 14.0);
        assert_eq!(balance.runway_days, runway, "weekly total {weekly}");
    }
}

#[test]
fn serverspace_tolerance_stays_at_four_cents_for_large_json_numbers() {
    let (from, to) = week();
    let daily = [
        "9999999999999.97",
        "0.01",
        "2.00e-2",
        "0",
        "0.0",
        "-0.0",
        "0",
    ];
    for (weekly, trusted) in [
        ("9999999999999.95", false),
        ("9999999999999.959999999999999999", false),
        ("9999999999999.96", true),
        ("1e+13", true),
        ("1000000000000004E-2", true),
        ("10000000000000.0400000000000000000", true),
        ("10000000000000.040000000000000001", false),
        ("10000000000000.05", false),
    ] {
        let history = consumption_with_costs(weekly, daily);
        let balance = project("EUR")
            .verified_balance(42, Some(history), from, to)
            .unwrap();
        assert_eq!(balance.balance, 14.0);
        assert_eq!(
            balance.runway_days.is_some(),
            trusted,
            "weekly total {weekly}"
        );
    }
}

fn assert_balance_without_runway(history: Consumption) {
    let (from, to) = week();
    let balance = project("EUR")
        .verified_balance(42, Some(history), from, to)
        .unwrap();
    assert_eq!(balance.project_id, 42);
    assert_eq!(balance.balance, 14.0);
    assert_eq!(balance.runway_days, None);
}

#[test]
fn serverspace_retains_balance_without_valid_positive_consumption() {
    for change in [
        (|history: &mut Consumption| history.is_final = false) as fn(&mut Consumption),
        |history| history.currency = "USD".into(),
        |history| history.from = "2026-01-28".into(),
        |history| history.to = "2026-02-05".into(),
        |history| history.days[0].date = history.days[1].date.clone(),
        |history| history.days.truncate(6),
    ] {
        let mut history = consumption();
        change(&mut history);
        assert_balance_without_runway(history);
    }
    for (weekly, day) in [
        ("14", "-2"),
        ("-14", "2"),
        ("14", "20"),
        ("0", "0.001"),
        ("0.01", "0"),
        ("0", "0"),
        ("1e100", "2"),
        ("1e-100", "0.001"),
        ("14.0000000000000000001", "2"),
        ("14", "2.0000000000000000001"),
        ("14", "5e19"), // Each day fits, but the seven-day sum overflows.
        (r#""14""#, "2"),
        ("14", "null"),
    ] {
        assert_balance_without_runway(consumption_with_costs(weekly, [day; CONSUMPTION_DAYS]));
    }
}
