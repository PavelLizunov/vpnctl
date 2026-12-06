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
    let (from, to) = week();
    let wire = serde_json::json!({
        "consumption": {
            "from": from.to_string(),
            "to": to.to_string(),
            "currency": "EUR",
            "is_final": true,
            "total": 14.0,
            "days": (0..7).rev().map(|offset| serde_json::json!({
                "date": (from + Days::new(offset)).to_string(),
                "total": 2.0,
            })).collect::<Vec<_>>(),
        },
    });
    serde_json::from_value::<ConsumptionResponse>(wire)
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
fn serverspace_retains_balance_without_valid_positive_consumption() {
    let (from, to) = week();
    for change in [
        (|history: &mut Consumption| history.is_final = false) as fn(&mut Consumption),
        |history| history.currency = "USD".into(),
        |history| history.from = "2026-01-28".into(),
        |history| history.to = "2026-02-05".into(),
        |history| history.days[0].date = history.days[1].date.clone(),
        |history| history.days.truncate(6),
        |history| history.days[0].total = -1.0,
        |history| history.total = f64::INFINITY,
        |history| {
            for day in &mut history.days {
                day.total = 0.0;
            }
            history.total = 0.0;
        },
    ] {
        let mut history = consumption();
        change(&mut history);
        let balance = project("EUR")
            .verified_balance(42, Some(history), from, to)
            .unwrap();
        assert_eq!(balance.project_id, 42);
        assert_eq!(balance.balance, 14.0);
        assert_eq!(balance.runway_days, None);
    }
}
