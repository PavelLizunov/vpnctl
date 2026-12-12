//! Persisted Boosty sync report shared by the bridge and inventory.

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NewSubscriberInfo {
    pub subscriber_id: i64,
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SubscriberSnapshot {
    pub subscriber_id: i64,
    pub name: String,
    pub present: bool,
    pub missing_since: Option<i64>,
    pub status: String,
    pub subscribed: bool,
    pub on_time: i64,
    pub off_time: Option<i64>,
    pub next_pay_time: Option<i64>,
    pub price: String,
    pub payments: String,
    pub is_fee_paid: bool,
    pub can_write: bool,
    pub is_black_listed: bool,
    pub level_id: i64,
    pub level_name: String,
    pub level_price: String,
}

impl Default for SubscriberSnapshot {
    fn default() -> Self {
        Self {
            subscriber_id: 0,
            name: String::new(),
            present: true,
            missing_since: None,
            status: String::new(),
            subscribed: false,
            on_time: 0,
            off_time: None,
            next_pay_time: None,
            price: String::new(),
            payments: String::new(),
            is_fee_paid: false,
            can_write: false,
            is_black_listed: false,
            level_id: 0,
            level_name: String::new(),
            level_price: String::new(),
        }
    }
}

// Serde normally accepts positional arrays for structs. A report's subscriber
// entries must be JSON objects, including when every field has a default.
fn subscriber_objects<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: serde::Deserialize<'de>,
{
    #[derive(serde::Deserialize)]
    struct Object<T> {
        #[serde(flatten)]
        row: T,
    }
    let rows: Vec<Object<T>> = serde::Deserialize::deserialize(deserializer)?;
    Ok(rows.into_iter().map(|object| object.row).collect())
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct SyncReport {
    pub observed_at: i64,
    pub total_subscribers: usize,
    pub active_subscribers: usize,
    pub excluded_unpaid: usize,
    pub linked: usize,
    pub enabled: Vec<String>,
    pub disabled: Vec<String>,
    pub lapsed_pending: Vec<String>,
    /// The subscriber ID and stored lapse timestamp for each manual decision.
    pub lapse_decisions: std::collections::BTreeMap<String, (i64, i64)>,
    pub grace_pending: Vec<String>,
    #[serde(deserialize_with = "subscriber_objects")]
    pub new_subscribers: Vec<NewSubscriberInfo>,
    pub provisioned: Vec<String>,
    pub errors: Vec<String>,
    pub suppressed_disables: Vec<String>,
    #[serde(deserialize_with = "subscriber_objects")]
    pub subscribers: Vec<SubscriberSnapshot>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub struct BoostyIncomeSummary {
    pub active_payers: usize,
    pub mrr_rub_cents: i64,
    /// Cumulative payments for subscribers retained in this report.
    pub total_revenue_rub_cents: i64,
}

/// Parse a positive decimal price or payment. Round once per amount, with
/// ties up. A positive price below half a kopeck still identifies a payer.
fn positive_kopecks(value: &str) -> Option<i64> {
    crate::positive_decimal_units(value, 2)
}

impl SyncReport {
    pub fn income_summary(&self) -> BoostyIncomeSummary {
        let mut income = BoostyIncomeSummary::default();
        for sub in &self.subscribers {
            if let Some(kopecks) = positive_kopecks(&sub.payments)
                && let Some(total) = income.total_revenue_rub_cents.checked_add(kopecks)
            {
                income.total_revenue_rub_cents = total;
            }
            if sub.present
                && sub.status.eq_ignore_ascii_case("active")
                && let Some(kopecks) = positive_kopecks(&sub.price)
                && let Some(mrr) = income.mrr_rub_cents.checked_add(kopecks)
            {
                income.mrr_rub_cents = mrr;
                income.active_payers += 1;
            }
        }
        income
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_non_decision_fields_invalidate_the_report() {
        for fields in [
            r#""enabled":false"#,
            r#""errors":[42]"#,
            r#""new_subscribers":[[10,"Lee"]]"#,
            r#""subscribers":{}"#,
            r#""subscribers":[[]]"#,
            r#""subscribers":[{"price":true}]"#,
            r#""subscribers":[{"present":"yes"}]"#,
        ] {
            let raw = format!(
                r#"{{"lapsed_pending":["bob"],"lapse_decisions":{{"bob":[10,123]}},{fields}}}"#
            );
            assert!(
                serde_json::from_str::<SyncReport>(&raw).is_err(),
                "{fields}"
            );
        }
    }

    #[test]
    fn decimal_kopecks_round_half_up_without_losing_precision() {
        for (value, expected) in [
            ("1.005", 101),
            ("2.675", 268),
            ("10.00", 1000),
            ("999.999", 100_000),
            ("1.0049999999999999999999999", 100),
            ("+00015.2", 1520),
            (" .005 ", 1),
            ("0.00001", 0),
            ("5.", 500),
            ("1.2345e+2", 12_345),
            ("1005E-3", 101),
            ("92233720368547758.07", i64::MAX),
        ] {
            assert_eq!(positive_kopecks(value), Some(expected), "{value}");
        }
    }

    #[test]
    fn invalid_or_overflowing_amounts_do_not_inflate_income() {
        let amounts = [
            "1.005",
            "10.00",
            "",
            ".",
            "0",
            "-12.99",
            "NaN",
            "inf",
            "1.9.3",
            "1.005oops",
            "1e",
            "1e2e3",
            "1e9223372036854775807",
            "92233720368547758.075", // overflow after rounding
            "92233720368547758.08",  // out of range
            "92233720368547758.07",  // valid alone, overflows either sum
        ];
        let report = SyncReport {
            subscribers: amounts
                .into_iter()
                .map(|amount| SubscriberSnapshot {
                    status: "active".into(),
                    price: amount.into(),
                    payments: amount.into(),
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        };
        assert_eq!(
            report.income_summary(),
            BoostyIncomeSummary {
                active_payers: 2,
                mrr_rub_cents: 1101,
                total_revenue_rub_cents: 1101,
            }
        );
    }
}
