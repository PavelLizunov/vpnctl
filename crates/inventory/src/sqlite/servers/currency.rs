use std::collections::HashMap;

use sqlx::Row;
use vpnctl_core::ServerId;

use crate::sqlite::models::metered_micros_to_cents;
use crate::sqlite::{
    BillingCycle, ConversionResult, CurrencyRate, CurrencySettings, CurrencySettingsInput,
    FleetBillingSummary, Result, ServerBillingSummaryItem, ServerPayment, ServerPaymentInput,
    SqliteInventory, SqliteInventoryError,
};

const IDENTITY_MARKUP_BPS: i64 = 10_000;

const RATE_SCALE: i64 = 1_000_000;

const MARKUP_SCALE: i64 = 10_000;

pub fn convert_minor(source_minor: i64, rate_micros: i64, markup_bps: i64) -> Option<i64> {
    if rate_micros <= 0 || markup_bps <= 0 {
        return None;
    }
    let wide = (source_minor as i128)
        .checked_mul(rate_micros as i128)?
        .checked_mul(markup_bps as i128)?;
    let divisor = RATE_SCALE as i128 * MARKUP_SCALE as i128;
    let rounded = wide.checked_add(divisor / 2)? / divisor;
    i64::try_from(rounded).ok()
}

pub fn monthly_equivalent(amount_minor: i64, cycle: BillingCycle) -> i64 {
    let months = i128::from(cycle.months());
    // The addition can exceed i64::MAX. The rounded result fits in i64
    // because every billing cycle contains at least one month.
    ((i128::from(amount_minor) + months / 2) / months) as i64
}

/// Express the ratio of two positive rates in micros, rounding half-up.
/// An inverse uses the identity rate as its numerator.
fn ratio_micros(numerator: i64, denominator: i64) -> Option<i64> {
    if numerator <= 0 || denominator <= 0 {
        return None;
    }
    let denominator = i128::from(denominator);
    let scaled = i128::from(numerator).checked_mul(i128::from(RATE_SCALE))?;
    let rounded = scaled.checked_add(denominator / 2)? / denominator;
    i64::try_from(rounded).ok().filter(|&micros| micros > 0)
}

fn server_spend_overflow() -> SqliteInventoryError {
    SqliteInventoryError::Invalid("server payment total overflow".into())
}

const SELECT_CURRENCY_SETTINGS: &str =
    "SELECT display_currency, default_markup_bps, markup_overrides_json,
            rate_overrides_json, auto_refresh
     FROM currency_settings WHERE id = 1";

fn currency_settings_from_row(row: &sqlx::sqlite::SqliteRow) -> Result<CurrencySettings> {
    let overrides = |column: &str| -> Result<HashMap<String, i64>> {
        let Some(json) = row.try_get::<Option<&str>, _>(column)? else {
            return Ok(HashMap::new());
        };
        // A serde error can quote the stored value. Never expose it or silently
        // fall back to the default markup or a different exchange rate.
        serde_json::from_str(json)
            .map_err(|_| SqliteInventoryError::Invalid("invalid stored currency overrides".into()))
    };
    Ok(CurrencySettings {
        display_currency: row.try_get("display_currency")?,
        default_markup_bps: row.try_get("default_markup_bps")?,
        markup_overrides: overrides("markup_overrides_json")?,
        rate_overrides: overrides("rate_overrides_json")?,
        auto_refresh: row.try_get::<i64, _>("auto_refresh")? == 1,
    })
}

impl SqliteInventory {
    pub async fn upsert_currency_rate(&self, rate: &CurrencyRate) -> Result<()> {
        if rate.rate_micros <= 0 {
            return Err(SqliteInventoryError::Invalid(
                "rate_micros must be positive".into(),
            ));
        }
        let saved = sqlx::query(
            "INSERT INTO currency_rates (base_currency, target_currency, rate_micros, source, fetched_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(base_currency, target_currency) DO UPDATE SET
                rate_micros = excluded.rate_micros,
                source      = excluded.source,
                fetched_at  = excluded.fetched_at",
        )
        .bind(&rate.base_currency)
        .bind(&rate.target_currency)
        .bind(rate.rate_micros)
        .bind(&rate.source)
        .bind(&rate.fetched_at)
        .execute(&self.pool)
        .await?;
        if saved.rows_affected() != 1 {
            return Err(SqliteInventoryError::Invalid(
                "exchange rate write did not affect one row".into(),
            ));
        }
        Ok(())
    }

    pub async fn list_currency_rates(&self) -> Result<Vec<CurrencyRate>> {
        let rows = sqlx::query(
            "SELECT base_currency, target_currency, rate_micros, source, fetched_at
             FROM currency_rates
             ORDER BY base_currency, target_currency",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(CurrencyRate {
                base_currency: r.try_get("base_currency")?,
                target_currency: r.try_get("target_currency")?,
                rate_micros: r.try_get("rate_micros")?,
                source: r.try_get("source")?,
                fetched_at: r.try_get("fetched_at")?,
            });
        }
        Ok(out)
    }

    pub async fn get_rate(&self, base: &str, target: &str) -> Result<Option<CurrencyRate>> {
        let settings = self.get_currency_settings().await?;
        let make_rate = |rate_micros, source: &str| CurrencyRate {
            base_currency: base.into(),
            target_currency: target.into(),
            rate_micros,
            source: source.into(),
            fetched_at: String::new(),
        };
        let override_key = format!("{base}/{target}");
        if let Some(&micros) = settings.rate_overrides.get(&override_key) {
            return Ok((micros > 0).then(|| make_rate(micros, "override")));
        }

        let row = sqlx::query(
            "SELECT base_currency, target_currency, rate_micros, source, fetched_at
             FROM currency_rates
             WHERE base_currency = ?1 AND target_currency = ?2",
        )
        .bind(base)
        .bind(target)
        .fetch_optional(&self.pool)
        .await?;

        if let Some(r) = row {
            return Ok(Some(CurrencyRate {
                base_currency: r.try_get("base_currency")?,
                target_currency: r.try_get("target_currency")?,
                rate_micros: r.try_get("rate_micros")?,
                source: r.try_get("source")?,
                fetched_at: r.try_get("fetched_at")?,
            }));
        }

        let inv_key = format!("{target}/{base}");
        let inv_rate = if let Some(&micros) = settings.rate_overrides.get(&inv_key) {
            Some(micros)
        } else {
            sqlx::query_scalar::<_, i64>(
                "SELECT rate_micros FROM currency_rates WHERE base_currency = ?1 AND target_currency = ?2",
            )
            .bind(target)
            .bind(base)
            .fetch_optional(&self.pool)
            .await?
        };

        if let Some(inv_micros) = inv_rate {
            return Ok(
                ratio_micros(RATE_SCALE, inv_micros).map(|micros| make_rate(micros, "inverse"))
            );
        }

        let common: Option<(i64, i64)> = sqlx::query_as(
            "SELECT r1.rate_micros, r2.rate_micros
             FROM currency_rates r1
             JOIN currency_rates r2 ON r1.base_currency = r2.base_currency
             WHERE r1.target_currency = ?1 AND r2.target_currency = ?2
             LIMIT 1",
        )
        .bind(base)
        .bind(target)
        .fetch_optional(&self.pool)
        .await?;

        Ok(common
            .and_then(|(rate_x_base, rate_x_target)| ratio_micros(rate_x_target, rate_x_base))
            .map(|micros| make_rate(micros, "triangulated")))
    }

    pub async fn get_currency_settings(&self) -> Result<CurrencySettings> {
        let row = sqlx::query(SELECT_CURRENCY_SETTINGS)
            .fetch_optional(&self.pool)
            .await?;
        match row {
            Some(row) => currency_settings_from_row(&row),
            None => Ok(CurrencySettings::default()),
        }
    }

    pub async fn set_currency_settings(
        &self,
        input: &CurrencySettingsInput,
    ) -> Result<CurrencySettings> {
        let display = input.display_currency.as_deref().map(str::trim);
        if display
            .is_some_and(|code| code.len() != 3 || !code.bytes().all(|b| b.is_ascii_alphabetic()))
        {
            return Err(SqliteInventoryError::Invalid(
                "display currency must be three ASCII letters".into(),
            ));
        }
        let display = display.map(str::to_ascii_uppercase);
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(SELECT_CURRENCY_SETTINGS)
            .fetch_one(&mut *tx)
            .await?;
        let current = currency_settings_from_row(&row)?;

        let display = display.as_deref().unwrap_or(&current.display_currency);
        let markup = input
            .default_markup_bps
            .unwrap_or(current.default_markup_bps);
        if markup <= 0 {
            return Err(SqliteInventoryError::Invalid(
                "default_markup_bps must be positive".into(),
            ));
        }
        let markup_ov = input
            .markup_overrides
            .as_ref()
            .unwrap_or(&current.markup_overrides);
        let rate_ov = input
            .rate_overrides
            .as_ref()
            .unwrap_or(&current.rate_overrides);
        let auto = input.auto_refresh.unwrap_or(current.auto_refresh);

        let same_markup = markup_ov == &current.markup_overrides;
        let same_rates = rate_ov == &current.rate_overrides;
        if display == current.display_currency
            && markup == current.default_markup_bps
            && auto == current.auto_refresh
            && same_markup
            && same_rates
        {
            tx.commit().await?;
            return Ok(current);
        }

        let markup_json = if same_markup {
            row.try_get("markup_overrides_json")?
        } else if markup_ov.is_empty() {
            None
        } else {
            Some(serde_json::to_string(markup_ov)?)
        };
        let rate_json = if same_rates {
            row.try_get("rate_overrides_json")?
        } else if rate_ov.is_empty() {
            None
        } else {
            Some(serde_json::to_string(rate_ov)?)
        };

        let updated = sqlx::query(
            "UPDATE currency_settings SET
                display_currency      = ?1,
                default_markup_bps    = ?2,
                markup_overrides_json = ?3,
                rate_overrides_json   = ?4,
                auto_refresh          = ?5,
                updated_at            = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE id = 1",
        )
        .bind(display)
        .bind(markup)
        .bind(markup_json.as_deref())
        .bind(rate_json.as_deref())
        .bind(if auto { 1i64 } else { 0i64 })
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "currency settings update did not affect one row".into(),
            ));
        }

        let audited = sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', 'currency.settings.set', NULL, ?1)",
        )
        .bind(serde_json::to_string(&serde_json::json!({
            "display_currency": display,
            "default_markup_bps": markup,
            "auto_refresh": auto,
        }))?)
        .execute(&mut *tx)
        .await?;
        if audited.rows_affected() != 1 {
            tx.rollback().await?;
            return Err(SqliteInventoryError::Invalid(
                "currency settings audit did not insert one row".into(),
            ));
        }

        tx.commit().await?;

        Ok(CurrencySettings {
            display_currency: display.to_string(),
            default_markup_bps: markup,
            markup_overrides: markup_ov.clone(),
            rate_overrides: rate_ov.clone(),
            auto_refresh: auto,
        })
    }

    async fn convert_amount_with_markup(
        &self,
        amount_minor: i64,
        source_currency: &str,
        target_currency: &str,
        markup_bps: i64,
    ) -> Result<Option<ConversionResult>> {
        if source_currency == target_currency {
            return Ok(Some(ConversionResult {
                amount_minor,
                target_currency: target_currency.into(),
                rate_micros: RATE_SCALE,
                markup_bps: IDENTITY_MARKUP_BPS,
                identity: true,
            }));
        }

        if amount_minor == 0 {
            return Ok(Some(ConversionResult {
                amount_minor: 0,
                target_currency: target_currency.into(),
                rate_micros: RATE_SCALE,
                markup_bps: IDENTITY_MARKUP_BPS,
                identity: false,
            }));
        }

        let rate = match self.get_rate(source_currency, target_currency).await? {
            Some(r) => r,
            None => return Ok(None),
        };

        let converted = convert_minor(amount_minor, rate.rate_micros, markup_bps);
        match converted {
            Some(v) => Ok(Some(ConversionResult {
                amount_minor: v,
                target_currency: target_currency.into(),
                rate_micros: rate.rate_micros,
                markup_bps,
                identity: false,
            })),
            None => Ok(None),
        }
    }

    pub async fn convert_amount(
        &self,
        amount_minor: i64,
        source_currency: &str,
        target_currency: &str,
    ) -> Result<Option<ConversionResult>> {
        let settings = self.get_currency_settings().await?;
        let markup = settings
            .markup_overrides
            .get(target_currency)
            .copied()
            .unwrap_or(settings.default_markup_bps);
        self.convert_amount_with_markup(amount_minor, source_currency, target_currency, markup)
            .await
    }

    pub async fn convert_amount_spot(
        &self,
        amount_minor: i64,
        source_currency: &str,
        target_currency: &str,
    ) -> Result<Option<ConversionResult>> {
        self.convert_amount_with_markup(
            amount_minor,
            source_currency,
            target_currency,
            IDENTITY_MARKUP_BPS,
        )
        .await
    }

    pub async fn record_server_payment(
        &self,
        sid: &ServerId,
        input: &ServerPaymentInput,
    ) -> Result<ServerPayment> {
        if input.amount_minor < 0 {
            return Err(SqliteInventoryError::Invalid(
                "amount_minor cannot be negative".into(),
            ));
        }

        let settings = self.get_currency_settings().await?;
        let conversion = self
            .convert_amount(
                input.amount_minor,
                &input.currency,
                &settings.display_currency,
            )
            .await?;

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let metered: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM server_metered_billing WHERE server_id = ?1)
             FROM servers WHERE id = ?1",
        )
        .bind(&sid.0)
        .fetch_optional(&mut *tx)
        .await?;
        if metered.is_none() {
            return Err(SqliteInventoryError::Invalid(format!(
                "server '{}' not found",
                sid.0
            )));
        }
        if metered == Some(true) {
            return Err(SqliteInventoryError::Invalid(
                "server uses metered billing".into(),
            ));
        }

        let (conv_minor, disp_cur, rate_used, markup_used) = match &conversion {
            Some(c) => (
                Some(c.amount_minor),
                Some(c.target_currency.as_str()),
                Some(c.rate_micros),
                Some(c.markup_bps),
            ),
            None => (None, None, None, None),
        };

        sqlx::query(
            "INSERT INTO server_payments
                (server_id, amount_minor, currency, cycle,
                 converted_minor, display_currency, rate_micros_used, markup_bps_used, notes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
        )
        .bind(&sid.0)
        .bind(input.amount_minor)
        .bind(&input.currency)
        .bind(input.cycle.as_str())
        .bind(conv_minor)
        .bind(disp_cur)
        .bind(rate_used)
        .bind(markup_used)
        .bind(input.notes.as_deref())
        .execute(&mut *tx)
        .await?;

        let id: i64 = sqlx::query_scalar("SELECT last_insert_rowid()")
            .fetch_one(&mut *tx)
            .await?;

        let row = sqlx::query(
            "SELECT id, server_id, paid_at, amount_minor, currency, cycle,
                    converted_minor, display_currency, rate_micros_used, markup_bps_used, notes
             FROM server_payments WHERE id = ?1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;

        let cycle_str: String = row.try_get("cycle")?;

        let payment = ServerPayment {
            id: row.try_get("id")?,
            server_id: ServerId(row.try_get("server_id")?),
            paid_at: row.try_get("paid_at")?,
            amount_minor: row.try_get("amount_minor")?,
            currency: row.try_get("currency")?,
            cycle: cycle_str.parse()?,
            converted_minor: row.try_get("converted_minor")?,
            display_currency: row.try_get("display_currency")?,
            rate_micros_used: row.try_get("rate_micros_used")?,
            markup_bps_used: row.try_get("markup_bps_used")?,
            notes: row.try_get("notes")?,
        };

        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', 'server.payment.record', ?1, ?2)",
        )
        .bind(&sid.0)
        .bind(
            serde_json::to_string(&serde_json::json!({
                "amount_minor": input.amount_minor,
                "currency": input.currency,
                "cycle": input.cycle.as_str(),
                "converted_minor": conv_minor,
                "display_currency": disp_cur,
            }))
            .unwrap_or_default(),
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(payment)
    }

    pub async fn list_server_payments(&self, sid: &ServerId) -> Result<Vec<ServerPayment>> {
        let rows = sqlx::query(
            "SELECT id, server_id, paid_at, amount_minor, currency, cycle,
                    converted_minor, display_currency, rate_micros_used, markup_bps_used, notes
             FROM server_payments
             WHERE server_id = ?1
             ORDER BY paid_at DESC",
        )
        .bind(&sid.0)
        .fetch_all(&self.pool)
        .await?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let cycle_str: String = r.try_get("cycle")?;
            out.push(ServerPayment {
                id: r.try_get("id")?,
                server_id: ServerId(r.try_get("server_id")?),
                paid_at: r.try_get("paid_at")?,
                amount_minor: r.try_get("amount_minor")?,
                currency: r.try_get("currency")?,
                cycle: cycle_str.parse()?,
                converted_minor: r.try_get("converted_minor")?,
                display_currency: r.try_get("display_currency")?,
                rate_micros_used: r.try_get("rate_micros_used")?,
                markup_bps_used: r.try_get("markup_bps_used")?,
                notes: r.try_get("notes")?,
            });
        }
        Ok(out)
    }

    pub async fn server_spend_and_count(
        &self,
        sid: &ServerId,
        display_currency: &str,
    ) -> Result<(i64, i64)> {
        let rows: Vec<(i64, String, Option<i64>, Option<String>)> = sqlx::query_as(
            "SELECT amount_minor, currency, converted_minor, display_currency
             FROM server_payments
             WHERE server_id = ?1",
        )
        .bind(&sid.0)
        .fetch_all(&self.pool)
        .await?;

        let count = i64::try_from(rows.len())
            .map_err(|_| SqliteInventoryError::Invalid("server payment count overflow".into()))?;
        let mut total_spend = 0i64;

        for (amount, currency, converted, snapshot_currency) in rows {
            if let Some(spend) = crate::sqlite::models::historical_spend_in(
                amount,
                &currency,
                converted,
                snapshot_currency.as_deref(),
                display_currency,
            ) {
                total_spend = total_spend
                    .checked_add(spend)
                    .ok_or_else(server_spend_overflow)?;
            }
        }

        Ok((total_spend, count))
    }

    pub async fn server_total_spend(&self, sid: &ServerId, display_currency: &str) -> Result<i64> {
        let (spend, _) = self.server_spend_and_count(sid, display_currency).await?;
        Ok(spend)
    }

    pub async fn get_fleet_billing_summary(&self) -> Result<FleetBillingSummary> {
        let settings = self.get_currency_settings().await?;
        let display = &settings.display_currency;

        let rows = sqlx::query(
            "SELECT s.id, s.display_name,
                    b.amount_cents, b.currency, b.billing_cycle,
                    m.monthly_estimate_micros, m.currency AS metered_currency,
                    COALESCE(p.total_spend, 0) AS total_spend,
                    COALESCE(p.payment_count, 0) AS payment_count
             FROM servers s
             LEFT JOIN server_billing b ON b.server_id = s.id
             LEFT JOIN server_metered_billing m ON m.server_id = s.id
             LEFT JOIN (
                 SELECT server_id,
                        SUM(CASE
                                WHEN display_currency = ?1 AND converted_minor IS NOT NULL
                                    THEN converted_minor
                                WHEN currency = ?1 THEN amount_minor
                            END) AS total_spend,
                        COUNT(*) AS payment_count
                 FROM server_payments
                 GROUP BY server_id
             ) p ON p.server_id = s.id
             ORDER BY s.id",
        )
        .bind(display)
        .fetch_all(&self.pool)
        .await
        .map_err(|error| match error {
            // SQLite's integer SUM can overflow within one server before
            // the fleet loop sees a row. It has no distinct result code.
            sqlx::Error::Database(ref db) if db.message() == "integer overflow" => {
                server_spend_overflow()
            }
            other => SqliteInventoryError::from(other),
        })?;

        let mut servers = Vec::with_capacity(rows.len());
        let mut total_spend: i64 = 0;
        let mut monthly_burn: i64 = 0;
        let mut unconvertible = Vec::new();

        for r in &rows {
            let sid: String = r.try_get("id")?;
            let display_name: Option<String> = r.try_get("display_name")?;
            let spend: i64 = r.try_get("total_spend")?;
            let pcount: i64 = r.try_get("payment_count")?;
            total_spend = total_spend.checked_add(spend).ok_or_else(|| {
                SqliteInventoryError::Invalid("fleet payment total overflow".into())
            })?;

            let amount_cents: Option<i64> = r.try_get("amount_cents")?;
            let currency: Option<String> = r.try_get("currency")?;
            let cycle_str: Option<String> = r.try_get("billing_cycle")?;

            let metered_micros: Option<i64> = r.try_get("monthly_estimate_micros")?;
            let (src_amount, src_currency, cycle) =
                match (amount_cents, currency, cycle_str, metered_micros) {
                    (Some(a), Some(c), Some(cy), _) => (a, c, cy.parse::<BillingCycle>()?),
                    (_, _, _, Some(micros)) => (
                        metered_micros_to_cents(micros),
                        r.try_get("metered_currency")?,
                        BillingCycle::Monthly,
                    ),
                    _ => {
                        servers.push(ServerBillingSummaryItem {
                            server_id: ServerId(sid),
                            display_name,
                            source_amount_minor: 0,
                            source_currency: String::new(),
                            billing_cycle: BillingCycle::Monthly,
                            converted_monthly_minor: None,
                            total_spend_minor: spend,
                            payment_count: pcount,
                        });
                        continue;
                    }
                };

            let monthly_src = monthly_equivalent(src_amount, cycle);

            let converted = self
                .convert_amount(monthly_src, &src_currency, display)
                .await?;

            let conv_monthly = match &converted {
                Some(c) => {
                    monthly_burn = monthly_burn.checked_add(c.amount_minor).ok_or_else(|| {
                        SqliteInventoryError::Invalid("fleet monthly burn overflow".into())
                    })?;
                    Some(c.amount_minor)
                }
                None => {
                    if !unconvertible.contains(&sid) {
                        unconvertible.push(sid.clone());
                    }
                    None
                }
            };

            servers.push(ServerBillingSummaryItem {
                server_id: ServerId(sid),
                display_name,
                source_amount_minor: src_amount,
                source_currency: src_currency,
                billing_cycle: cycle,
                converted_monthly_minor: conv_monthly,
                total_spend_minor: spend,
                payment_count: pcount,
            });
        }

        let markup = settings
            .markup_overrides
            .get(display)
            .copied()
            .unwrap_or(settings.default_markup_bps);

        Ok(FleetBillingSummary {
            display_currency: display.clone(),
            markup_bps: markup,
            total_spend_minor: total_spend,
            monthly_burn_minor: monthly_burn,
            annual_burn_minor: monthly_burn.checked_mul(12).ok_or_else(|| {
                SqliteInventoryError::Invalid("fleet annual burn overflow".into())
            })?,
            servers,
            unconvertible,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn currency_settings_has_no_minor_units_column() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM pragma_table_info('currency_settings') WHERE name = 'minor_units'",
        )
        .fetch_one(inv.pool())
        .await
        .unwrap();
        assert_eq!(count, 0);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn settings_compare_override_contents_and_only_audit_actual_changes() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let markup = r#"{ "USD": 11285, "GBP": 10800 }"#;
        let rates = r#"{ "EUR/USD": 1250000, "EUR/GBP": 842000 }"#;
        let timestamp = "2000-01-01T00:00:00Z";
        sqlx::query(
            "UPDATE currency_settings SET markup_overrides_json = ?1,
                    rate_overrides_json = ?2, updated_at = ?3 WHERE id = 1",
        )
        .bind(markup)
        .bind(rates)
        .bind(timestamp)
        .execute(inv.pool())
        .await
        .unwrap();
        let mut patch = CurrencySettingsInput {
            display_currency: Some(" eur ".into()),
            default_markup_bps: Some(10_700),
            markup_overrides: Some([("GBP".into(), 10_800), ("USD".into(), 11_285)].into()),
            rate_overrides: Some(
                [("EUR/GBP".into(), 842_000), ("EUR/USD".into(), 1_250_000)].into(),
            ),
            auto_refresh: Some(false),
        };
        let saved = inv.set_currency_settings(&patch).await.unwrap();
        assert_eq!(saved.display_currency, "EUR");
        assert!(inv.recent_audit(10).await.unwrap().is_empty());
        let raw = "SELECT markup_overrides_json, rate_overrides_json, updated_at
                   FROM currency_settings WHERE id = 1";
        let row: (String, String, String) =
            sqlx::query_as(raw).fetch_one(inv.pool()).await.unwrap();
        assert_eq!(row.0, markup);
        assert_eq!(row.1, rates);
        assert_eq!(row.2, timestamp);

        patch.markup_overrides = None;
        patch.rate_overrides = None;
        patch.auto_refresh = Some(true);
        let changed = inv.set_currency_settings(&patch).await.unwrap();
        assert_eq!(changed.markup_overrides, saved.markup_overrides);
        assert_eq!(changed.rate_overrides, saved.rate_overrides);
        let row: (String, String, String) =
            sqlx::query_as(raw).fetch_one(inv.pool()).await.unwrap();
        assert_eq!(row.0, markup);
        assert_eq!(row.1, rates);
        assert_ne!(row.2, timestamp);
        let audit = inv.recent_audit(10).await.unwrap();
        assert_eq!(audit.len(), 1);
        assert_eq!(audit[0].action, "currency.settings.set");
        assert_eq!(
            audit[0].payload.as_ref().unwrap()["auto_refresh"].as_bool(),
            Some(true)
        );

        // Explicitly clearing one map is a change even with identical scalar settings.
        patch.markup_overrides = Some(Default::default());
        let cleared = inv.set_currency_settings(&patch).await.unwrap();
        assert!(cleared.markup_overrides.is_empty());
        assert_eq!(cleared.rate_overrides, saved.rate_overrides);
        inv.set_currency_settings(&patch).await.unwrap();
        assert_eq!(inv.recent_audit(10).await.unwrap().len(), 2);
        patch.rate_overrides = Some(Default::default());
        inv.set_currency_settings(&patch).await.unwrap();
        assert!(
            inv.get_currency_settings()
                .await
                .unwrap()
                .rate_overrides
                .is_empty()
        );
        assert_eq!(inv.recent_audit(10).await.unwrap().len(), 3);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn settings_reject_invalid_values_and_preserve_unreadable_overrides() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        let mut patch = CurrencySettingsInput {
            display_currency: Some("US1".into()),
            default_markup_bps: None,
            markup_overrides: None,
            rate_overrides: None,
            auto_refresh: Some(true),
        };
        assert!(inv.set_currency_settings(&patch).await.is_err());
        patch.display_currency = Some("JPY".into());
        patch.default_markup_bps = Some(0);
        assert!(inv.set_currency_settings(&patch).await.is_err());
        patch.default_markup_bps = None;
        inv.upsert_currency_rate(&CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "USD".into(),
            rate_micros: RATE_SCALE,
            source: "fixture".into(),
            fetched_at: "2026-12-01T00:00:00Z".into(),
        })
        .await
        .unwrap();

        let seed = "UPDATE currency_settings SET markup_overrides_json = ?1,
                    rate_overrides_json = ?2, updated_at = '2000-01-01T00:00:00Z' WHERE id = 1";
        for broken in ["", " ", "{", "null", "[]", r#"{"USD":"private value"}"#] {
            for (markup, rates) in [
                (broken, r#"{"EUR/USD":1250000}"#),
                (r#"{"USD":11285}"#, broken),
            ] {
                sqlx::query(seed)
                    .bind(markup)
                    .bind(rates)
                    .execute(inv.pool())
                    .await
                    .unwrap();
                for error in [
                    inv.get_currency_settings().await.unwrap_err(),
                    inv.set_currency_settings(&patch).await.unwrap_err(),
                    inv.get_rate("EUR", "USD").await.unwrap_err(),
                    inv.convert_amount(100, "EUR", "USD").await.unwrap_err(),
                ] {
                    assert!(matches!(
                        error,
                        SqliteInventoryError::Invalid(reason) if reason == "invalid stored currency overrides"
                    ));
                }
                let row: (String, i64, i64, String, String, String) = sqlx::query_as(
                    "SELECT display_currency, default_markup_bps, auto_refresh,
                            markup_overrides_json, rate_overrides_json, updated_at
                     FROM currency_settings WHERE id = 1",
                )
                .fetch_one(inv.pool())
                .await
                .unwrap();
                assert_eq!(row.0, "EUR");
                assert_eq!(row.1, 10_700);
                assert_eq!(row.2, 0);
                assert_eq!(row.3, markup);
                assert_eq!(row.4, rates);
                assert_eq!(row.5, "2000-01-01T00:00:00Z");
            }
        }
        assert!(inv.recent_audit(10).await.unwrap().is_empty());

        for (markup, rates) in [(None, Some("{}")), (Some("{}"), None)] {
            sqlx::query(seed)
                .bind(markup)
                .bind(rates)
                .execute(inv.pool())
                .await
                .unwrap();
            let read = inv.get_currency_settings().await.unwrap();
            assert!(read.markup_overrides.is_empty() && read.rate_overrides.is_empty());
            let saved = inv.set_currency_settings(&patch).await.unwrap();
            assert!(saved.markup_overrides.is_empty() && saved.rate_overrides.is_empty());
            assert_eq!(saved.display_currency, "JPY");
        }
        assert_eq!(inv.recent_audit(10).await.unwrap().len(), 1);
    }

    #[test]
    fn convert_minor_identity() {
        let result = convert_minor(10000, RATE_SCALE, IDENTITY_MARKUP_BPS);
        assert_eq!(result, Some(10000));
    }

    #[test]
    fn convert_minor_with_rate_and_markup() {
        let rate = 89_500_000i64;
        let markup = 10_700i64;
        let result = convert_minor(1000, rate, markup);
        assert_eq!(result, Some(95765));
    }

    #[test]
    fn convert_minor_zero_amount() {
        let result = convert_minor(0, 89_500_000, 10_700);
        assert_eq!(result, Some(0));
    }

    #[test]
    fn convert_minor_rejects_zero_rate() {
        assert_eq!(convert_minor(1000, 0, 10_000), None);
    }

    #[test]
    fn convert_minor_rejects_negative_rate() {
        assert_eq!(convert_minor(1000, -1, 10_000), None);
    }

    #[test]
    fn convert_minor_rejects_overflow() {
        assert_eq!(convert_minor(i64::MAX, 2 * RATE_SCALE, 10_000), None);
        assert_eq!(convert_minor(i64::MIN, 2 * RATE_SCALE, 10_000), None);
        assert_eq!(convert_minor(i64::MAX, i64::MAX, i64::MAX), None);
        assert_eq!(convert_minor(i64::MAX, RATE_SCALE, 10_000), Some(i64::MAX));
    }

    #[test]
    fn derived_rates_round_half_up_and_require_positive_representable_micros() {
        assert_eq!(ratio_micros(1, 2_000_001), None);
        assert_eq!(ratio_micros(1, 2_000_000), Some(1));
        assert_eq!(ratio_micros(5, 2_000_000), Some(3));
        assert_eq!(ratio_micros(i64::MAX, RATE_SCALE), Some(i64::MAX));
        assert_eq!(ratio_micros(i64::MAX, RATE_SCALE - 1), None);
        assert_eq!(ratio_micros(i64::MAX, i64::MAX), Some(RATE_SCALE));
        for (numerator, denominator) in [(0, 1), (1, 0), (-1, 1), (1, -1)] {
            assert_eq!(ratio_micros(numerator, denominator), None);
        }
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn unusable_inverse_and_cross_rates_cannot_produce_conversions() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        for (target, rate_micros) in [
            ("USD", 1),
            ("GBP", RATE_SCALE),
            ("RUB", 2_000_000_000_000),
            ("JPY", 18_446_744_073_710),
            ("CHF", i64::MAX),
        ] {
            inv.upsert_currency_rate(&CurrencyRate {
                base_currency: "EUR".into(),
                target_currency: target.into(),
                rate_micros,
                source: "fixture".into(),
                fetched_at: "2026-12-01T00:00:00Z".into(),
            })
            .await
            .unwrap();
        }

        for (source, target) in [
            ("USD", "JPY"), // A narrowing cast used to wrap to a positive 448384 micros.
            ("JPY", "USD"), // Cross rate below half a micro.
            ("JPY", "EUR"), // Inverse below half a micro.
            ("CHF", "EUR"),
        ] {
            assert!(inv.get_rate(source, target).await.unwrap().is_none());
            assert!(
                inv.convert_amount(100, source, target)
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                inv.convert_amount_spot(100, source, target)
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        let inverse = inv.get_rate("RUB", "EUR").await.unwrap().unwrap();
        assert_eq!(inverse.source, "inverse");
        assert_eq!(inverse.rate_micros, 1);
        let cross = inv.get_rate("GBP", "CHF").await.unwrap().unwrap();
        assert_eq!(cross.source, "triangulated");
        assert_eq!(cross.rate_micros, i64::MAX);
        let converted = inv
            .convert_amount_spot(RATE_SCALE, "GBP", "CHF")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(converted.amount_minor, i64::MAX);
    }

    #[tokio::test]
    #[allow(clippy::unwrap_used)]
    async fn overrides_preserve_precedence_without_exposing_zero_rates() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = SqliteInventory::open(&dir.path().join("inv.db"))
            .await
            .unwrap();
        inv.upsert_currency_rate(&CurrencyRate {
            base_currency: "EUR".into(),
            target_currency: "USD".into(),
            rate_micros: RATE_SCALE,
            source: "fixture".into(),
            fetched_at: "2026-12-01T00:00:00Z".into(),
        })
        .await
        .unwrap();
        for (micros, expected_direct, expected_inverse) in [
            (0, None, None),
            (-1, None, None),
            (2_000_000, Some(2_000_000), Some(500_000)),
            (i64::MAX, Some(i64::MAX), None),
        ] {
            inv.set_currency_settings(&CurrencySettingsInput {
                rate_overrides: Some([("EUR/USD".into(), micros)].into()),
                display_currency: None,
                default_markup_bps: None,
                markup_overrides: None,
                auto_refresh: None,
            })
            .await
            .unwrap();
            let direct = inv.get_rate("EUR", "USD").await.unwrap();
            let inverse = inv.get_rate("USD", "EUR").await.unwrap();
            assert_eq!(direct.map(|r| r.rate_micros), expected_direct);
            assert_eq!(inverse.map(|r| r.rate_micros), expected_inverse);
        }
    }

    #[test]
    fn monthly_equivalent_monthly() {
        assert_eq!(monthly_equivalent(1000, BillingCycle::Monthly), 1000);
    }

    #[test]
    fn monthly_equivalent_annual() {
        assert_eq!(monthly_equivalent(12000, BillingCycle::Annual), 1000);
    }

    #[test]
    fn monthly_equivalent_quarterly() {
        assert_eq!(monthly_equivalent(3000, BillingCycle::Quarterly), 1000);
    }

    #[test]
    fn monthly_equivalent_rounding() {
        assert_eq!(monthly_equivalent(1000, BillingCycle::Annual), 83);
        assert_eq!(monthly_equivalent(1100, BillingCycle::Annual), 92);
        // A quarter has no exact half-cent tie. Test both sides of it.
        assert_eq!(monthly_equivalent(7, BillingCycle::Quarterly), 2);
        assert_eq!(monthly_equivalent(8, BillingCycle::Quarterly), 3);
        for (cycle, tie) in [(BillingCycle::SemiAnnual, 15), (BillingCycle::Annual, 30)] {
            assert_eq!(monthly_equivalent(tie - 1, cycle), 2);
            assert_eq!(monthly_equivalent(tie, cycle), 3);
            assert_eq!(monthly_equivalent(tie + 1, cycle), 3);
        }
    }

    #[test]
    fn monthly_equivalent_preserves_the_formula_at_both_i64_limits() {
        for (cycle, minimum, maximum) in [
            (BillingCycle::Monthly, i64::MIN, i64::MAX),
            (
                BillingCycle::Quarterly,
                -3_074_457_345_618_258_602,
                3_074_457_345_618_258_602,
            ),
            (
                BillingCycle::SemiAnnual,
                -1_537_228_672_809_129_300,
                1_537_228_672_809_129_301,
            ),
            (
                BillingCycle::Annual,
                -768_614_336_404_564_650,
                768_614_336_404_564_651,
            ),
        ] {
            assert_eq!(monthly_equivalent(i64::MIN, cycle), minimum, "{cycle}");
            assert_eq!(monthly_equivalent(0, cycle), 0, "{cycle}");
            assert_eq!(monthly_equivalent(i64::MAX, cycle), maximum, "{cycle}");
        }
        // The largest annual half-cent tie also overflows a narrow addition.
        assert_eq!(
            monthly_equivalent(i64::MAX - 1, BillingCycle::Annual),
            768_614_336_404_564_651
        );
        assert_eq!(
            monthly_equivalent(i64::MAX - 2, BillingCycle::Annual),
            768_614_336_404_564_650
        );
    }

    #[test]
    fn convert_large_amount_no_overflow() {
        let result = convert_minor(100_000_000, 89_500_000, 10_700);
        assert!(result.is_some());
        assert_eq!(result, Some(9_576_500_000));
    }
}
