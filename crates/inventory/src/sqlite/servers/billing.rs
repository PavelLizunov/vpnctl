use chrono::{Months, NaiveDate};
use sqlx::Row;
use vpnctl_core::ServerId;

use crate::sqlite::{
    BillingCycle, MeteredBillingCadence, Result, ServerBilling, ServerBillingInput,
    ServerBillingItem, ServerMeteredBilling, ServerMeteredBillingInput, SqliteInventory,
    SqliteInventoryError,
};

impl SqliteInventory {
    /// Clear the expected billing mode and retain all recorded payments.
    /// Returns `false` when the server has no configuration in that mode.
    pub async fn clear_server_billing(
        &self,
        sid: &ServerId,
        expected_metered: bool,
    ) -> Result<bool> {
        let (delete, mode) = if expected_metered {
            (
                "DELETE FROM server_metered_billing WHERE server_id = ?1",
                "metered",
            )
        } else {
            (
                "DELETE FROM server_billing WHERE server_id = ?1",
                "calendar",
            )
        };
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let removed = sqlx::query(delete)
            .bind(&sid.0)
            .execute(&mut *tx)
            .await?
            .rows_affected()
            > 0;

        if removed {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('admin', 'server.billing.clear', ?1, ?2)",
            )
            .bind(&sid.0)
            .bind(serde_json::json!({ "mode": mode }).to_string())
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(removed)
    }

    pub async fn get_server_metered_billing(
        &self,
        sid: &ServerId,
    ) -> Result<Option<ServerMeteredBilling>> {
        let row = sqlx::query(
            "SELECT currency AS metered_currency, monthly_estimate_micros, hourly_rate_micros,
                    cadence AS metered_cadence
             FROM server_metered_billing WHERE server_id = ?1",
        )
        .bind(&sid.0)
        .fetch_optional(&self.pool)
        .await?;
        row.as_ref()
            .map(|row| read_metered_billing(sid, row))
            .transpose()
    }

    pub async fn set_server_metered_billing(
        &self,
        sid: &ServerId,
        input: &ServerMeteredBillingInput,
    ) -> Result<ServerMeteredBilling> {
        validate_metered_billing(input)?;
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let calendar_billed: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM server_billing WHERE server_id = ?1)
             FROM servers WHERE id = ?1",
        )
        .bind(&sid.0)
        .fetch_optional(&mut *tx)
        .await?;
        match calendar_billed {
            None => {
                return Err(SqliteInventoryError::Invalid(format!(
                    "server '{}' not found in inventory",
                    sid.0
                )));
            }
            Some(true) => {
                return Err(SqliteInventoryError::Invalid(
                    "server already uses fixed-term billing".into(),
                ));
            }
            Some(false) => {}
        }

        let changed = sqlx::query(
            "INSERT INTO server_metered_billing
                 (server_id, currency, monthly_estimate_micros, hourly_rate_micros, cadence)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(server_id) DO UPDATE SET
                 currency = excluded.currency,
                 monthly_estimate_micros = excluded.monthly_estimate_micros,
                 hourly_rate_micros = excluded.hourly_rate_micros,
                 cadence = excluded.cadence
             WHERE currency <> excluded.currency
                OR monthly_estimate_micros <> excluded.monthly_estimate_micros
                OR hourly_rate_micros IS NOT excluded.hourly_rate_micros
                OR cadence <> excluded.cadence",
        )
        .bind(&sid.0)
        .bind(&input.currency)
        .bind(input.monthly_estimate_micros)
        .bind(input.hourly_rate_micros)
        .bind(input.cadence.as_str())
        .execute(&mut *tx)
        .await?
        .rows_affected()
            > 0;

        let billing = ServerMeteredBilling {
            server_id: sid.clone(),
            currency: input.currency.clone(),
            monthly_estimate_micros: input.monthly_estimate_micros,
            hourly_rate_micros: input.hourly_rate_micros,
            cadence: input.cadence,
        };
        if changed {
            sqlx::query(
                "INSERT INTO audit_log (actor, action, target, payload)
                 VALUES ('admin', 'server.billing.metered.set', ?1, ?2)",
            )
            .bind(&sid.0)
            .bind(
                serde_json::json!({
                    "currency": billing.currency,
                    "monthly_estimate_micros": billing.monthly_estimate_micros,
                    "hourly_rate_micros": billing.hourly_rate_micros,
                    "cadence": billing.cadence.as_str(),
                })
                .to_string(),
            )
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await?;
        Ok(billing)
    }

    pub async fn get_server_billing(&self, sid: &ServerId) -> Result<Option<ServerBilling>> {
        let row = sqlx::query(
            "SELECT server_id, due_date, billing_cycle, amount_cents, currency, auto_renew, billing_url, notes, updated_at
             FROM server_billing
             WHERE server_id = ?1",
        )
        .bind(&sid.0)
        .fetch_optional(&self.pool)
        .await?;

        let Some(r) = row else {
            return Ok(None);
        };

        let cycle_str: String = r.try_get("billing_cycle")?;
        let cycle: BillingCycle = cycle_str.parse()?;
        let auto_renew: i64 = r.try_get("auto_renew")?;

        Ok(Some(ServerBilling {
            server_id: ServerId(r.try_get("server_id")?),
            due_date: r.try_get("due_date")?,
            billing_cycle: cycle,
            amount_cents: r.try_get("amount_cents")?,
            currency: r.try_get("currency")?,
            auto_renew: auto_renew == 1,
            billing_url: r.try_get("billing_url")?,
            notes: r.try_get("notes")?,
            updated_at: r.try_get("updated_at")?,
        }))
    }

    pub async fn set_server_billing(
        &self,
        sid: &ServerId,
        input: &ServerBillingInput,
    ) -> Result<ServerBilling> {
        validate_due_date(&input.due_date)?;

        let conv_snapshot = if let Some(count) = input.initial_payments_count {
            if count > 0 {
                let settings = self.get_currency_settings().await.unwrap_or_default();
                self.convert_amount(
                    input.amount_cents,
                    &input.currency,
                    &settings.display_currency,
                )
                .await
                .ok()
                .flatten()
            } else {
                None
            }
        } else {
            None
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let metered: Option<bool> = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM server_metered_billing WHERE server_id = ?1)
             FROM servers WHERE id = ?1",
        )
        .bind(&sid.0)
        .fetch_optional(&mut *tx)
        .await?;
        match metered {
            None => {
                return Err(SqliteInventoryError::Invalid(format!(
                    "server '{}' not found in inventory",
                    sid.0
                )));
            }
            Some(true) => {
                return Err(SqliteInventoryError::Invalid(
                    "server already uses metered billing".into(),
                ));
            }
            Some(false) => {}
        }

        sqlx::query(
            "INSERT INTO server_billing (server_id, due_date, billing_cycle, amount_cents, currency, auto_renew, billing_url, notes, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, strftime('%Y-%m-%dT%H:%M:%SZ', 'now'))
             ON CONFLICT(server_id) DO UPDATE SET
                due_date = excluded.due_date,
                billing_cycle = excluded.billing_cycle,
                amount_cents = excluded.amount_cents,
                currency = excluded.currency,
                auto_renew = excluded.auto_renew,
                billing_url = excluded.billing_url,
                notes = excluded.notes,
                updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')",
        )
        .bind(&sid.0)
        .bind(&input.due_date)
        .bind(input.billing_cycle.as_str())
        .bind(input.amount_cents)
        .bind(&input.currency)
        .bind(if input.auto_renew { 1i64 } else { 0i64 })
        .bind(input.billing_url.as_deref())
        .bind(input.notes.as_deref())
        .execute(&mut *tx)
        .await?;

        let row = sqlx::query(
            "SELECT server_id, due_date, billing_cycle, amount_cents, currency, auto_renew, billing_url, notes, updated_at
             FROM server_billing
             WHERE server_id = ?1",
        )
        .bind(&sid.0)
        .fetch_one(&mut *tx)
        .await?;

        let updated = ServerBilling {
            server_id: ServerId(row.try_get("server_id")?),
            due_date: row.try_get("due_date")?,
            billing_cycle: input.billing_cycle,
            amount_cents: row.try_get("amount_cents")?,
            currency: row.try_get("currency")?,
            auto_renew: input.auto_renew,
            billing_url: row.try_get("billing_url")?,
            notes: row.try_get("notes")?,
            updated_at: row.try_get("updated_at")?,
        };

        if let Some(count) = input.initial_payments_count
            && count > 0
        {
            let existing_count: i64 =
                sqlx::query_scalar("SELECT COUNT(*) FROM server_payments WHERE server_id = ?1")
                    .bind(&sid.0)
                    .fetch_one(&mut *tx)
                    .await
                    .unwrap_or(0);

            if existing_count == 0 {
                let (conv_minor, disp_cur, rate_used, markup_used) = match &conv_snapshot {
                    Some(c) => (
                        Some(c.amount_minor),
                        Some(c.target_currency.as_str()),
                        Some(c.rate_micros),
                        Some(c.markup_bps),
                    ),
                    None => (None, None, None, None),
                };

                for _ in 0..count.min(120) {
                    sqlx::query(
                            "INSERT INTO server_payments
                                (server_id, amount_minor, currency, cycle,
                                 converted_minor, display_currency, rate_micros_used, markup_bps_used)
                             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
                        )
                        .bind(&sid.0)
                        .bind(input.amount_cents)
                        .bind(&input.currency)
                        .bind(input.billing_cycle.as_str())
                        .bind(conv_minor)
                        .bind(disp_cur)
                        .bind(rate_used)
                        .bind(markup_used)
                        .execute(&mut *tx)
                        .await?;
                }
            }
        }

        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', 'server.billing.set', ?1, ?2)",
        )
        .bind(&sid.0)
        .bind(serde_json::to_string(&updated).unwrap_or_default())
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(updated)
    }

    pub async fn advance_server_billing_cycle(&self, sid: &ServerId) -> Result<ServerBilling> {
        let current_billing = self.get_server_billing(sid).await?;
        let Some(curr) = current_billing else {
            return Err(SqliteInventoryError::Invalid(format!(
                "billing record for server '{}' does not exist; configure billing before advancing",
                sid.0
            )));
        };
        let res = self
            .advance_server_billing_cycle_guarded(sid, &curr.due_date, false)
            .await?;
        res.ok_or_else(|| {
            SqliteInventoryError::Invalid(format!(
                "billing record for server '{}' changed concurrently",
                sid.0
            ))
        })
    }

    pub async fn advance_server_billing_cycle_guarded(
        &self,
        sid: &ServerId,
        expected_due: &str,
        require_auto_renew: bool,
    ) -> Result<Option<ServerBilling>> {
        let current_billing = self.get_server_billing(sid).await?;
        let Some(curr) = current_billing else {
            return Ok(None);
        };
        if curr.due_date != expected_due {
            return Ok(None);
        }
        if require_auto_renew && !curr.auto_renew {
            return Ok(None);
        }

        let next_due = advance_date_by_cycle(&curr.due_date, curr.billing_cycle)?;

        let settings = self.get_currency_settings().await.unwrap_or_default();
        let conv = self
            .convert_amount(
                curr.amount_cents,
                &curr.currency,
                &settings.display_currency,
            )
            .await
            .ok()
            .flatten();

        let (conv_minor, disp_cur, rate_used, markup_used) = match &conv {
            Some(c) => (
                Some(c.amount_minor),
                Some(c.target_currency.as_str()),
                Some(c.rate_micros),
                Some(c.markup_bps),
            ),
            None => (None, None, None, None),
        };

        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;

        let res = sqlx::query(
            "UPDATE server_billing
             SET due_date = ?1, updated_at = strftime('%Y-%m-%dT%H:%M:%SZ', 'now')
             WHERE server_id = ?2 AND due_date = ?3 AND (?4 = 0 OR auto_renew = 1)
               AND billing_cycle = ?5 AND amount_cents = ?6 AND currency = ?7
               AND auto_renew = ?8 AND billing_url IS ?9 AND notes IS ?10
               AND updated_at = ?11",
        )
        .bind(&next_due)
        .bind(&sid.0)
        .bind(expected_due)
        .bind(if require_auto_renew { 1i64 } else { 0i64 })
        .bind(curr.billing_cycle.as_str())
        .bind(curr.amount_cents)
        .bind(&curr.currency)
        .bind(i64::from(curr.auto_renew))
        .bind(&curr.billing_url)
        .bind(&curr.notes)
        .bind(&curr.updated_at)
        .execute(&mut *tx)
        .await?;

        if res.rows_affected() == 0 {
            tx.rollback().await?;
            return Ok(None);
        }

        sqlx::query(
            "INSERT INTO server_payments
                (server_id, amount_minor, currency, cycle,
                 converted_minor, display_currency, rate_micros_used, markup_bps_used)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
        )
        .bind(&sid.0)
        .bind(curr.amount_cents)
        .bind(&curr.currency)
        .bind(curr.billing_cycle.as_str())
        .bind(conv_minor)
        .bind(disp_cur)
        .bind(rate_used)
        .bind(markup_used)
        .execute(&mut *tx)
        .await?;

        let updated = ServerBilling {
            server_id: sid.clone(),
            due_date: next_due.clone(),
            billing_cycle: curr.billing_cycle,
            amount_cents: curr.amount_cents,
            currency: curr.currency,
            auto_renew: curr.auto_renew,
            billing_url: curr.billing_url,
            notes: curr.notes,
            updated_at: chrono::Utc::now().to_rfc3339(),
        };

        let action_name = if require_auto_renew {
            "server.billing.advance.auto"
        } else {
            "server.billing.advance"
        };

        sqlx::query(
            "INSERT INTO audit_log (actor, action, target, payload)
             VALUES ('admin', ?1, ?2, ?3)",
        )
        .bind(action_name)
        .bind(&sid.0)
        .bind(
            serde_json::to_string(&serde_json::json!({
                "previous_due_date": expected_due,
                "new_due_date": next_due,
                "cycle": curr.billing_cycle.as_str(),
                "auto_renew": require_auto_renew,
            }))
            .unwrap_or_default(),
        )
        .execute(&mut *tx)
        .await?;

        tx.commit().await?;
        Ok(Some(updated))
    }

    pub async fn advance_auto_renew_servers(&self) -> Result<Vec<(ServerId, String)>> {
        let fleet = self.list_fleet_billing().await?;
        let today = chrono::Utc::now().date_naive();
        let mut advanced = Vec::new();

        for item in fleet {
            let Some(b) = item.billing else { continue };
            if !b.auto_renew {
                continue;
            }
            let Ok(due) = validate_due_date(&b.due_date) else {
                continue;
            };
            if due <= today
                && let Ok(Some(upd)) = self
                    .advance_server_billing_cycle_guarded(&item.server_id, &b.due_date, true)
                    .await
            {
                advanced.push((item.server_id.clone(), upd.due_date));
            }
        }

        Ok(advanced)
    }

    pub async fn list_fleet_billing(&self) -> Result<Vec<ServerBillingItem>> {
        let rows = sqlx::query(
            "SELECT s.id, s.display_name, s.hoster, s.address,
                    b.due_date, b.billing_cycle, b.amount_cents, b.currency, b.auto_renew, b.billing_url, b.notes, b.updated_at,
                    m.currency AS metered_currency, m.monthly_estimate_micros, m.hourly_rate_micros,
                    m.cadence AS metered_cadence
             FROM servers s
             LEFT JOIN server_billing b ON b.server_id = s.id
             LEFT JOIN server_metered_billing m ON m.server_id = s.id
             ORDER BY
                CASE WHEN b.due_date IS NULL THEN 1 ELSE 0 END,
                b.due_date ASC,
                s.id ASC",
        )
        .fetch_all(&self.pool)
        .await?;

        let mut items = Vec::with_capacity(rows.len());
        for r in rows {
            let sid: String = r.try_get("id")?;
            let display_name: Option<String> = r.try_get("display_name")?;
            let hoster: String = r.try_get("hoster")?;
            let address: String = r.try_get("address")?;

            let billing = if let Some(due_date) = r.try_get::<Option<String>, _>("due_date")? {
                let cycle_str: String = r.try_get("billing_cycle")?;
                let auto_renew: i64 = r.try_get("auto_renew")?;
                Some(ServerBilling {
                    server_id: ServerId(sid.clone()),
                    due_date,
                    billing_cycle: cycle_str.parse()?,
                    amount_cents: r.try_get("amount_cents")?,
                    currency: r.try_get("currency")?,
                    auto_renew: auto_renew == 1,
                    billing_url: r.try_get("billing_url")?,
                    notes: r.try_get("notes")?,
                    updated_at: r.try_get("updated_at")?,
                })
            } else {
                None
            };

            let server_id = ServerId(sid);
            let metered_billing = if r
                .try_get::<Option<i64>, _>("monthly_estimate_micros")?
                .is_some()
            {
                Some(read_metered_billing(&server_id, &r)?)
            } else {
                None
            };
            items.push(ServerBillingItem {
                server_id,
                display_name,
                hoster,
                address,
                billing,
                metered_billing,
            });
        }

        Ok(items)
    }
}

fn read_metered_billing(
    sid: &ServerId,
    row: &sqlx::sqlite::SqliteRow,
) -> Result<ServerMeteredBilling> {
    let cadence: &str = row.try_get("metered_cadence")?;
    Ok(ServerMeteredBilling {
        server_id: sid.clone(),
        currency: row.try_get("metered_currency")?,
        monthly_estimate_micros: row.try_get("monthly_estimate_micros")?,
        hourly_rate_micros: row.try_get("hourly_rate_micros")?,
        cadence: cadence.parse()?,
    })
}

fn validate_metered_billing(input: &ServerMeteredBillingInput) -> Result<()> {
    if input.currency.len() != 3 || !input.currency.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err(SqliteInventoryError::Invalid(
            "currency must be three uppercase ASCII letters".into(),
        ));
    }
    if input.monthly_estimate_micros <= 0 {
        return Err(SqliteInventoryError::Invalid(
            "monthly estimate must be positive".into(),
        ));
    }
    match (input.cadence, input.hourly_rate_micros) {
        (MeteredBillingCadence::Hourly, Some(rate)) if rate > 0 => Ok(()),
        (MeteredBillingCadence::Hourly, _) => Err(SqliteInventoryError::Invalid(
            "hourly billing requires a positive hourly rate".into(),
        )),
        (MeteredBillingCadence::TenMinutes, None) => Ok(()),
        (MeteredBillingCadence::TenMinutes, Some(_)) => Err(SqliteInventoryError::Invalid(
            "ten-minute billing requires an empty hourly rate".into(),
        )),
    }
}

pub fn validate_due_date(s: &str) -> Result<NaiveDate> {
    NaiveDate::parse_from_str(s, "%Y-%m-%d").map_err(|e| {
        SqliteInventoryError::Invalid(format!("date must be in YYYY-MM-DD format: {e}"))
    })
}

pub fn advance_date_by_cycle(date_str: &str, cycle: BillingCycle) -> Result<String> {
    let date = validate_due_date(date_str)?;
    let next = date
        .checked_add_months(Months::new(cycle.months()))
        .ok_or_else(|| SqliteInventoryError::Invalid("billing date is out of range".into()))?;
    Ok(next.format("%Y-%m-%d").to_string())
}
