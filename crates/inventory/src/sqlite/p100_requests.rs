use chrono::{DateTime, Duration as ChronoDuration, SecondsFormat, Utc};
use sqlx::{Row, Sqlite, Transaction, sqlite::SqliteRow};
use std::fmt;

use super::*;

/// Lifecycle of one Suflyor P100 approval request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SuflyorP100RequestState {
    Pending,
    Approved,
    Denied,
}

impl SuflyorP100RequestState {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Approved => "approved",
            Self::Denied => "denied",
        }
    }

    fn from_db(value: &str) -> Result<Self> {
        match value {
            "pending" => Ok(Self::Pending),
            "approved" => Ok(Self::Approved),
            "denied" => Ok(Self::Denied),
            other => Err(SqliteInventoryError::Invalid(format!(
                "unknown suflyor p100 request state: {other}"
            ))),
        }
    }
}

impl fmt::Display for SuflyorP100RequestState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One approval request. `start_token` is intentionally redacted from Debug
/// output; it is a single-use Telegram deep-link secret, not a VPN credential.
#[derive(Clone, PartialEq, Eq)]
pub struct SuflyorP100Request {
    pub id: String,
    pub account_id: String,
    pub state: SuflyorP100RequestState,
    pub start_token: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub claimed_at: Option<DateTime<Utc>>,
    pub telegram_chat_id: Option<i64>,
    pub telegram_user_id: Option<i64>,
    pub decided_at: Option<DateTime<Utc>>,
    pub decided_by: Option<i64>,
    pub expired_at: Option<DateTime<Utc>>,
}

impl fmt::Debug for SuflyorP100Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SuflyorP100Request")
            .field("id", &self.id)
            .field("account_id", &self.account_id)
            .field("state", &self.state)
            .field("start_token", &"<redacted>")
            .field("created_at", &self.created_at)
            .field("expires_at", &self.expires_at)
            .field("claimed_at", &self.claimed_at)
            .field("telegram_chat_id", &self.telegram_chat_id)
            .field("telegram_user_id", &self.telegram_user_id)
            .field("decided_at", &self.decided_at)
            .field("decided_by", &self.decided_by)
            .field("expired_at", &self.expired_at)
            .finish()
    }
}

/// One durable outgoing Telegram message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuflyorP100OutboxItem {
    pub id: i64,
    pub request_id: String,
    pub chat_id: i64,
    pub kind: String,
    pub payload: String,
    pub sent_at: Option<DateTime<Utc>>,
    pub attempts: i64,
    pub last_error: Option<String>,
    pub lease_until: Option<DateTime<Utc>>,
}

/// A message to enqueue in the same transaction as the state change.
#[derive(Debug, Clone, Copy)]
pub struct SuflyorP100OutboxDraft<'a> {
    pub chat_id: i64,
    pub kind: &'a str,
    pub payload: &'a str,
}

/// Messages that depend on the outcome of consuming a deep link.
#[derive(Debug, Clone, Copy)]
pub struct SuflyorP100ClaimNotices<'a> {
    pub claimed: &'a [SuflyorP100OutboxDraft<'a>],
    pub expired: &'a [SuflyorP100OutboxDraft<'a>],
    pub claimed_by_other: &'a [SuflyorP100OutboxDraft<'a>],
}

/// Optional notification when an explicit new request closes an expired one.
#[derive(Debug, Clone, Copy)]
pub struct SuflyorP100CreateNotices<'a> {
    /// Localized text containing `{request_id}`; it is enqueued to the expired
    /// request's bound chat before the new cycle is inserted.
    pub expired_text: Option<&'a str>,
}

/// Result of opening/reusing a request cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SuflyorP100CreateOutcome {
    pub request: SuflyorP100Request,
    /// Set when this call expired the previous pending cycle. Its outbox may
    /// now contain the expiry notice the caller should flush.
    pub expired_request_id: Option<String>,
}

/// Messages chosen by the outcome of an owner decision.
#[derive(Debug, Clone, Copy)]
pub struct SuflyorP100DecisionNotices<'a> {
    pub decided: &'a [SuflyorP100OutboxDraft<'a>],
    pub expired: &'a [SuflyorP100OutboxDraft<'a>],
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SuflyorP100Claim {
    /// The Telegram update id was already processed. The request id is known
    /// unless the original update carried an invalid or missing token.
    Duplicate {
        request_id: Option<String>,
    },
    NotFound,
    Expired {
        request_id: String,
    },
    AlreadyFinal {
        request_id: String,
        state: SuflyorP100RequestState,
    },
    ClaimedByOther {
        request_id: String,
    },
    Claimed {
        request: SuflyorP100Request,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
#[allow(clippy::large_enum_variant)]
pub enum SuflyorP100Decision {
    Duplicate {
        request_id: Option<String>,
    },
    NotFound,
    AlreadyFinal {
        request: SuflyorP100Request,
    },
    /// The owner acted after the pending link's deadline. The request is
    /// persisted as denied and the decision never approves it.
    Expired {
        request: SuflyorP100Request,
    },
    Updated {
        request: SuflyorP100Request,
    },
}

const REQUEST_COLUMNS: &str = "id, account_id, state, start_token, created_at, expires_at, \
     claimed_at, telegram_chat_id, telegram_user_id, decided_at, decided_by, expired_at";

fn timestamp(value: DateTime<Utc>) -> String {
    value.to_rfc3339_opts(SecondsFormat::Millis, true)
}

fn row_to_request(row: &SqliteRow) -> Result<SuflyorP100Request> {
    let state: String = row.try_get("state")?;
    Ok(SuflyorP100Request {
        id: row.try_get("id")?,
        account_id: row.try_get("account_id")?,
        state: SuflyorP100RequestState::from_db(&state)?,
        start_token: row.try_get("start_token")?,
        created_at: row.try_get("created_at")?,
        expires_at: row.try_get("expires_at")?,
        claimed_at: row.try_get("claimed_at")?,
        telegram_chat_id: row.try_get("telegram_chat_id")?,
        telegram_user_id: row.try_get("telegram_user_id")?,
        decided_at: row.try_get("decided_at")?,
        decided_by: row.try_get("decided_by")?,
        expired_at: row.try_get("expired_at")?,
    })
}

fn row_to_outbox(row: &SqliteRow) -> Result<SuflyorP100OutboxItem> {
    Ok(SuflyorP100OutboxItem {
        id: row.try_get("id")?,
        request_id: row.try_get("request_id")?,
        chat_id: row.try_get("chat_id")?,
        kind: row.try_get("kind")?,
        payload: row.try_get("payload")?,
        sent_at: row.try_get("sent_at")?,
        attempts: row.try_get("attempts")?,
        last_error: row.try_get("last_error")?,
        lease_until: row.try_get("lease_until")?,
    })
}

async fn record_update(
    tx: &mut Transaction<'_, Sqlite>,
    update_id: i64,
    request_id: Option<&str>,
) -> Result<bool> {
    let result = sqlx::query(
        "INSERT OR IGNORE INTO suflyor_p100_telegram_updates (update_id, request_id)
         VALUES (?1, ?2)",
    )
    .bind(update_id)
    .bind(request_id)
    .execute(&mut **tx)
    .await?;
    Ok(result.rows_affected() == 1)
}

async fn enqueue_outbox(
    tx: &mut Transaction<'_, Sqlite>,
    request_id: &str,
    drafts: &[SuflyorP100OutboxDraft<'_>],
) -> Result<()> {
    for draft in drafts {
        sqlx::query(
            "INSERT OR IGNORE INTO suflyor_p100_telegram_outbox
                 (request_id, chat_id, kind, payload)
             VALUES (?1, ?2, ?3, ?4)",
        )
        .bind(request_id)
        .bind(draft.chat_id)
        .bind(draft.kind)
        .bind(draft.payload)
        .execute(&mut **tx)
        .await?;
    }
    Ok(())
}

async fn audit(
    tx: &mut Transaction<'_, Sqlite>,
    actor: &str,
    action: &str,
    target: &str,
    payload: &serde_json::Value,
) -> Result<()> {
    sqlx::query("INSERT INTO audit_log (actor, action, target, payload) VALUES (?1, ?2, ?3, ?4)")
        .bind(actor)
        .bind(action)
        .bind(target)
        .bind(serde_json::to_string(payload)?)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

async fn enqueue_expired_notice(
    tx: &mut Transaction<'_, Sqlite>,
    request: &SuflyorP100Request,
    text: Option<&str>,
) -> Result<bool> {
    let (Some(chat_id), Some(text)) = (request.telegram_chat_id, text) else {
        return Ok(false);
    };
    let payload = serde_json::json!({
        "chat_id": chat_id,
        "text": text.replace("{request_id}", &request.id),
        "disable_web_page_preview": true,
    })
    .to_string();
    enqueue_outbox(
        tx,
        &request.id,
        &[SuflyorP100OutboxDraft {
            chat_id,
            kind: "subscriber_expired",
            payload: &payload,
        }],
    )
    .await?;
    Ok(true)
}

async fn latest_request(
    tx: &mut Transaction<'_, Sqlite>,
    account_id: &str,
) -> Result<Option<SuflyorP100Request>> {
    let sql = format!(
        "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests
          WHERE account_id = ?1
          ORDER BY rowid DESC
          LIMIT 1"
    );
    let row = sqlx::query(&sql)
        .bind(account_id)
        .fetch_optional(&mut **tx)
        .await?;
    row.as_ref().map(row_to_request).transpose()
}

impl SqliteInventory {
    /// Latest approval cycle for the account. `status` and the gateway read
    /// this; historical cycles remain addressable by request id.
    pub async fn suflyor_p100_request(
        &self,
        account_id: &str,
    ) -> Result<Option<SuflyorP100Request>> {
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests
              WHERE account_id = ?1
              ORDER BY rowid DESC
              LIMIT 1"
        );
        let row = sqlx::query(&sql)
            .bind(account_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(row_to_request).transpose()
    }

    /// Every retained cycle for the account, newest first. Server-side verification and
    /// operator diagnosis use this; clients only see the latest state.
    pub async fn suflyor_p100_request_history(
        &self,
        account_id: &str,
    ) -> Result<Vec<SuflyorP100Request>> {
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests
              WHERE account_id = ?1 AND history_retired = 0
              ORDER BY rowid DESC"
        );
        let rows = sqlx::query(&sql)
            .bind(account_id)
            .fetch_all(&self.pool)
            .await?;
        rows.iter().map(row_to_request).collect()
    }

    pub async fn suflyor_p100_request_by_id(
        &self,
        request_id: &str,
    ) -> Result<Option<SuflyorP100Request>> {
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1 AND history_retired = 0"
        );
        let row = sqlx::query(&sql)
            .bind(request_id)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(row_to_request).transpose()
    }

    /// Look up the request behind a Telegram deep link without consuming it.
    pub async fn suflyor_p100_request_by_token(
        &self,
        start_token: &str,
    ) -> Result<Option<SuflyorP100Request>> {
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE start_token = ?1 AND history_retired = 0"
        );
        let row = sqlx::query(&sql)
            .bind(start_token)
            .fetch_optional(&self.pool)
            .await?;
        row.as_ref().map(row_to_request).transpose()
    }

    /// Return the active pending cycle, or open a new pending cycle after a
    /// final result or an expired link. A concurrent caller that loses the
    /// race gets the winner's pending row and its original token.
    #[allow(clippy::too_many_arguments)]
    pub async fn suflyor_p100_create_request(
        &self,
        account_id: &str,
        request_id: &str,
        start_token: &str,
        now: DateTime<Utc>,
        expires_at: DateTime<Utc>,
        notices: SuflyorP100CreateNotices<'_>,
    ) -> Result<SuflyorP100CreateOutcome> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let mut expired_request_id = None;
        if let Some(latest) = latest_request(&mut tx, account_id).await? {
            if latest.state == SuflyorP100RequestState::Pending && latest.expires_at > now {
                tx.commit().await?;
                return Ok(SuflyorP100CreateOutcome {
                    request: latest,
                    expired_request_id: None,
                });
            }
            if latest.state == SuflyorP100RequestState::Pending {
                sqlx::query(
                    "UPDATE suflyor_p100_requests
                        SET state = 'denied', decided_at = ?2, expired_at = ?2, updated_at = ?2
                      WHERE id = ?1 AND state = 'pending'",
                )
                .bind(&latest.id)
                .bind(timestamp(now))
                .execute(&mut *tx)
                .await?;
                audit(
                    &mut tx,
                    "system",
                    "suflyor.p100.request.expire",
                    &latest.id,
                    &serde_json::json!({ "reason": "link expired before a new cycle" }),
                )
                .await?;
                expired_request_id = Some(latest.id.clone());
                enqueue_expired_notice(&mut tx, &latest, notices.expired_text).await?;
            } else if latest.state == SuflyorP100RequestState::Denied && latest.expired_at.is_some()
            {
                // A previous status read may have persisted the expiry before
                // this explicit request. The unique outbox kind makes this a
                // no-op if the notice was already queued.
                if enqueue_expired_notice(&mut tx, &latest, notices.expired_text).await? {
                    expired_request_id = Some(latest.id.clone());
                }
            }
        }
        sqlx::query(
            "INSERT INTO suflyor_p100_requests
                 (id, account_id, state, start_token, created_at, updated_at, expires_at)
             VALUES (?1, ?2, 'pending', ?3, ?4, ?4, ?5)",
        )
        .bind(request_id)
        .bind(account_id)
        .bind(start_token)
        .bind(timestamp(now))
        .bind(timestamp(expires_at))
        .execute(&mut *tx)
        .await?;
        audit(
            &mut tx,
            "system",
            "suflyor.p100.request.create",
            account_id,
            &serde_json::json!({ "request_id": request_id }),
        )
        .await?;
        let sql = format!("SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1");
        let row = sqlx::query(&sql)
            .bind(request_id)
            .fetch_one(&mut *tx)
            .await?;
        let request = row_to_request(&row)?;
        tx.commit().await?;
        Ok(SuflyorP100CreateOutcome {
            request,
            expired_request_id,
        })
    }

    /// Expire a pending request whose one-time link has passed its deadline.
    /// Returns whether this call changed the state.
    pub async fn suflyor_p100_expire(&self, request_id: &str, now: DateTime<Utc>) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let result = sqlx::query(
            "UPDATE suflyor_p100_requests
                SET state = 'denied', decided_at = ?2, expired_at = ?2, updated_at = ?2
              WHERE id = ?1 AND state = 'pending'
                AND julianday(expires_at) <= julianday(?2)",
        )
        .bind(request_id)
        .bind(timestamp(now))
        .execute(&mut *tx)
        .await?;
        let changed = result.rows_affected() == 1;
        if changed {
            audit(
                &mut tx,
                "system",
                "suflyor.p100.request.expire",
                request_id,
                &serde_json::json!({ "reason": "link expired" }),
            )
            .await?;
        }
        tx.commit().await?;
        Ok(changed)
    }

    /// Atomically bind a Telegram private chat to the request, record the
    /// update id and enqueue the outcome-specific messages.
    pub async fn suflyor_p100_claim(
        &self,
        update_id: i64,
        start_token: &str,
        chat_id: i64,
        telegram_user_id: i64,
        now: DateTime<Utc>,
        notices: SuflyorP100ClaimNotices<'_>,
    ) -> Result<SuflyorP100Claim> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE start_token = ?1 AND history_retired = 0"
        );
        let row = sqlx::query(&sql)
            .bind(start_token)
            .fetch_optional(&mut *tx)
            .await?;
        let request_id: Option<String> = match &row {
            Some(row) => Some(row.try_get("id")?),
            None => None,
        };
        if !record_update(&mut tx, update_id, request_id.as_deref()).await? {
            tx.commit().await?;
            return Ok(SuflyorP100Claim::Duplicate { request_id });
        }
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(SuflyorP100Claim::NotFound);
        };
        let request = row_to_request(&row)?;
        if request.state == SuflyorP100RequestState::Pending && request.expires_at <= now {
            sqlx::query(
                "UPDATE suflyor_p100_requests
                    SET state = 'denied', decided_at = ?2, expired_at = ?2, updated_at = ?2
                  WHERE id = ?1 AND state = 'pending'",
            )
            .bind(&request.id)
            .bind(timestamp(now))
            .execute(&mut *tx)
            .await?;
            audit(
                &mut tx,
                "telegram",
                "suflyor.p100.request.expire",
                &request.id,
                &serde_json::json!({ "reason": "link expired" }),
            )
            .await?;
            enqueue_outbox(&mut tx, &request.id, notices.expired).await?;
            tx.commit().await?;
            return Ok(SuflyorP100Claim::Expired {
                request_id: request.id,
            });
        }
        if request.state != SuflyorP100RequestState::Pending {
            tx.commit().await?;
            return Ok(SuflyorP100Claim::AlreadyFinal {
                request_id: request.id,
                state: request.state,
            });
        }
        if let (Some(bound_chat), Some(bound_user)) =
            (request.telegram_chat_id, request.telegram_user_id)
        {
            if bound_chat == chat_id && bound_user == telegram_user_id {
                tx.commit().await?;
                return Ok(SuflyorP100Claim::Claimed { request });
            }
            enqueue_outbox(&mut tx, &request.id, notices.claimed_by_other).await?;
            tx.commit().await?;
            return Ok(SuflyorP100Claim::ClaimedByOther {
                request_id: request.id,
            });
        }
        let updated = sqlx::query(
            "UPDATE suflyor_p100_requests
                SET claimed_at = ?2, telegram_chat_id = ?3, telegram_user_id = ?4,
                    updated_at = ?2
              WHERE id = ?1 AND claimed_at IS NULL",
        )
        .bind(&request.id)
        .bind(timestamp(now))
        .bind(chat_id)
        .bind(telegram_user_id)
        .execute(&mut *tx)
        .await?;
        if updated.rows_affected() != 1 {
            let sql = format!("SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1");
            let current = sqlx::query(&sql)
                .bind(&request.id)
                .fetch_one(&mut *tx)
                .await?;
            let current = row_to_request(&current)?;
            if current.telegram_chat_id == Some(chat_id)
                && current.telegram_user_id == Some(telegram_user_id)
            {
                tx.commit().await?;
                return Ok(SuflyorP100Claim::Claimed { request: current });
            }
            enqueue_outbox(&mut tx, &current.id, notices.claimed_by_other).await?;
            tx.commit().await?;
            return Ok(SuflyorP100Claim::ClaimedByOther {
                request_id: current.id,
            });
        }
        enqueue_outbox(&mut tx, &request.id, notices.claimed).await?;
        audit(
            &mut tx,
            "telegram",
            "suflyor.p100.request.claim",
            &request.id,
            &serde_json::json!({ "claimed_at": timestamp(now) }),
        )
        .await?;
        let sql = format!("SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1");
        let row = sqlx::query(&sql)
            .bind(&request.id)
            .fetch_one(&mut *tx)
            .await?;
        let claimed = row_to_request(&row)?;
        tx.commit().await?;
        Ok(SuflyorP100Claim::Claimed { request: claimed })
    }

    /// Record an owner decision once. Repeated Telegram deliveries of the same
    /// update id are reported as duplicates and cannot change the outcome.
    #[allow(clippy::too_many_arguments)]
    pub async fn suflyor_p100_decide(
        &self,
        update_id: i64,
        request_id: &str,
        approve: bool,
        decided_by: i64,
        now: DateTime<Utc>,
        notices: SuflyorP100DecisionNotices<'_>,
    ) -> Result<SuflyorP100Decision> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let sql = format!(
            "SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1 AND history_retired = 0"
        );
        let row = sqlx::query(&sql)
            .bind(request_id)
            .fetch_optional(&mut *tx)
            .await?;
        if !record_update(&mut tx, update_id, Some(request_id)).await? {
            tx.commit().await?;
            return Ok(SuflyorP100Decision::Duplicate {
                request_id: Some(request_id.to_owned()),
            });
        }
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(SuflyorP100Decision::NotFound);
        };
        let request = row_to_request(&row)?;
        if request.state != SuflyorP100RequestState::Pending {
            if request.expired_at.is_some() {
                enqueue_outbox(&mut tx, &request.id, notices.expired).await?;
            }
            tx.commit().await?;
            return Ok(SuflyorP100Decision::AlreadyFinal { request });
        }
        if request.expires_at <= now {
            sqlx::query(
                "UPDATE suflyor_p100_requests
                    SET state = 'denied', decided_at = ?2, expired_at = ?2, updated_at = ?2
                  WHERE id = ?1 AND state = 'pending'",
            )
            .bind(&request.id)
            .bind(timestamp(now))
            .execute(&mut *tx)
            .await?;
            enqueue_outbox(&mut tx, &request.id, notices.expired).await?;
            audit(
                &mut tx,
                "telegram",
                "suflyor.p100.request.expire",
                &request.id,
                &serde_json::json!({
                    "reason": "owner decision after link expiry",
                    "decided_by": decided_by,
                }),
            )
            .await?;
            let sql = format!("SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1");
            let row = sqlx::query(&sql)
                .bind(&request.id)
                .fetch_one(&mut *tx)
                .await?;
            let expired = row_to_request(&row)?;
            tx.commit().await?;
            return Ok(SuflyorP100Decision::Expired { request: expired });
        }
        let state = if approve {
            SuflyorP100RequestState::Approved
        } else {
            SuflyorP100RequestState::Denied
        };
        sqlx::query(
            "UPDATE suflyor_p100_requests
                SET state = ?2, decided_at = ?3, decided_by = ?4, updated_at = ?3
              WHERE id = ?1 AND state = 'pending'",
        )
        .bind(&request.id)
        .bind(state.as_str())
        .bind(timestamp(now))
        .bind(decided_by)
        .execute(&mut *tx)
        .await?;
        enqueue_outbox(&mut tx, &request.id, notices.decided).await?;
        audit(
            &mut tx,
            "telegram",
            if approve {
                "suflyor.p100.request.approve"
            } else {
                "suflyor.p100.request.deny"
            },
            &request.id,
            &serde_json::json!({ "decided_by": decided_by }),
        )
        .await?;
        let sql = format!("SELECT {REQUEST_COLUMNS} FROM suflyor_p100_requests WHERE id = ?1");
        let row = sqlx::query(&sql)
            .bind(&request.id)
            .fetch_one(&mut *tx)
            .await?;
        let updated = row_to_request(&row)?;
        tx.commit().await?;
        Ok(SuflyorP100Decision::Updated { request: updated })
    }

    /// Record an update that needs no state change so Telegram retries are
    /// idempotent. Returns `false` when the update was already seen.
    pub async fn suflyor_p100_record_update(
        &self,
        update_id: i64,
        request_id: Option<&str>,
    ) -> Result<bool> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let inserted = record_update(&mut tx, update_id, request_id).await?;
        tx.commit().await?;
        Ok(inserted)
    }

    pub async fn suflyor_p100_update_processed(&self, update_id: i64) -> Result<bool> {
        Ok(sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM suflyor_p100_telegram_updates WHERE update_id = ?1)
                 OR EXISTS(SELECT 1 FROM suflyor_p100_replay
                           WHERE bucket = ?1 >> 6 AND seen & (1 << (?1 & 63)) <> 0)",
        )
        .bind(update_id)
        .fetch_one(&self.pool)
        .await?)
    }

    pub async fn suflyor_p100_pending_outbox(
        &self,
        request_id: &str,
    ) -> Result<Vec<SuflyorP100OutboxItem>> {
        let rows = sqlx::query(
            "SELECT id, request_id, chat_id, kind, payload, sent_at, attempts, last_error,
                    lease_until
               FROM suflyor_p100_telegram_outbox
              WHERE request_id = ?1 AND sent_at IS NULL
              ORDER BY id
              LIMIT 32",
        )
        .bind(request_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_outbox).collect()
    }

    /// Full outbox view for verification and operator diagnosis.
    pub async fn suflyor_p100_outbox(
        &self,
        request_id: &str,
    ) -> Result<Vec<SuflyorP100OutboxItem>> {
        let rows = sqlx::query(
            "SELECT id, request_id, chat_id, kind, payload, sent_at, attempts, last_error,
                    lease_until
               FROM suflyor_p100_telegram_outbox
              WHERE request_id = ?1
              ORDER BY id",
        )
        .bind(request_id)
        .fetch_all(&self.pool)
        .await?;
        rows.iter().map(row_to_outbox).collect()
    }

    pub async fn suflyor_p100_has_pending_outbox(&self, request_id: &str) -> Result<bool> {
        let pending: i64 = sqlx::query_scalar(
            "SELECT EXISTS(
                 SELECT 1 FROM suflyor_p100_telegram_outbox
                  WHERE request_id = ?1 AND sent_at IS NULL
             )",
        )
        .bind(request_id)
        .fetch_one(&self.pool)
        .await?;
        Ok(pending != 0)
    }

    /// Serialize one request's flush across concurrent webhook handlers.
    /// Returns the taken lease deadline; releasing requires that exact value so
    /// a stale flush cannot clear a successor's lease.
    pub async fn suflyor_p100_acquire_outbox_lease(
        &self,
        request_id: &str,
        now: DateTime<Utc>,
        lease_seconds: i64,
    ) -> Result<Option<DateTime<Utc>>> {
        let lease_until = now + ChronoDuration::seconds(lease_seconds);
        let result = sqlx::query(
            "UPDATE suflyor_p100_requests
                SET outbox_lease_until = ?2
              WHERE id = ?1
                AND (outbox_lease_until IS NULL
                     OR julianday(outbox_lease_until) <= julianday(?3))",
        )
        .bind(request_id)
        .bind(timestamp(lease_until))
        .bind(timestamp(now))
        .execute(&self.pool)
        .await?;
        Ok((result.rows_affected() == 1).then_some(lease_until))
    }

    pub async fn suflyor_p100_release_outbox_lease(
        &self,
        request_id: &str,
        lease_until: DateTime<Utc>,
    ) -> Result<()> {
        sqlx::query(
            "UPDATE suflyor_p100_requests SET outbox_lease_until = NULL
              WHERE id = ?1 AND outbox_lease_until = ?2",
        )
        .bind(request_id)
        .bind(timestamp(lease_until))
        .execute(&self.pool)
        .await?;
        Ok(())
    }

    /// Atomically lease the oldest deliverable row so two flushes cannot send
    /// the same message before `sent_at` is written.
    pub async fn suflyor_p100_claim_outbox(
        &self,
        request_id: &str,
        now: DateTime<Utc>,
        lease_seconds: i64,
    ) -> Result<Option<SuflyorP100OutboxItem>> {
        let mut tx = self.pool.begin_with("BEGIN IMMEDIATE").await?;
        let row = sqlx::query(
            "SELECT id, request_id, chat_id, kind, payload, sent_at, attempts, last_error,
                    lease_until
               FROM suflyor_p100_telegram_outbox
              WHERE request_id = ?1 AND sent_at IS NULL
                AND (lease_until IS NULL OR julianday(lease_until) <= julianday(?2))
              ORDER BY id
              LIMIT 1",
        )
        .bind(request_id)
        .bind(timestamp(now))
        .fetch_optional(&mut *tx)
        .await?;
        let Some(row) = row else {
            tx.commit().await?;
            return Ok(None);
        };
        let id: i64 = row.try_get("id")?;
        sqlx::query(
            "UPDATE suflyor_p100_telegram_outbox
                SET lease_until = ?2
              WHERE id = ?1 AND sent_at IS NULL",
        )
        .bind(id)
        .bind(timestamp(now + ChronoDuration::seconds(lease_seconds)))
        .execute(&mut *tx)
        .await?;
        let row = sqlx::query(
            "SELECT id, request_id, chat_id, kind, payload, sent_at, attempts, last_error,
                    lease_until
               FROM suflyor_p100_telegram_outbox
              WHERE id = ?1",
        )
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        let item = row_to_outbox(&row)?;
        tx.commit().await?;
        Ok(Some(item))
    }

    pub async fn suflyor_p100_mark_outbox_sent(
        &self,
        outbox_id: i64,
        now: DateTime<Utc>,
    ) -> Result<bool> {
        let result = sqlx::query(
            "UPDATE suflyor_p100_telegram_outbox
                SET sent_at = ?2, attempts = attempts + 1, last_attempt_at = ?2,
                    last_error = NULL, lease_until = NULL
              WHERE id = ?1 AND sent_at IS NULL",
        )
        .bind(outbox_id)
        .bind(timestamp(now))
        .execute(&self.pool)
        .await?;
        Ok(result.rows_affected() == 1)
    }

    pub async fn suflyor_p100_mark_outbox_failed(
        &self,
        outbox_id: i64,
        now: DateTime<Utc>,
        error: &str,
    ) -> Result<()> {
        let error: String = error.chars().take(512).collect();
        sqlx::query(
            "UPDATE suflyor_p100_telegram_outbox
                SET attempts = attempts + 1, last_attempt_at = ?2, last_error = ?3,
                    lease_until = NULL
              WHERE id = ?1 AND sent_at IS NULL",
        )
        .bind(outbox_id)
        .bind(timestamp(now))
        .bind(error)
        .execute(&self.pool)
        .await?;
        Ok(())
    }
}
