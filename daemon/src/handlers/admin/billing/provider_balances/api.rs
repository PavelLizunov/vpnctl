use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use chrono::{Days, NaiveDate, Utc};
use reqwest::Client;
use reqwest::header::{ACCEPT, AUTHORIZATION, HeaderName, HeaderValue};
use serde::{Deserialize, de::DeserializeOwned};
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::Balances;

const SERVERSCAMP_TOKEN_FILE: &str = "VPNCTLD_SERVERSCAMP_TOKEN_FILE";
const SERVERSPACE_TOKEN_FILE: &str = "VPNCTLD_SERVERSPACE_TOKEN_FILE";
const SERVERSPACE_PROJECT_ID: &str = "VPNCTLD_SERVERSPACE_PROJECT_ID";
const SERVERSCAMP_SUMMARY: &str = "https://platform.serverscamp.com/api/v1/vps/summary";
const SERVERSPACE_PROJECT: &str = "https://api.serverspace.io/api/v1/project";
const SERVERSPACE_CONSUMPTION: &str = "https://api.serverspace.io/api/v1/project/consumption/daily";
const API_KEY: HeaderName = HeaderName::from_static("x-api-key");
const HTTP_TIMEOUT: Duration = Duration::from_secs(3);
const TOKEN_TIMEOUT: Duration = Duration::from_secs(1);
const MAX_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_TOKEN_BYTES: usize = 4 * 1024;
const CONSUMPTION_DAYS: usize = 7;
const COST_DECIMALS: u32 = 18;
const COST_SCALE: u128 = 10_u128.pow(COST_DECIMALS);
// Each daily amount and the weekly total can round by half a hundredth.
const CONSUMPTION_ROUNDING: u128 = (CONSUMPTION_DAYS as u128 + 1) * COST_SCALE / 200;

#[derive(Clone, Copy, Debug)]
pub(super) enum ReadIssue {
    NotConfigured,
    InvalidConfig,
    RequestFailed,
    InvalidResponse,
    ProjectMismatch,
}

#[derive(Deserialize)]
pub(super) struct ServersCampSummary {
    pub(super) paid_balance_eur: f64,
    hourly_eur: f64,
    monthly_eur: f64,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    pub(super) runway_days: Option<f64>,
}

impl ServersCampSummary {
    pub(super) fn validate(self) -> Result<Self, ReadIssue> {
        if self.paid_balance_eur.is_finite()
            && valid_nonnegative(self.hourly_eur * 24.0)
            && valid_nonnegative(self.monthly_eur)
            && self
                .runway_days
                .map_or(self.hourly_eur == 0.0, valid_nonnegative)
        {
            Ok(self)
        } else {
            Err(ReadIssue::InvalidResponse)
        }
    }

    pub(super) fn reserve_days(&self) -> Option<f64> {
        let daily_eur = self.hourly_eur * 24.0;
        (daily_eur > 0.0)
            .then(|| (self.paid_balance_eur - self.monthly_eur).max(0.0) / daily_eur)
            .filter(|days| days.is_finite())
    }
}

pub(super) struct ServerspaceBalance {
    pub(super) project_id: u64,
    pub(super) balance: f64,
    pub(super) currency: String,
    pub(super) runway_days: Option<f64>,
}

#[derive(Deserialize)]
struct ProjectResponse {
    project: Project,
}

#[derive(Deserialize)]
struct Project {
    id: u64,
    balance: f64,
    currency: String,
}

#[derive(Deserialize)]
struct ConsumptionResponse {
    consumption: Consumption,
}

#[derive(Deserialize)]
struct Consumption {
    from: String,
    to: String,
    currency: String,
    is_final: bool,
    total: Box<RawValue>,
    days: Vec<ConsumptionDay>,
}

#[derive(Deserialize)]
struct ConsumptionDay {
    date: String,
    total: Box<RawValue>,
}

// RawValue preserves the provider's exact JSON number, including exponents.
// Drop only insignificant zeroes. A nonzero digit below our scale makes the
// projection unavailable rather than moving the four-cent boundary.
fn consumption_units(raw: &RawValue) -> Option<u128> {
    let text = raw.get();
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    if !unsigned.as_bytes().first()?.is_ascii_digit() {
        return None;
    }
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits = format!("{whole}{fraction}");
    let significant = digits.trim_end_matches('0');
    // A zero mantissa stays zero even when its exponent cannot fit in i32.
    if significant.is_empty() {
        return Some(0);
    }
    if text.starts_with('-') {
        return None;
    }
    let exponent = exponent.parse::<i32>().ok()?;
    let shift = i64::from(COST_DECIMALS) + i64::from(exponent) + whole.len() as i64
        - significant.len() as i64;
    let scale = 10_u128.checked_pow(u32::try_from(shift).ok()?)?;
    significant.parse::<u128>().ok()?.checked_mul(scale)
}

impl Project {
    fn verified_balance(
        self,
        expected_id: u64,
        consumption: Option<Consumption>,
        from: NaiveDate,
        to: NaiveDate,
    ) -> Result<ServerspaceBalance, ReadIssue> {
        if self.id != expected_id {
            return Err(ReadIssue::ProjectMismatch);
        }
        if !self.balance.is_finite()
            || self.currency.len() != 3
            || !self.currency.bytes().all(|byte| byte.is_ascii_uppercase())
        {
            return Err(ReadIssue::InvalidResponse);
        }
        let runway_days = consumption
            .and_then(|history| history.average_daily_cost(from, to, &self.currency))
            .map(|daily_cost| self.balance.max(0.0) / daily_cost)
            .filter(|days| days.is_finite());
        Ok(ServerspaceBalance {
            project_id: self.id,
            balance: self.balance,
            currency: self.currency,
            runway_days,
        })
    }
}

impl Consumption {
    fn average_daily_cost(mut self, from: NaiveDate, to: NaiveDate, currency: &str) -> Option<f64> {
        if !self.is_final
            || self.currency != currency
            || self.from != from.to_string()
            || self.to != to.to_string()
            || self.days.len() != CONSUMPTION_DAYS
        {
            return None;
        }
        let weekly = consumption_units(&self.total)?;
        self.days.sort_unstable_by(|a, b| a.date.cmp(&b.date));
        let mut total = 0_u128;
        for (offset, day) in self.days.iter().enumerate() {
            let expected_date = from + Days::new(offset as u64);
            if day.date != expected_date.to_string() {
                return None;
            }
            total = total.checked_add(consumption_units(&day.total)?)?;
        }
        if weekly == 0 || total == 0 || weekly.abs_diff(total) > CONSUMPTION_ROUNDING {
            return None;
        }
        Some(total as f64 / COST_SCALE as f64 / CONSUMPTION_DAYS as f64)
    }
}

fn valid_nonnegative(value: f64) -> bool {
    value.is_finite() && value >= 0.0
}

impl Balances {
    pub(in super::super) async fn fetch() -> Self {
        let Some(client) = vpnctl_http::client_builder().ok().and_then(|builder| {
            builder
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .retry(reqwest::retry::never())
                .timeout(HTTP_TIMEOUT)
                .build()
                .ok()
        }) else {
            return Self {
                serverscamp: Err(ReadIssue::RequestFailed),
                serverspace: Err(ReadIssue::RequestFailed),
            };
        };
        let (serverscamp, serverspace) = tokio::join!(serverscamp(&client), serverspace(&client));
        Self {
            serverscamp,
            serverspace,
        }
    }
}

async fn serverscamp(client: &Client) -> Result<ServersCampSummary, ReadIssue> {
    let auth = credential(SERVERSCAMP_TOKEN_FILE).await?;
    let summary: ServersCampSummary =
        get_json(client.get(SERVERSCAMP_SUMMARY).header(AUTHORIZATION, auth)).await?;
    summary.validate()
}

async fn serverspace(client: &Client) -> Result<ServerspaceBalance, ReadIssue> {
    let project_id = std::env::var_os(SERVERSPACE_PROJECT_ID);
    if project_id.is_none() && std::env::var_os(SERVERSPACE_TOKEN_FILE).is_none() {
        return Err(ReadIssue::NotConfigured);
    }
    let project_id = project_id
        .and_then(|value| value.to_str()?.parse::<u64>().ok())
        .filter(|id| *id > 0)
        .ok_or(ReadIssue::InvalidConfig)?;
    let auth = credential(SERVERSPACE_TOKEN_FILE).await.map_err(|issue| {
        if matches!(issue, ReadIssue::NotConfigured) {
            ReadIssue::InvalidConfig
        } else {
            issue
        }
    })?;
    let to = Utc::now().date_naive() - Days::new(2);
    let from = to - Days::new((CONSUMPTION_DAYS - 1) as u64);
    let (project, history) = tokio::join!(
        get_json::<ProjectResponse>(
            client
                .get(SERVERSPACE_PROJECT)
                .header(API_KEY, auth.clone())
        ),
        get_json::<ConsumptionResponse>(
            client
                .get(SERVERSPACE_CONSUMPTION)
                .header(API_KEY, auth)
                .query(&[("from", from.to_string()), ("to", to.to_string())]),
        ),
    );
    project?.project.verified_balance(
        project_id,
        history.ok().map(|data| data.consumption),
        from,
        to,
    )
}

async fn credential(setting: &'static str) -> Result<HeaderValue, ReadIssue> {
    let path = std::env::var_os(setting).ok_or(ReadIssue::NotConfigured)?;
    let task = tokio::task::spawn_blocking(move || read_credential(Path::new(&path), setting));
    tokio::time::timeout(TOKEN_TIMEOUT, task)
        .await
        .map_err(|_| ReadIssue::InvalidConfig)?
        .map_err(|_| ReadIssue::InvalidConfig)?
}

fn read_credential(path: &Path, setting: &str) -> Result<HeaderValue, ReadIssue> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(nix::libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| ReadIssue::InvalidConfig)?;
    let metadata = file.metadata().map_err(|_| ReadIssue::InvalidConfig)?;
    if !metadata.is_file()
        || (setting == SERVERSPACE_TOKEN_FILE
            && (!path.is_absolute() || metadata.permissions().mode() & 0o037 != 0))
    {
        return Err(ReadIssue::InvalidConfig);
    }
    let mut token = Zeroizing::new(String::new());
    file.take((MAX_TOKEN_BYTES + 1) as u64)
        .read_to_string(&mut token)
        .map_err(|_| ReadIssue::InvalidConfig)?;
    let value = token.trim();
    if token.len() > MAX_TOKEN_BYTES
        || value.is_empty()
        || value.bytes().any(|byte| byte.is_ascii_whitespace())
    {
        return Err(ReadIssue::InvalidConfig);
    }
    let mut auth = if setting == SERVERSCAMP_TOKEN_FILE {
        if !value.starts_with("sc_") {
            return Err(ReadIssue::InvalidConfig);
        }
        let bearer = Zeroizing::new(format!("Bearer {value}"));
        HeaderValue::from_str(&bearer)
    } else {
        HeaderValue::from_str(value)
    }
    .map_err(|_| ReadIssue::InvalidConfig)?;
    auth.set_sensitive(true);
    Ok(auth)
}

async fn get_json<T: DeserializeOwned>(request: reqwest::RequestBuilder) -> Result<T, ReadIssue> {
    let mut response = request
        .header(ACCEPT, "application/json")
        .send()
        .await
        .map_err(|_| ReadIssue::RequestFailed)?;
    if !response.status().is_success() {
        return Err(ReadIssue::RequestFailed);
    }
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| ReadIssue::RequestFailed)?
    {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(ReadIssue::InvalidResponse);
        }
        body.extend_from_slice(&chunk);
    }
    serde_json::from_slice(&body).map_err(|_| ReadIssue::InvalidResponse)
}

#[test]
fn serverspace_accepts_a_zero_day_with_an_extreme_exponent() -> anyhow::Result<()> {
    let history: Consumption = serde_json::from_str(
        r#"{
        "from":"2026-02-01", "to":"2026-02-07", "currency":"USD", "is_final":true,
        "total":12, "days":[
            {"date":"2026-02-01","total":2},
            {"date":"2026-02-02","total":2},
            {"date":"2026-02-03","total":2},
            {"date":"2026-02-04","total":2},
            {"date":"2026-02-05","total":2},
            {"date":"2026-02-06","total":2},
            {"date":"2026-02-07","total":0e2147483648}
        ]
    }"#,
    )?;
    let from = history.from.parse()?;
    let to = history.to.parse()?;
    assert_eq!(
        history.average_daily_cost(from, to, "USD"),
        Some(12.0 / 7.0)
    );

    for invalid in ["1e2147483648", "1e-2147483649", r#""0e2147483648""#, "null"] {
        let raw: &RawValue = serde_json::from_str(invalid)?;
        assert_eq!(consumption_units(raw), None, "{invalid}");
    }
    Ok(())
}

#[cfg(test)]
mod tests;
