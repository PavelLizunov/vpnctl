use std::net::Ipv4Addr;
use std::time::Duration;

use anyhow::{Context, anyhow, bail, ensure};
use reqwest::header::{AUTHORIZATION, HeaderMap, HeaderValue};
use reqwest::{Client, Method, StatusCode};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

const BASE: &str = "https://platform.serverscamp.com/api/v1";
const MAX_BODY: usize = 4 * 1024 * 1024;

pub(super) struct Api {
    http: Client,
    base: String,
    credential_id: String,
}

#[derive(Deserialize)]
pub(super) struct Vps {
    #[serde(rename = "vps_uuid")]
    pub(super) id: String,
    pub(super) name: String,
    pub(super) plan_id: String,
    pub(super) image: String,
    pub(super) status: String,
    pub(super) ipv4: Option<Ipv4Addr>,
}

pub(super) struct Quote {
    pub(super) monthly_eur: f64,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum CreateError {
    Quota,
    Stock,
    Funds,
    Ambiguous,
    Rejected,
}

impl std::fmt::Display for CreateError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Quota => "ServersCamp reports that the account has no available VPS slot.",
            Self::Stock => "ServersCamp reports that the VPS plan is out of stock.",
            Self::Funds => "ServersCamp requires enough balance for a full month of the plan.",
            Self::Ambiguous => {
                "ServersCamp did not confirm the result. Resume to reconcile the same order."
            }
            Self::Rejected => "ServersCamp rejected the order. Check the API access and plan.",
        })
    }
}

impl std::error::Error for CreateError {}

#[derive(Deserialize)]
#[serde(untagged)]
enum List<T> {
    Wrapped { items: Vec<T> },
    Array(Vec<T>),
}

impl<T> List<T> {
    fn into_vec(self) -> Vec<T> {
        match self {
            Self::Wrapped { items } | Self::Array(items) => items,
        }
    }
}

#[derive(Deserialize)]
struct SshKey {
    id: u64,
    #[serde(alias = "key", default)]
    public_key: String,
}

fn parse<T: DeserializeOwned>(body: &[u8]) -> anyhow::Result<T> {
    serde_json::from_slice(body)
        .map_err(|_| anyhow!("ServersCamp returned an unexpected response."))
}

fn detail_path(id: &str) -> anyhow::Result<String> {
    ensure!(
        vpnctl_crypto::is_valid_uuid(id),
        "ServersCamp VPS identifier is invalid."
    );
    Ok(format!("/vps/{id}"))
}

fn classify(status: StatusCode, body: &[u8]) -> CreateError {
    if status == StatusCode::PAYMENT_REQUIRED {
        return CreateError::Funds;
    }
    if matches!(status, StatusCode::FORBIDDEN | StatusCode::CONFLICT) {
        let reason = String::from_utf8_lossy(body).to_ascii_lowercase();
        return if [
            "vps_limit_reached",
            "vps_quota_exceeded",
            "vps limit reached",
            "vps limit of the account is reached",
            "vps quota exceeded",
        ]
        .into_iter()
        .any(|message| reason.contains(message))
        {
            CreateError::Quota
        } else if status == StatusCode::FORBIDDEN {
            CreateError::Rejected
        } else if reason.contains("stock") || reason.contains("capacity") {
            CreateError::Stock
        } else {
            CreateError::Ambiguous
        };
    }
    if status.is_server_error()
        || matches!(
            status,
            StatusCode::TOO_MANY_REQUESTS | StatusCode::REQUEST_TIMEOUT
        )
    {
        CreateError::Ambiguous
    } else {
        CreateError::Rejected
    }
}

impl Api {
    pub(super) fn new(token: &str) -> anyhow::Result<Self> {
        ensure!(
            token.starts_with("sc_"),
            "ServersCamp API token is invalid."
        );
        let mut auth = HeaderValue::from_str(&format!("Bearer {token}"))
            .map_err(|_| anyhow!("ServersCamp API token is invalid."))?;
        auth.set_sensitive(true);
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, auth);
        headers.insert(
            reqwest::header::ACCEPT,
            HeaderValue::from_static("application/json"),
        );
        Ok(Self {
            http: Client::builder()
                .https_only(true)
                .no_proxy()
                .redirect(reqwest::redirect::Policy::none())
                .timeout(Duration::from_secs(12))
                .default_headers(headers)
                .build()
                .map_err(|_| anyhow!("The ServersCamp HTTPS client could not be initialized."))?,
            base: BASE.into(),
            credential_id: super::stage::digest(token),
        })
    }

    pub(super) fn credential_id(&self) -> &str {
        &self.credential_id
    }

    #[cfg(test)]
    pub(super) fn fixture(address: std::net::SocketAddr) -> anyhow::Result<Self> {
        Ok(Self {
            http: Client::builder()
                .no_proxy()
                .timeout(Duration::from_secs(3))
                .build()?,
            base: format!("http://{address}"),
            credential_id: "fixture-credential".into(),
        })
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        idempotency_key: Option<&str>,
    ) -> anyhow::Result<(StatusCode, Vec<u8>)> {
        let mut request = self.http.request(method, format!("{}{path}", self.base));
        if let Some(body) = body {
            request = request
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(serde_json::to_vec(&body)?);
        }
        if let Some(key) = idempotency_key {
            request = request.header("Idempotency-Key", key);
        }
        let mut response = request
            .send()
            .await
            .map_err(|_| anyhow!("ServersCamp API connection failed."))?;
        let status = response.status();
        let mut data = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| anyhow!("ServersCamp API response was interrupted."))?
        {
            ensure!(
                data.len() + chunk.len() <= MAX_BODY,
                "ServersCamp API response exceeded its limit."
            );
            data.extend_from_slice(&chunk);
        }
        Ok((status, data))
    }

    async fn read<T: DeserializeOwned>(&self, path: &str) -> anyhow::Result<T> {
        let (status, data) = self.send(Method::GET, path, None, None).await?;
        ensure!(
            status.is_success(),
            "ServersCamp API read returned HTTP {}.",
            status.as_u16()
        );
        parse(&data)
    }

    pub(super) async fn list(&self) -> anyhow::Result<Vec<Vps>> {
        Ok(self.read::<List<Vps>>("/vps").await?.into_vec())
    }

    pub(super) async fn get(&self, id: &str) -> anyhow::Result<Option<Vps>> {
        let (status, data) = self
            .send(Method::GET, &detail_path(id)?, None, None)
            .await?;
        if status == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        ensure!(
            status.is_success(),
            "ServersCamp VPS lookup returned HTTP {}.",
            status.as_u16()
        );
        Ok(Some(parse(&data)?))
    }

    pub(super) async fn preflight(&self, plan: &str, image: &str) -> anyhow::Result<Quote> {
        #[derive(Deserialize)]
        struct Plan {
            id: String,
            price_monthly: f64,
        }
        #[derive(Deserialize)]
        struct Image {
            id: String,
        }
        #[derive(Deserialize)]
        struct Summary {
            paid_balance_eur: f64,
        }
        let (plans, images, stock, summary) = tokio::try_join!(
            self.read::<List<Plan>>("/vps/plans"),
            self.read::<List<Image>>("/vps/images"),
            self.read::<Value>("/vps/stock"),
            self.read::<Summary>("/vps/summary"),
        )?;
        let monthly_eur = plans
            .into_vec()
            .into_iter()
            .find(|item| item.id == plan)
            .map(|item| item.price_monthly)
            .filter(|price| price.is_finite() && *price > 0.0)
            .context("The existing ServersCamp VPS plan could not be quoted.")?;
        ensure!(
            images.into_vec().iter().any(|entry| entry.id == image),
            "The existing VPS image is unavailable."
        );
        ensure!(
            matches!(stock["items"][plan].as_str(), Some("in" | "low")),
            "The VPS plan is out of stock."
        );
        ensure!(
            summary.paid_balance_eur.is_finite() && summary.paid_balance_eur >= monthly_eur,
            "{0}",
            CreateError::Funds
        );
        Ok(Quote { monthly_eur })
    }

    pub(super) async fn ssh_key(&self, public_key: &str) -> anyhow::Result<u64> {
        let parts = |value: &str| {
            value
                .split_ascii_whitespace()
                .take(2)
                .collect::<Vec<_>>()
                .join(" ")
        };
        let normalized = parts(public_key);
        ensure!(
            normalized.starts_with("ssh-ed25519 "),
            "The deploy public key is not Ed25519."
        );
        let keys = self.read::<List<SshKey>>("/ssh-keys").await?.into_vec();
        if let Some(key) = keys.iter().find(|key| parts(&key.public_key) == normalized) {
            return Ok(key.id);
        }
        let (status, data) = self
            .send(
                Method::POST,
                "/ssh-keys",
                Some(json!({
                    "name": "vpnctl-deploy",
                    "public_key": normalized,
                })),
                None,
            )
            .await?;
        if status.is_success() {
            let key: SshKey = parse(&data)?;
            return Ok(key.id);
        }
        let keys = self.read::<List<SshKey>>("/ssh-keys").await?.into_vec();
        keys.into_iter()
            .find(|key| parts(&key.public_key) == normalized)
            .map(|key| key.id)
            .with_context(|| {
                format!(
                    "ServersCamp could not register the controller deploy key (HTTP {}).",
                    status.as_u16()
                )
            })
    }

    pub(super) async fn create(
        &self,
        name: &str,
        plan: &str,
        image: &str,
        ssh_key: u64,
        key: &str,
    ) -> Result<String, CreateError> {
        let (status, data) = self
            .send(
                Method::POST,
                "/vps",
                Some(json!({
                    "name": name, "plan_id": plan, "image": image, "backups": false,
                    "ssh_key_ids": [ssh_key],
                })),
                Some(key),
            )
            .await
            .map_err(|_| CreateError::Ambiguous)?;
        if !status.is_success() {
            return Err(classify(status, &data));
        }
        #[derive(Deserialize)]
        struct Ordered {
            vps_uuid: String,
        }
        parse::<Ordered>(&data)
            .ok()
            .map(|order| order.vps_uuid)
            .filter(|id| vpnctl_crypto::is_valid_uuid(id))
            .ok_or(CreateError::Ambiguous)
    }

    pub(super) async fn delete(&self, id: &str) -> anyhow::Result<()> {
        let (status, _) = self
            .send(Method::DELETE, &detail_path(id)?, None, None)
            .await?;
        if status == StatusCode::CONFLICT {
            bail!("ServersCamp reports that the VPS is busy. Resume once the provider finishes.");
        }
        ensure!(
            status.is_success() || status == StatusCode::NOT_FOUND,
            "ServersCamp VPS deletion returned HTTP {}.",
            status.as_u16()
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_conflicts_distinguish_stock_from_slot_quota_and_ambiguity() {
        assert_eq!(
            classify(StatusCode::CONFLICT, b"VPS limit reached"),
            CreateError::Quota
        );
        assert_eq!(
            classify(StatusCode::CONFLICT, b"out of stock"),
            CreateError::Stock
        );
        assert_eq!(classify(StatusCode::CONFLICT, b""), CreateError::Ambiguous);
        assert_eq!(
            classify(
                StatusCode::FORBIDDEN,
                br#"{"message":"Rate limit exceeded"}"#
            ),
            CreateError::Rejected
        );
        assert_eq!(
            classify(StatusCode::CONFLICT, b"IP address quota exceeded"),
            CreateError::Ambiguous
        );
        assert_eq!(
            classify(StatusCode::FORBIDDEN, b"Forbidden"),
            CreateError::Rejected
        );
        assert_eq!(
            classify(StatusCode::PAYMENT_REQUIRED, b""),
            CreateError::Funds
        );
        assert!(detail_path("../../vps").is_err());
    }
}
