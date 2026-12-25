use async_trait::async_trait;
use serde::Deserialize;
use vpnctl_core::SshTransport;

#[derive(Debug, Clone, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Connection {
    pub id: String,
    pub upload: u64,
    pub download: u64,
    pub start: String,
    pub metadata: ConnectionMeta,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionMeta {
    pub network: String,
    #[serde(default, rename = "destinationIP")]
    pub destination_ip: String,
    #[serde(default)]
    pub destination_port: String,
    #[serde(default, rename = "sourceIP")]
    pub source_ip: String,
    #[serde(default)]
    pub source_port: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub user: Option<String>,
}

#[derive(Debug, Clone, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct Snapshot {
    #[serde(default)]
    pub download_total: u64,
    #[serde(default)]
    pub upload_total: u64,
    // Deliberately NOT defaulted: a response without a `connections` array is a
    // collection error, not a measured zero. Only an explicit empty array is a
    // measurement of zero flows.
    pub connections: Vec<Connection>,
}

#[derive(Debug, thiserror::Error)]
pub enum ClashApiError {
    #[error("ssh transport: {0}")]
    Transport(String),
    #[error("parse: {0}")]
    Parse(String),
}

pub const POLL_CONNECTIONS_CMD: &str = concat!(
    "curl -fsS --max-time 5 ",
    "http://127.0.0.1:9090/connections",
);

/// Parse one Clash `/connections` response body.
///
/// Empty or whitespace-only stdout, non-JSON output, a JSON document that is
/// not an object, or an object without a `connections` array are all collection
/// errors. `{"connections": []}` is a valid measurement of zero flows.
fn parse_snapshot(raw: &str) -> Result<Snapshot, ClashApiError> {
    if !raw.trim_start().starts_with('{') {
        return Err(ClashApiError::Parse("expected a Clash JSON object".into()));
    }
    serde_json::from_str(raw).map_err(|error| ClashApiError::Parse(error.to_string()))
}

#[allow(clippy::double_must_use)]
#[async_trait]
pub trait ClashClient: Send + Sync {
    async fn snapshot(&self) -> Result<Snapshot, ClashApiError>;
}

#[derive(Debug)]
pub struct SshClashClient<'a> {
    ssh: &'a dyn SshTransport,
}

impl<'a> SshClashClient<'a> {
    pub fn new(ssh: &'a dyn SshTransport) -> Self {
        Self { ssh }
    }
}

#[async_trait]
impl ClashClient for SshClashClient<'_> {
    async fn snapshot(&self) -> Result<Snapshot, ClashApiError> {
        let raw = self
            .ssh
            .exec(POLL_CONNECTIONS_CMD)
            .await
            .map_err(|e| ClashApiError::Transport(e.to_string()))?;
        parse_snapshot(&raw)
    }
}
