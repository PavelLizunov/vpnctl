pub use vpnctl_inventory::boosty_report::{
    BoostyIncomeSummary, NewSubscriberInfo, SubscriberSnapshot, SyncReport,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApplyMode {
    DryRun,
    EnableOnly,
    Full,
}

#[derive(Debug, thiserror::Error)]
pub enum BridgeError {
    #[error("Boosty API error: {0}")]
    Api(#[from] boosty_api::error::ApiError),
    #[error("Boosty auth error: {0}")]
    Auth(#[from] boosty_api::error::AuthError),
    #[error("inventory error: {0}")]
    Inventory(#[from] vpnctl_inventory::SqliteInventoryError),
    #[error("credential generation failed: {0}")]
    Crypto(#[from] std::io::Error),
    #[error("bridge misconfigured: {0}")]
    Config(String),
}

impl BridgeError {
    pub fn is_auth_failure(&self) -> bool {
        use boosty_api::error::{ApiError, AuthError};
        use reqwest::StatusCode;

        let terminal_auth = |err: &AuthError| match err {
            AuthError::HttpRequest(_) | AuthError::ParseError(_) => false,
            AuthError::HttpStatus { status, .. } => {
                status.is_client_error()
                    && !matches!(
                        *status,
                        StatusCode::REQUEST_TIMEOUT | StatusCode::TOO_MANY_REQUESTS
                    )
            }
            _ => true,
        };

        match self {
            Self::Auth(err) | Self::Api(ApiError::Auth(err)) => terminal_auth(err),
            Self::Api(ApiError::Unauthorized) => true,
            Self::Api(ApiError::HttpStatus { status, .. }) => {
                matches!(*status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN)
            }
            _ => false,
        }
    }
}

pub fn sync_failure_summary(err: &BridgeError) -> String {
    use boosty_api::error::ApiError;

    // API and auth errors can include response bodies, URLs or tokens.
    // Configuration errors can also wrap a transport error.
    const PAGE: &str = "/admin/boosty?view=sync";
    match err {
        BridgeError::Api(ApiError::HttpStatus { status, .. })
            if *status == reqwest::StatusCode::FORBIDDEN =>
        {
            format!(
                "Boosty denied access to subscribers. On {PAGE}, check the blog and reconnect using its owner's Boosty account."
            )
        }
        _ if err.is_auth_failure() => format!(
            "Boosty session needs reconnecting. Open {PAGE} and use the Connect Boosty button."
        ),
        BridgeError::Api(_) | BridgeError::Auth(_) => format!(
            "Boosty sync failed (network/API, usually transient). Retry with Sync now on {PAGE}."
        ),
        BridgeError::Config(reason) if reason == "blog_url not set" => format!(
            "Boosty sync failed (non-transient configuration error, blog_url not set). Set the blog on {PAGE}."
        ),
        BridgeError::Config(_) => {
            format!("Boosty sync could not finish. Check the sync settings and retry on {PAGE}.")
        }
        BridgeError::Inventory(_) => {
            format!("Boosty sync could not access the inventory. Retry on {PAGE}.")
        }
        BridgeError::Crypto(_) => {
            format!("Boosty sync could not create VPN credentials. Retry on {PAGE}.")
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn failure_summaries_never_echo_provider_or_transport_details() {
        use boosty_api::error::{ApiError, AuthError};
        use reqwest::StatusCode;

        const PRIVATE: &str = "https://fixture.invalid/private?code=PROVIDER_SENTINEL";
        let auth_error = |status| AuthError::HttpStatus {
            status,
            body: PRIVATE.into(),
        };
        let api_error = |status| ApiError::HttpStatus {
            status,
            endpoint: PRIVATE.into(),
        };
        for error in [
            BridgeError::Auth(auth_error(StatusCode::BAD_REQUEST)),
            BridgeError::Auth(auth_error(StatusCode::SERVICE_UNAVAILABLE)),
            BridgeError::Api(ApiError::Auth(auth_error(StatusCode::UNAUTHORIZED))),
            BridgeError::Api(api_error(StatusCode::FORBIDDEN)),
            BridgeError::Api(api_error(StatusCode::BAD_GATEWAY)),
            BridgeError::Api(ApiError::JsonParseDetailed {
                error: PRIVATE.into(),
            }),
            BridgeError::Api(ApiError::Other(PRIVATE.into())),
            BridgeError::Config(PRIVATE.into()),
            BridgeError::Config(format!("blog_url not set {PRIVATE}")),
            BridgeError::Inventory(vpnctl_inventory::SqliteInventoryError::Invalid(
                PRIVATE.into(),
            )),
            BridgeError::Crypto(std::io::Error::other(PRIVATE)),
        ] {
            let summary = sync_failure_summary(&error);
            assert!(summary.contains("/admin/boosty?view=sync"));
            assert!(!summary.contains("PROVIDER_SENTINEL"));
            assert!(!summary.contains("fixture.invalid"));
        }
        let transient = BridgeError::Api(api_error(StatusCode::BAD_GATEWAY));
        assert!(sync_failure_summary(&transient).contains("usually transient"));
    }
}
