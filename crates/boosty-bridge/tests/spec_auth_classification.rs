use boosty_api::error::{ApiError, AuthError};
use reqwest::StatusCode;
use vpnctl_boosty_bridge::BridgeError;

#[test]
fn auth_failure_classification_matrix() {
    for (error, expected) in [
        (BridgeError::Auth(AuthError::InvalidTokenFormat), true),
        (
            BridgeError::Api(ApiError::Auth(AuthError::HttpStatus {
                status: StatusCode::BAD_REQUEST,
                body: r#"{"error":"invalid_grant"}"#.into(),
            })),
            true,
        ),
        (BridgeError::Api(ApiError::Unauthorized), true),
        (
            BridgeError::Api(ApiError::Auth(AuthError::HttpStatus {
                status: StatusCode::INTERNAL_SERVER_ERROR,
                body: "temporary upstream failure".into(),
            })),
            false,
        ),
        (
            BridgeError::Api(ApiError::Auth(AuthError::ParseError(
                serde_json::Error::io(std::io::Error::other("invalid response")),
            ))),
            false,
        ),
        (
            BridgeError::Api(ApiError::Other("temporary upstream failure".into())),
            false,
        ),
        (BridgeError::Config("missing blog URL".into()), false),
    ] {
        assert_eq!(error.is_auth_failure(), expected, "{error:?}");
    }
}
