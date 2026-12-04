pub mod digest;
pub mod formatting;
pub(crate) mod server_context;
pub mod templates;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests;

pub use digest::render_digest_html;
pub use formatting::{RenderedAlert, esc, is_silent, to_plain, to_telegram_html};
pub use templates::render_alert;

pub(crate) fn is_panel_only(kind: &str) -> bool {
    kind.split(':').next() == Some("user.sub_no_traffic")
}

pub(crate) fn row_subject(kind: &str) -> &str {
    kind.split_once(':').map_or("", |(_, suffix)| suffix)
}

pub(crate) fn row_payload(alert: &vpnctl_inventory::AdminAlert) -> serde_json::Value {
    alert
        .payload_json
        .as_deref()
        .and_then(|payload| serde_json::from_str(payload).ok())
        .unwrap_or(serde_json::Value::Null)
}
