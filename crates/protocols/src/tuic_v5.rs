use serde_json::json;
use vpnctl_core::{CoreError, Protocol, ProtocolId, RenderCtx, Result, User};

#[derive(Debug, Default)]
pub struct TuicV5;

impl TuicV5 {
    pub fn new() -> Self {
        Self
    }
}

impl Protocol for TuicV5 {
    fn id(&self) -> ProtocolId {
        ProtocolId("tuic-v5".to_string())
    }

    fn listen_ports(&self) -> &'static [(&'static str, u16)] {
        &[("udp", 8443)]
    }

    fn server_inbound(&self, ctx: &RenderCtx<'_>, users: &[User]) -> Result<serde_json::Value> {
        let cert_path = ctx.or_default("tuic.cert_path", "/etc/sing-box/cert.pem");
        let key_path = ctx.or_default("tuic.key_path", "/etc/sing-box/key.pem");

        let users_json: Vec<_> = users
            .iter()
            .filter_map(|u| {
                u.tuic_password
                    .as_ref()
                    .map(|pw| json!({ "uuid": u.uuid, "name": u.id.0, "password": pw }))
            })
            .collect();

        Ok(json!({
            "type": "tuic",
            "tag": "tuic-in",
            "listen": "::",
            "listen_port": 8443,
            "congestion_control": "bbr",
            "users": users_json,
            "tls": {
                "enabled": true,
                "alpn": ["h3"],
                "certificate_path": cert_path,
                "key_path": key_path,
            }
        }))
    }

    fn client_config(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<serde_json::Value> {
        let pw = user.tuic_password.as_deref().ok_or_else(|| {
            CoreError::Render(format!(
                "user '{}' has no tuic_password — cannot mint a TUIC client config",
                user.id.0
            ))
        })?;
        Ok(json!({
            "type": "tuic",
            "tag": "tuic-out",
            "server": ctx.server.address,
            "server_port": 8443,
            "uuid": user.uuid,
            "password": pw,
            "congestion_control": "bbr",
            "udp_relay_mode": "native",
            "tls": crate::tls::quic_client_tls(ctx)
        }))
    }

    fn share_link(&self, _ctx: &RenderCtx<'_>, _user: &User) -> Result<String> {
        Err(CoreError::ShareLinkUnavailable(
            "use the pinned TUIC sing-box or Mihomo subscription".into(),
        ))
    }
}
