use crate::encoding::{DOMAIN_ILLEGAL, FRAGMENT, USERINFO};
use percent_encoding::utf8_percent_encode;
use serde_json::json;
use vpnctl_core::{CoreError, Protocol, ProtocolId, RenderCtx, Result, User};

#[derive(Debug, Default)]
pub struct Naive;

impl Naive {
    pub fn new() -> Self {
        Self
    }
}

pub const NAIVE_PORT: u16 = 443;

fn checked_domain<'a>(ctx: &'a RenderCtx<'_>) -> Result<&'a str> {
    let domain = ctx.require("naive.domain")?;
    if domain.trim().is_empty() || domain.contains(DOMAIN_ILLEGAL) {
        return Err(CoreError::Render(format!(
            "naive.domain contains illegal characters or is empty: {domain:?}"
        )));
    }
    Ok(domain)
}

impl Protocol for Naive {
    fn id(&self) -> ProtocolId {
        ProtocolId("naive".to_string())
    }

    fn listen_ports(&self) -> &'static [(&'static str, u16)] {
        &[("tcp", NAIVE_PORT)]
    }

    fn dpi_risk(&self) -> vpnctl_core::DpiRisk {
        vpnctl_core::DpiRisk::Strong
    }

    fn server_secret_specs(&self) -> Vec<vpnctl_core::ServerSecretSpec> {
        Vec::new()
    }

    fn server_inbound(&self, ctx: &RenderCtx<'_>, users: &[User]) -> Result<serde_json::Value> {
        let domain = checked_domain(ctx)?;
        let acme_email = ctx.or_default("naive.acme_email", "");

        let auth: Vec<_> = users
            .iter()
            .filter_map(|u| {
                u.tuic_password
                    .as_ref()
                    .map(|pw| json!({ "username": u.id.0, "password": pw }))
            })
            .collect();

        Ok(json!({
            "domain": domain,
            "acme_email": acme_email,
            "auth": auth,
        }))
    }

    fn client_config(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<serde_json::Value> {
        let domain = checked_domain(ctx)?;
        let pw = user.tuic_password.as_deref().ok_or_else(|| {
            CoreError::Render(format!(
                "user '{}' has no tuic_password — cannot mint a naive client config",
                user.id.0
            ))
        })?;
        Ok(json!({
            "type": "naive",
            "tag": "naive-out",
            "server": domain,
            "server_port": NAIVE_PORT,
            "username": user.id.0,
            "password": pw,
            // No `utls`: sing-box's naive outbound rejects it ("uTLS is not
            // supported on naive outbound") and the whole config fails to load.
            "tls": {
                "enabled": true,
                "server_name": domain
            }
        }))
    }

    fn share_link(&self, ctx: &RenderCtx<'_>, user: &User) -> Result<String> {
        let domain = checked_domain(ctx)?;
        let raw_pw = user.tuic_password.as_deref().ok_or_else(|| {
            CoreError::Render(format!(
                "user '{}' has no tuic_password — cannot mint a naive link",
                user.id.0
            ))
        })?;
        let user_enc = utf8_percent_encode(&user.id.0, USERINFO);
        let pw = utf8_percent_encode(raw_pw, USERINFO);
        let name = utf8_percent_encode(&user.id.0, FRAGMENT);
        Ok(format!(
            "naive+https://{user_enc}:{pw}@{domain}#{name}",
            user_enc = user_enc,
            pw = pw,
            domain = domain,
            name = name,
        ))
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use vpnctl_core::{Server, ServerId, UserId};

    fn server() -> Server {
        Server {
            id: ServerId("naive-node-1".into()),
            address: "203.0.113.9".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![],
            enabled_protocols: vec![ProtocolId("naive".into())],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn secrets() -> HashMap<String, String> {
        let mut s = HashMap::new();
        s.insert("naive.domain".into(), "cdn.example.com".into());
        s.insert("naive.acme_email".into(), "admin@example.com".into());
        s
    }

    fn user(name: &str, pw: Option<&str>) -> User {
        User {
            id: UserId(name.into()),
            uuid: format!("uuid-{name}"),
            tuic_password: pw.map(str::to_string),
            wireguard_pubkey: None,
            wireguard_private: None,
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    #[test]
    fn share_link_naive_https_form() {
        let s = server();
        let sec = secrets();
        let ctx = RenderCtx::new(&s, &sec);
        let link = Naive::new()
            .share_link(&ctx, &user("alice", Some("pw-a")))
            .unwrap();
        assert_eq!(link, "naive+https://alice:pw-a@cdn.example.com#alice");
    }

    #[test]
    fn client_artefacts_reject_newline_injection_domain() {
        let s = server();
        let mut sec = HashMap::new();
        sec.insert(
            "naive.domain".into(),
            "evil.com\nvless://forged@1.2.3.4:443?x".into(),
        );
        let ctx = RenderCtx::new(&s, &sec);
        let n = Naive::new();
        assert!(
            n.share_link(&ctx, &user("alice", Some("pw"))).is_err(),
            "share_link must reject an injection domain"
        );
        assert!(
            n.client_config(&ctx, &user("alice", Some("pw"))).is_err(),
            "client_config must reject the same domain"
        );
    }
}
