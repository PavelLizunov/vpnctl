use axum::Router;
use axum::body::Body;
use axum::http::{Request, header};
use axum::response::Response;
use tower::ServiceExt;

use vpnctl_core::{KernelId, ProtocolId, Registry, Server, ServerId, User, UserId};
use vpnctl_inventory::SqliteInventory;
use vpnctl_kernels::SingBox;
use vpnctl_protocols::VlessReality;

pub(crate) fn reality_registry() -> Registry {
    let mut reg = Registry::new();
    reg.register_kernel(Box::new(SingBox::new())).unwrap();
    reg.register_protocol(Box::new(VlessReality::new()))
        .unwrap();
    reg
}

pub(crate) fn server(id: &str, address: &str, kernels: &[&str], protocols: &[&str]) -> Server {
    Server {
        id: ServerId(id.into()),
        address: address.into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: kernels.iter().map(|&name| KernelId(name.into())).collect(),
        enabled_protocols: protocols
            .iter()
            .map(|&name| ProtocolId(name.into()))
            .collect(),
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

pub(crate) fn user(id: &str, uuid: &str, tuic_password: Option<&str>) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: tuic_password.map(str::to_owned),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

pub(crate) async fn subscription_token(inv: &SqliteInventory, id: &UserId) -> String {
    inv.get_user(id).await.unwrap().unwrap().sub_token.unwrap()
}

pub(crate) async fn get_response(app: Router, uri: &str, user_agent: Option<&str>) -> Response {
    let mut request = Request::builder().uri(uri);
    if let Some(ua) = user_agent {
        request = request.header(header::USER_AGENT, ua);
    }
    app.oneshot(request.body(Body::empty()).unwrap())
        .await
        .unwrap()
}
