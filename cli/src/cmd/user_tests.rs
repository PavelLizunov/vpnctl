#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;

fn user_with_secrets() -> User {
    User {
        id: UserId("alice".into()),
        uuid: "uuid-alice".into(),
        tuic_password: Some("supersecret-tuic".into()),
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: Some("bearer-sub-token".into()),
        vpn_router_device_id: Some("0123456789abcdef0123456789abcdef".into()),
        disabled: false,
    }
}

#[test]
fn user_show_json_omits_secrets_by_default() {
    let v = user_show_json(&user_with_secrets(), false).unwrap();
    assert!(
        v.get("tuic_password").is_none(),
        "default JSON must not carry tuic_password"
    );
    assert!(
        v.get("sub_token").is_none(),
        "default JSON must not carry the sub_token bearer credential"
    );
    assert!(
        v.get("vpn_router_device_id").is_none(),
        "default JSON must not carry vpn_router_device_id"
    );
    assert_eq!(v.get("uuid").and_then(|x| x.as_str()), Some("uuid-alice"));
}
