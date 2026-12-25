#![allow(clippy::expect_used)]

use std::collections::HashMap;

use serde_json::json;
use vpnctl_core::{DpiRisk, Protocol, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::{VLESS_GRPC_PORT, VlessGrpc};

#[path = "../../../../daemon/tests/fixtures/tls.rs"]
mod tls;

const DOMAIN: &str = "vpn.example.test";
const ALICE_UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";
const BOB_UUID: &str = "a2568ff8-d30c-4513-ab96-781667ea15a2";
// The vpn.example.test pair from the TrustTunnel spec, with its key encoded as PKCS#1.
const RSA_CERTIFICATE: &str = concat!(
    "-----BEGIN CERTIFICATE-----\n",
    "MIIDNDCCAhygAwIBAgIUFhtbcyXcOTNNERPbwh6VTM6UZYowDQYJKoZIhvcNAQEL\n",
    "BQAwGzEZMBcGA1UEAwwQdnBuLmV4YW1wbGUudGVzdDAeFw0yNjExMjcxMjIxNTRa\n",
    "Fw0zNjExMjQxMjIxNTRaMBsxGTAXBgNVBAMMEHZwbi5leGFtcGxlLnRlc3QwggEi\n",
    "MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQCvYF0tWakQ/Ujb4xS6yjj5u4Sl\n",
    "PzRpaeQzqR2mSNDTsVP1l07oKPmBOu10I6Z1UBYfi+hYOIHCnSektJwKoThpxTmF\n",
    "g/I8hHBM+p5P2EqWvpt+bDHT01QmlGhgwpx1pgki0DS27wgt0zIP1PrBEmbFcNEW\n",
    "0JMOtbFNAb24xm4MeNmFUFKa494p2sbzvG6V0zzAhyw6chREcuQWpUR4STPoqv/L\n",
    "pxN5WqvvLGfUf5S5Zu1qW5EDgcBvHR5pk00QcA3Jq6OZ8ErcPOu7gwSxzXOlNf/5\n",
    "3UaH4YXUkkhpfeIdM6SG4XX7344efayzI7117vU9wWkj9wV0ZnvGRQszIBAbAgMB\n",
    "AAGjcDBuMB0GA1UdDgQWBBS8uUK7E5aATScfCIbt52/hbud71DAfBgNVHSMEGDAW\n",
    "gBS8uUK7E5aATScfCIbt52/hbud71DAPBgNVHRMBAf8EBTADAQH/MBsGA1UdEQQU\n",
    "MBKCEHZwbi5leGFtcGxlLnRlc3QwDQYJKoZIhvcNAQELBQADggEBAAd8FxTdKiPw\n",
    "GtKkBvrnhZ2mSo36yR9uIw4TiUi7CTNW6ldthyqeUopijWMdC0SGwBncf3aEoEQc\n",
    "wPRDAZunxX2hymo78Yb6mzCm31VGVOlYSaWc900PJcOH8LgXeWoB5D7hNKmyYusz\n",
    "DpquyDtvj/eDBqopJgW6dK1eFtpHU9Q171aEoVYdBXKNdgXQSaJAleQ1MHVeHLjD\n",
    "gKI5C47Fhsr5/AS/4mVfXaCbpymvsdb0kYoN/79ZN8JU1+A9E8c7q5+VtuR6SODH\n",
    "lJJeHoku6+ubeDMG9ufDrtLuNdbRue+jdVG1SGKy0xEmy5AOBgDKh5R9l9A3ib+7\n",
    "O2VcFwG/l0A=\n",
    "-----END CERTIFICATE-----\n",
);

const RSA_PRIVATE_KEY: &str = concat!(
    "-----BEGIN ",
    "RSA PRIVATE KEY-----\n",
    "MIIEowIBAAKCAQEAr2BdLVmpEP1I2+MUuso4+buEpT80aWnkM6kdpkjQ07FT9ZdO\n",
    "6Cj5gTrtdCOmdVAWH4voWDiBwp0npLScCqE4acU5hYPyPIRwTPqeT9hKlr6bfmwx\n",
    "09NUJpRoYMKcdaYJItA0tu8ILdMyD9T6wRJmxXDRFtCTDrWxTQG9uMZuDHjZhVBS\n",
    "muPeKdrG87xuldM8wIcsOnIURHLkFqVEeEkz6Kr/y6cTeVqr7yxn1H+UuWbtaluR\n",
    "A4HAbx0eaZNNEHANyaujmfBK3Dzru4MEsc1zpTX/+d1Gh+GF1JJIaX3iHTOkhuF1\n",
    "+9+OHn2ssyO9de71PcFpI/cFdGZ7xkULMyAQGwIDAQABAoIBAAcCG1BBjnyq0Vbm\n",
    "bq5r7ezMUHoIB8eCViMjygS+43VzVyXvy3mm2hkO4UgsWD/pdFDe1ukpUXxwYSRk\n",
    "5djdeAVvLEh/Y/rysey73tqwsDnMWSbP0Zx/MIHnBw0Qidg3JrfiEj7sV/2LF/Sx\n",
    "Ag7TiFpD7oOpPfPBUSMlleEXDFBXo9TT8ELqFu0jbiQMIF6HU+Ouv9JPqnGuDOfX\n",
    "Lo8a48t9b0okMjBYWxNQFAq4mUW0dmUo6T/hl6La99zautFyvmWKs1BjtoRbkm0d\n",
    "GDj0UdSg6grXzT8g0VSHXfSIbAvz0lF7THYEV289Lv7wmbFacGoQsXZajwmFFuWo\n",
    "iXQvvKUCgYEA5x3WmqRpn/sYF2Cxumt29MgRRUJYXXpEbCnEfjPiawfsWT84+ZvW\n",
    "RpKQH9y15m/1SZsz8u6Jz9RcrUbQEv6pmlrq0j+/HRlCuYc8YJmaNghzumliz3EQ\n",
    "liGoZTlZjXmzPeenFN0hF69HdRkUf/YTh+PXAIKxykz4V8Sgaq8r1iUCgYEAwkIv\n",
    "eAVUQTRfyqAX3cOLEcf75yiibyd4ajWGjBP1HIAv8XzDeWeiJ5MHNngnk8RZMxk9\n",
    "fMiQgwSclNFgdGNFiLF40zqL4sYIpjjgCJj7RZ5yELECaZ7V+XmT94QO6JwAbUDY\n",
    "l9trrFe0kiXlM6i+3zq8pSWCkNogKIcOo8g92T8CgYEArm9e4ijlb9HcRQi+G62w\n",
    "gt/d6SBCAYueyORdYcNXSOEaCeIl5n8wIuPL08CJqfsmbv+tHdXcPfhSWpXvxeZf\n",
    "rBii0z05yYSfT9g6Qc6tDcsjTbbs1RTJKAcPShcW+Ci6mCaXfK/Jok6w6DiduFbK\n",
    "Nu5IACKkfcPKTLQjP2Im++ECgYANy4FvdoFrN/rterz3JKHFm3wKCFqwpg7pC/AI\n",
    "Foq7gWbmMUP4ZSGgydIjThkRZ0omVM6HA/8vLq6n6s58tWgEswWvimLQsdt/Yl6W\n",
    "fbaqVPwor0lKktsDIl0doKUmY52sJIS9E/nrfTb3gfVq27riQ1uOJsHE45iRCDZD\n",
    "7z5lJQKBgE+p1zSSvzy2Wt3wMfEjD7+MX1UtJWrCq4FePw02xCwJW68SuFzwJXkU\n",
    "nUhgCeJWUPQylhrWd22qu6dty4gi42YWhz7V71gebCB0rv8zzPKZmQ82HYns1rgQ\n",
    "rgxSEGLSNDOlJOHB64V9pFEo0ZUIyRiE5gxyXrToWO6yUm0HYfDY\n",
    "-----END ",
    "RSA PRIVATE KEY-----\n",
);

// The fixture.example.com key from the daemon TLS fixture, encoded as SEC1.
const EC_PRIVATE_KEY: &str = concat!(
    "-----BEGIN ",
    "EC PRIVATE KEY-----\n",
    "MHcCAQEEIKssvOwHwpgmvisaA8MbijG92M0NbnkdSZU2PY54uKU2oAoGCCqGSM49\n",
    "AwEHoUQDQgAEPTwoC6A2E2x78kUL09LRV9bVPsnuRJwtXmGzjzeqP+wFJ5JNBopk\n",
    "ZqhLi+vLbAfxWv6zhiQdrNFPyN88nZoIEw==\n",
    "-----END ",
    "EC PRIVATE KEY-----\n",
);

const LINK: &str = concat!(
    "vless://69fcc06e-70c5-4f78-9dec-38d5636b4115@vpn.example.test:8445?",
    "encryption=none&security=tls&sni=vpn.example.test&type=grpc",
    "&serviceName=vpnctl&alpn=h2#alice",
);

fn server() -> Server {
    Server {
        id: ServerId("spec-server".into()),
        address: "192.0.2.10".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![],
        enabled_protocols: vec![],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn user(id: &str, uuid: &str, disabled: bool) -> User {
    User {
        id: UserId(id.into()),
        uuid: uuid.into(),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled,
    }
}

fn alice() -> User {
    user("alice", ALICE_UUID, false)
}

fn client_settings() -> HashMap<String, String> {
    HashMap::from([("vlessgrpc.domain".into(), DOMAIN.into())])
}

fn server_settings() -> HashMap<String, String> {
    let mut settings = client_settings();
    settings.insert("vlessgrpc.certificate".into(), RSA_CERTIFICATE.into());
    settings.insert("vlessgrpc.key".into(), RSA_PRIVATE_KEY.into());
    settings
}

#[test]
fn metadata_and_default_port() {
    assert_eq!(VlessGrpc.id().0, "vless+grpc");
    assert_eq!(VlessGrpc.dpi_risk(), DpiRisk::Strong);
    assert_eq!(VlessGrpc.listen_ports(), &[("tcp", VLESS_GRPC_PORT)]);
    assert_eq!(
        VlessGrpc.effective_listen_ports(&client_settings()),
        [("tcp", 8445)]
    );
    assert!(VlessGrpc.appears_in_sing_box_sub());
    assert!(VlessGrpc.appears_in_stock_sing_box_sub());
}

#[test]
fn inbound_contains_tls_h2_grpc_and_unique_enabled_users() {
    let server = server();
    let settings = server_settings();
    let ctx = RenderCtx::new(&server, &settings);
    let users = [
        user("disabled", BOB_UUID, true),
        user("malformed", "invalid-uuid", false),
        alice(),
        user("duplicate", &ALICE_UUID.to_ascii_uppercase(), false),
        user("bob", BOB_UUID, false),
    ];

    VlessGrpc
        .validate_server(&ctx)
        .expect("valid VLESS gRPC settings");
    let inbound = VlessGrpc
        .server_inbound(&ctx, &users)
        .expect("VLESS gRPC inbound");
    assert_eq!(
        inbound,
        json!({
            "type": "vless",
            "tag": "vless-grpc-in",
            "listen": "::",
            "listen_port": 8445,
            "users": [
                {"name": "alice", "uuid": ALICE_UUID},
                {"name": "bob", "uuid": BOB_UUID},
            ],
            "tls": {
                "enabled": true,
                "alpn": ["h2"],
                "certificate": RSA_CERTIFICATE.lines().collect::<Vec<_>>(),
                "key": settings["vlessgrpc.key"].lines().collect::<Vec<_>>(),
            },
            "transport": {"type": "grpc", "service_name": "vpnctl"},
        })
    );
    assert!(
        inbound
            .get("tls")
            .and_then(|tls| tls.get("reality"))
            .is_none(),
        "no REALITY in authenticated TLS inbound"
    );
    assert!(
        inbound["users"]
            .as_array()
            .is_some_and(|users| users.iter().all(|user| user.get("flow").is_none())),
        "no Vision flow on VLESS gRPC users"
    );
}

#[test]
fn server_accepts_supported_private_key_formats() {
    let server = server();
    let ec_certificate = tls::pem("CERTIFICATE", tls::TLS_CERTIFICATE_DER);
    let ec_pkcs8_key = tls::pem("PRIVATE KEY", tls::TLS_KEY_DER);
    for (domain, certificate, key) in [
        (DOMAIN, RSA_CERTIFICATE, RSA_PRIVATE_KEY),
        (
            "fixture.example.com",
            ec_certificate.as_str(),
            ec_pkcs8_key.as_str(),
        ),
        (
            "fixture.example.com",
            ec_certificate.as_str(),
            EC_PRIVATE_KEY,
        ),
    ] {
        let settings = HashMap::from([
            ("vlessgrpc.domain".into(), domain.into()),
            ("vlessgrpc.certificate".into(), certificate.into()),
            ("vlessgrpc.key".into(), key.into()),
        ]);
        let ctx = RenderCtx::new(&server, &settings);

        VlessGrpc
            .validate_server(&ctx)
            .expect("supported PEM key format");
        let inbound = VlessGrpc
            .server_inbound(&ctx, &[])
            .expect("VLESS gRPC inbound");
        assert_eq!(
            inbound["tls"]["key"],
            json!(key.lines().collect::<Vec<_>>())
        );
    }
}

#[test]
fn server_rejects_missing_or_malformed_pem() {
    let server = server();
    let malformed_key = RSA_PRIVATE_KEY.replace("END RSA", "END EC");
    for (field, value) in [
        ("vlessgrpc.certificate", None),
        ("vlessgrpc.key", None),
        (
            "vlessgrpc.certificate",
            Some("-----BEGIN CERTIFICATE-----\nZmFrZQ==\n"),
        ),
        ("vlessgrpc.key", Some("ZmFrZS1rZXk=")),
        ("vlessgrpc.key", Some(RSA_CERTIFICATE)),
        ("vlessgrpc.key", Some(malformed_key.as_str())),
    ] {
        let mut settings = server_settings();
        settings.remove(field);
        if let Some(value) = value {
            settings.insert(field.into(), value.into());
        }
        let ctx = RenderCtx::new(&server, &settings);

        assert!(VlessGrpc.validate_server(&ctx).is_err(), "field {field}");
        assert!(
            VlessGrpc.server_inbound(&ctx, &[]).is_err(),
            "field {field}"
        );
    }
}

#[test]
fn server_rejects_valid_pem_with_a_mismatched_key_or_hostname() {
    let server = server();
    let unrelated_key = tls::pem("PRIVATE KEY", tls::TLS_KEY_DER);
    for (field, value, expected_error) in [
        (
            "vlessgrpc.key",
            unrelated_key.as_str(),
            "matching unencrypted private key",
        ),
        (
            "vlessgrpc.domain",
            "other.example.test",
            "certificate must cover the custom TLS hostname",
        ),
    ] {
        let mut settings = server_settings();
        settings.insert(field.into(), value.into());
        let ctx = RenderCtx::new(&server, &settings);

        let validation_error = VlessGrpc.validate_server(&ctx).expect_err(field);
        let render_error = VlessGrpc.server_inbound(&ctx, &[]).expect_err(field);
        for error in [validation_error, render_error] {
            assert!(error.to_string().contains(expected_error), "{error}");
        }
    }
}

#[test]
fn client_config_matches_sing_box_json_bytes_without_server_tls_material() {
    let server = server();
    let settings = server_settings();
    let ctx = RenderCtx::new(&server, &settings);
    let outbound = VlessGrpc
        .client_config(&ctx, &alice())
        .expect("VLESS gRPC outbound");

    assert_eq!(
        serde_json::to_string(&outbound).expect("serialize outbound"),
        concat!(
            r#"{"server":"vpn.example.test","server_port":8445,"tag":"vless-grpc-out","#,
            r#""tls":{"alpn":["h2"],"enabled":true,"server_name":"vpn.example.test"},"#,
            r#""transport":{"service_name":"vpnctl","type":"grpc"},"#,
            r#""type":"vless","uuid":"69fcc06e-70c5-4f78-9dec-38d5636b4115"}"#,
        )
    );
    let encoded = serde_json::to_string(&outbound).expect("serialize outbound");
    for server_only in [
        "certificate",
        "key",
        RSA_CERTIFICATE.lines().nth(1).expect("certificate data"),
        RSA_PRIVATE_KEY.lines().nth(1).expect("private key data"),
    ] {
        assert!(
            !encoded.contains(server_only),
            "server TLS material must not reach the client: {server_only}"
        );
    }
}

#[test]
fn share_link_is_a_standard_vless_uri_with_grpc_transport() {
    let server = server();
    let settings = client_settings();
    let ctx = RenderCtx::new(&server, &settings);
    assert_eq!(
        VlessGrpc.share_link(&ctx, &alice()).expect("share link"),
        LINK
    );
}

#[test]
fn custom_port_and_service_name_reach_every_surface() {
    let server = server();
    let mut settings = server_settings();
    settings.insert("vlessgrpc.listen_port".into(), "9445".into());
    settings.insert("vlessgrpc.service_name".into(), "edge_tunnel-1".into());
    let ctx = RenderCtx::new(&server, &settings);

    VlessGrpc.validate_server(&ctx).expect("valid settings");
    assert_eq!(VlessGrpc.effective_listen_ports(&settings), [("tcp", 9445)]);
    let inbound = VlessGrpc
        .server_inbound(&ctx, &[])
        .expect("VLESS gRPC inbound");
    assert_eq!(inbound["listen_port"], 9445);
    assert_eq!(inbound["transport"]["service_name"], "edge_tunnel-1");
    let outbound = VlessGrpc
        .client_config(&ctx, &alice())
        .expect("VLESS gRPC outbound");
    assert_eq!(outbound["server_port"], 9445);
    assert_eq!(outbound["transport"]["service_name"], "edge_tunnel-1");
    assert_eq!(
        VlessGrpc.share_link(&ctx, &alice()).expect("share link"),
        LINK.replace(":8445?", ":9445?")
            .replace("serviceName=vpnctl", "serviceName=edge_tunnel-1")
    );
}

#[test]
fn rejects_invalid_ports_and_detects_ssh_port_conflicts() {
    let mut server = server();
    let mut settings = server_settings();
    for port in ["0", "65536", "-1", "https"] {
        settings.insert("vlessgrpc.listen_port".into(), port.into());
        let ctx = RenderCtx::new(&server, &settings);
        assert!(VlessGrpc.validate_server(&ctx).is_err(), "port {port:?}");
        assert!(
            VlessGrpc.server_inbound(&ctx, &[]).is_err(),
            "port {port:?}"
        );
        assert!(
            VlessGrpc.client_config(&ctx, &alice()).is_err(),
            "port {port:?}"
        );
        assert!(
            VlessGrpc.share_link(&ctx, &alice()).is_err(),
            "port {port:?}"
        );
    }

    settings.insert("vlessgrpc.listen_port".into(), server.ssh_port.to_string());
    assert!(
        VlessGrpc
            .validate_server(&RenderCtx::new(&server, &settings))
            .is_err()
    );
    settings.remove("vlessgrpc.listen_port");
    server.ssh_port = 8445;
    assert!(
        VlessGrpc
            .validate_server(&RenderCtx::new(&server, &settings))
            .is_err()
    );
}

#[test]
fn rejects_invalid_service_names() {
    let server = server();
    let mut settings = server_settings();
    for service_name in [
        "",
        " ",
        "has space",
        "slash/name",
        "colon:name",
        "&injected=1",
    ] {
        settings.insert("vlessgrpc.service_name".into(), service_name.into());
        let ctx = RenderCtx::new(&server, &settings);
        assert!(
            VlessGrpc.validate_server(&ctx).is_err(),
            "service name {service_name:?}"
        );
        assert!(
            VlessGrpc.server_inbound(&ctx, &[]).is_err(),
            "service name {service_name:?}"
        );
        assert!(
            VlessGrpc.client_config(&ctx, &alice()).is_err(),
            "service name {service_name:?}"
        );
        assert!(
            VlessGrpc.share_link(&ctx, &alice()).is_err(),
            "service name {service_name:?}"
        );
    }
    settings.insert("vlessgrpc.service_name".into(), "x".repeat(65));
    assert!(
        VlessGrpc
            .validate_server(&RenderCtx::new(&server, &settings))
            .is_err()
    );
}

#[test]
fn server_and_clients_require_a_valid_dns_hostname() {
    let server = server();
    for domain in [
        None,
        Some(""),
        Some("192.0.2.10"),
        Some("2001:db8::10"),
        Some("https://vpn.example.test"),
        Some("vpn.example.test:443"),
        Some("-vpn.example.test"),
        Some("vpn-.example.test"),
        Some("vpn_name.example.test"),
        Some("vpn..example.test"),
    ] {
        let mut settings = server_settings();
        settings.remove("vlessgrpc.domain");
        if let Some(domain) = domain {
            settings.insert("vlessgrpc.domain".into(), domain.into());
        }
        let ctx = RenderCtx::new(&server, &settings);
        assert!(
            VlessGrpc.validate_server(&ctx).is_err(),
            "domain {domain:?}"
        );
        assert!(
            VlessGrpc.server_inbound(&ctx, &[]).is_err(),
            "domain {domain:?}"
        );
        assert!(
            VlessGrpc.client_config(&ctx, &alice()).is_err(),
            "domain {domain:?}"
        );
        assert!(
            VlessGrpc.share_link(&ctx, &alice()).is_err(),
            "domain {domain:?}"
        );
    }
}

#[test]
fn disabled_users_and_malformed_uuids_cannot_receive_client_config() {
    let server = server();
    let settings = client_settings();
    let ctx = RenderCtx::new(&server, &settings);
    for user in [
        user("disabled", ALICE_UUID, true),
        user("empty", "", false),
        user("malformed", "invalid-uuid", false),
    ] {
        assert!(
            VlessGrpc.client_config(&ctx, &user).is_err(),
            "user {}",
            user.id.0
        );
        assert!(
            VlessGrpc.share_link(&ctx, &user).is_err(),
            "user {}",
            user.id.0
        );
    }
}
