#![allow(clippy::expect_used)]

use std::collections::HashMap;

use vpnctl_core::{Protocol, RenderCtx, Server, ServerId, User, UserId};
use vpnctl_protocols::VlessGrpc;

const DOMAIN: &str = "vpn.example.test";
const ALICE_UUID: &str = "69fcc06e-70c5-4f78-9dec-38d5636b4115";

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
