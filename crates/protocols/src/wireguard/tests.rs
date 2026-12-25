#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::HashMap;
use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};

use super::amnezia::{amnezia_share_link, awg_share_link, qcompress_zlib};

use super::protocol::WireGuard;

fn fake_user() -> User {
    User {
        id: UserId("alex".into()),
        uuid: "11111111-1111-1111-1111-111111111111".into(),
        tuic_password: None,
        wireguard_pubkey: Some("qXFvJL5KLmM3Of9hVo5GmJ4n0LB9rWYfV4ZE1XGZJks=".into()),
        wireguard_private: Some("0000000000000000000000000000000000000000000=".into()),
        sub_token: Some("st".into()),
        vpn_router_device_id: None,
        disabled: false,
    }
}

fn fake_server() -> Server {
    Server {
        id: ServerId("vps1".into()),
        address: "198.51.100.42".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("wireguard".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn fake_secrets() -> HashMap<String, String> {
    let mut m = HashMap::new();
    m.insert(
        "wireguard.server_public_key".into(),
        "Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=".into(),
    );
    m
}

fn fake_secrets_awg() -> HashMap<String, String> {
    let mut m = fake_secrets();
    for (k, v) in [
        ("jc", "7"),
        ("jmin", "60"),
        ("jmax", "140"),
        ("s1", "30"),
        ("s2", "90"),
        ("h1", "1111111111"),
        ("h2", "2022222222"),
        ("h3", "333333333"),
        ("h4", "444444444"),
    ] {
        m.insert(format!("amneziawg.{k}"), v.into());
    }
    m
}

fn assert_amnezia_export_byte_equal(
    server: &Server,
    secrets: &HashMap<String, String>,
    expected_params: &serde_json::Value,
    expected_ini_params: &str,
) {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let expected_conf = format!(
        concat!(
            "# vpnctl-rendered AmneziaWG client config.\n",
            "# Private key was server-generated for alex — import this file as-is.\n\n",
            "[Interface]\nPrivateKey = 0000000000000000000000000000000000000000000=\n",
            "Address = 10.66.0.2/32\nDNS = 1.1.1.1\n{}\n",
            "[Peer]\nPublicKey = Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=\n",
            "Endpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
        ),
        expected_ini_params
    );
    let mut expected_last_config = serde_json::json!({
        "config": expected_conf,
        "hostName": "198.51.100.42",
        "port": 51820,
        "client_ip": "10.66.0.2",
        "client_priv_key": "0000000000000000000000000000000000000000000=",
        "client_pub_key": "qXFvJL5KLmM3Of9hVo5GmJ4n0LB9rWYfV4ZE1XGZJks=",
        "server_pub_key": "Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=",
        "allowed_ips": ["0.0.0.0/0", "::/0"],
        "persistent_keep_alive": "25",
    });
    expected_last_config
        .as_object_mut()
        .unwrap()
        .extend(expected_params.as_object().unwrap().clone());
    let expected_payload = serde_json::json!({
        "containers": [{
            "container": "amnezia-wireguard",
            "wireguard": {
                "port": "51820",
                "transport_proto": "udp",
                "subnet_address": "10.66.0.0",
                "last_config": serde_json::to_string(&expected_last_config).unwrap(),
            },
        }],
        "defaultContainer": "amnezia-wireguard",
        "description": "alex",
        "dns1": "1.1.1.1",
        "dns2": "1.0.0.1",
        "hostName": "198.51.100.42",
    });
    let expected_bytes = serde_json::to_vec(&expected_payload).unwrap();
    let expected_link = format!(
        "vpn://{}",
        URL_SAFE_NO_PAD.encode(qcompress_zlib(&expected_bytes).unwrap())
    );
    let ctx = RenderCtx::new(server, secrets);
    assert_eq!(
        amnezia_share_link(&ctx, &fake_user()).unwrap().as_bytes(),
        expected_link.as_bytes()
    );
}

#[test]
fn amnezia_plain_wireguard_export_byte_equal() {
    assert_amnezia_export_byte_equal(&fake_server(), &fake_secrets(), &serde_json::json!({}), "");
}

#[test]
fn amnezia_awg_export_byte_equal_with_complete_params() {
    assert_amnezia_export_byte_equal(
        &fake_server(),
        &fake_secrets_awg(),
        &serde_json::json!({
            "Jc": "7", "Jmin": "60", "Jmax": "140", "S1": "30", "S2": "90",
            "H1": "1111111111", "H2": "2022222222", "H3": "333333333", "H4": "444444444",
            "isObfuscationEnabled": true,
        }),
        concat!(
            "Jc = 7\nJmin = 60\nJmax = 140\nS1 = 30\nS2 = 90\n",
            "H1 = 1111111111\nH2 = 2022222222\nH3 = 333333333\nH4 = 444444444\n"
        ),
    );
}

#[test]
fn complete_awg_client_outputs_stay_byte_equal() {
    let server = fake_server();
    let secrets = fake_secrets_awg();
    let ctx = RenderCtx::new(&server, &secrets);
    let user = fake_user();
    let expected_link = concat!(
        "awg://Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=@198.51.100.42:51820?",
        "private_key=0000000000000000000000000000000000000000000=",
        "&address=10.66.0.2/32&keepalive=25&jc=7&jmin=60&jmax=140",
        "&s1=30&s2=90&s3=0&s4=0&h1=1111111111&h2=2022222222&h3=333333333&h4=444444444#alex"
    );
    assert_eq!(
        awg_share_link(&ctx, &user).unwrap().as_bytes(),
        expected_link.as_bytes()
    );
    let expected_conf = concat!(
        "# vpnctl-rendered AmneziaWG client config.\n",
        "# Private key was server-generated for alex — import this file as-is.\n\n",
        "[Interface]\nPrivateKey = 0000000000000000000000000000000000000000000=\n",
        "Address = 10.66.0.2/32\nDNS = 1.1.1.1\n",
        "Jc = 7\nJmin = 60\nJmax = 140\nS1 = 30\nS2 = 90\n",
        "H1 = 1111111111\nH2 = 2022222222\nH3 = 333333333\nH4 = 444444444\n\n",
        "[Peer]\nPublicKey = Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=\n",
        "Endpoint = 198.51.100.42:51820\nAllowedIPs = 0.0.0.0/0, ::/0\nPersistentKeepalive = 25\n"
    );
    assert_eq!(
        super::render::render_client_conf(&ctx, &user)
            .unwrap()
            .as_bytes(),
        expected_conf.as_bytes()
    );
    let expected_json = serde_json::json!({
        "type": "wireguard",
        "interface": {
            "private_key": "0000000000000000000000000000000000000000000=",
            "address_cidr": "10.66.0.2/32", "dns": ["1.1.1.1"],
            "amneziawg": {
                "jc": "7", "jmin": "60", "jmax": "140", "s1": "30", "s2": "90",
                "h1": "1111111111", "h2": "2022222222", "h3": "333333333", "h4": "444444444"
            }
        },
        "peer": {
            "public_key": "Qhh7nQwL+0fH3iZ8VAEcvVNlEMU8r9SiH3LzAh6Kj3o=",
            "endpoint": "198.51.100.42:51820", "allowed_ips": "0.0.0.0/0,::/0",
            "persistent_keepalive": 25
        }
    });
    assert_eq!(
        serde_json::to_vec(&WireGuard::new().client_config(&ctx, &user).unwrap()).unwrap(),
        serde_json::to_vec(&expected_json).unwrap()
    );
}

fn peer_artifact_bytes(ctx: &RenderCtx<'_>, user: &User) -> Vec<Vec<u8>> {
    let protocol = WireGuard::new();
    vec![
        super::render::render_client_conf(ctx, user)
            .unwrap()
            .into_bytes(),
        serde_json::to_vec(&protocol.client_config(ctx, user).unwrap()).unwrap(),
        protocol.share_link(ctx, user).unwrap().into_bytes(),
        amnezia_share_link(ctx, user).unwrap().into_bytes(),
        awg_share_link(ctx, user).unwrap().into_bytes(),
    ]
}

#[test]
fn persisted_addresses_preserve_wg_and_awg_artifact_bytes_after_peer_changes() {
    for legacy_awg in [false, true] {
        let mut server = fake_server();
        let mut secrets = fake_secrets();
        secrets.insert(
            "wireguard.server_private_key".into(),
            "test-server-private".into(),
        );
        if legacy_awg {
            server.kernels = vec![KernelId("amneziawg".into())];
        } else {
            // Parameterized WG delivery also supports the awg:// export.
            secrets.insert("amneziawg.jc".into(), "7".into());
        }
        let peers: Vec<User> = ["alice", "bob", "clara"]
            .iter()
            .map(|id| {
                let mut user = fake_user();
                user.id = UserId((*id).into());
                user
            })
            .collect();
        let octets: HashMap<_, _> = peers
            .iter()
            .enumerate()
            .map(|(index, user)| (user.id.clone(), 2 + u16::try_from(index).unwrap()))
            .collect();
        let legacy = RenderCtx::with_peers(&server, &secrets, &peers);
        let persisted =
            RenderCtx::with_peers(&server, &secrets, &peers).with_wg_octets(octets.clone());
        let protocol = WireGuard::new();
        assert_eq!(
            serde_json::to_vec(&protocol.server_inbound(&legacy, &peers).unwrap()).unwrap(),
            serde_json::to_vec(&protocol.server_inbound(&persisted, &peers).unwrap()).unwrap(),
            "unchanged server envelope must remain byte-identical"
        );
        for user in &peers {
            assert_eq!(
                peer_artifact_bytes(&legacy, user),
                peer_artifact_bytes(&persisted, user)
            );
        }
        // A new earlier-sorted peer must not change saved profiles. Missing
        // key material on another peer must not consume a different slot.
        let mut added = fake_user();
        added.id = UserId("aaron".into());
        added.wireguard_pubkey = None;
        let expanded = [added, peers[0].clone(), peers[1].clone(), peers[2].clone()];
        let added_ctx =
            RenderCtx::with_peers(&server, &secrets, &expanded).with_wg_octets(octets.clone());
        for user in &peers {
            assert_eq!(
                peer_artifact_bytes(&legacy, user),
                peer_artifact_bytes(&added_ctx, user)
            );
        }
        let changed = [peers[1].clone(), peers[2].clone()];
        let current = RenderCtx::with_peers(&server, &secrets, &changed).with_wg_octets(octets);
        for user in &peers[1..] {
            assert_eq!(
                peer_artifact_bytes(&legacy, user),
                peer_artifact_bytes(&current, user)
            );
        }
        let inbound = protocol.server_inbound(&current, &changed).unwrap();
        assert_eq!(inbound["peers"][0]["allowed_ips"], "10.66.0.3/32");
        assert_eq!(inbound["peers"][1]["allowed_ips"], "10.66.0.4/32");
        assert_ne!(
            peer_artifact_bytes(
                &RenderCtx::with_peers(&server, &secrets, &changed),
                &peers[2]
            ),
            peer_artifact_bytes(&current, &peers[2]),
            "index fallback must reproduce the regression on the changed fleet"
        );
    }
}

#[test]
fn persisted_addresses_never_fall_back_for_missing_or_invalid_assignments() {
    let server = fake_server();
    let mut secrets = fake_secrets();
    secrets.insert(
        "wireguard.server_private_key".into(),
        "test-server-private".into(),
    );
    let peers = [fake_user()];
    let protocol = WireGuard::new();
    for octets in [
        HashMap::new(),
        HashMap::from([(peers[0].id.clone(), 255)]),
        HashMap::from([(peers[0].id.clone(), 1)]),
    ] {
        let ctx = RenderCtx::with_peers(&server, &secrets, &peers).with_wg_octets(octets);
        assert!(protocol.client_config(&ctx, &peers[0]).is_err());
        assert!(protocol.share_link(&ctx, &peers[0]).is_err());
        assert!(protocol.server_inbound(&ctx, &peers).is_err());
    }
    let ctx = RenderCtx::with_peers(&server, &secrets, &peers)
        .with_wg_octets(HashMap::from([(peers[0].id.clone(), 254)]));
    assert_eq!(
        protocol.client_config(&ctx, &peers[0]).unwrap()["interface"]["address_cidr"],
        "10.66.0.254/32"
    );
}
