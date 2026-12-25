#[allow(clippy::unwrap_used, clippy::expect_used)]
mod spec {
    use std::collections::{BTreeMap, BTreeSet, HashMap};

    use base64::Engine;
    use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
    use serde_json::{Value, json};
    use vpnctl_core::{KernelId, Protocol, ProtocolId, RenderCtx, Server, ServerId, User, UserId};
    use vpnctl_protocols::{AmneziaWg2, AmneziaWg3, render_amnezia_conf};

    fn protocol(version: u8) -> Box<dyn Protocol> {
        if version == 2 {
            Box::new(AmneziaWg2::new())
        } else {
            assert_eq!(version, 3, "test fixture supports only specified versions");
            Box::new(AmneziaWg3::new())
        }
    }

    fn server() -> Server {
        Server {
            id: ServerId("spec-awg-node".into()),
            address: "203.0.113.7".into(),
            ssh_port: 22,
            ssh_user: "root".into(),
            kernels: vec![KernelId("sing-box".into())],
            enabled_protocols: vec![
                ProtocolId("amneziawg2".into()),
                ProtocolId("amneziawg3".into()),
            ],
            trusted_host_fingerprint: None,
            hoster: "generic".into(),
            jump_via: None,
            usage_coefficient: 1.0,
        }
    }

    fn key(byte: u8) -> String {
        STANDARD.encode([byte; 32])
    }

    fn user(name: &str, prefix: u16, discriminator: u8) -> User {
        let mut public = [discriminator; 32];
        public[..2].copy_from_slice(&prefix.to_be_bytes());
        User {
            id: UserId(name.into()),
            uuid: format!("spec-uuid-{name}"),
            tuic_password: None,
            wireguard_pubkey: Some(STANDARD.encode(public)),
            wireguard_private: Some(key(discriminator.wrapping_add(70))),
            sub_token: None,
            vpn_router_device_id: None,
            disabled: false,
        }
    }

    fn secrets(version: u8) -> HashMap<String, String> {
        let mut result = HashMap::from([
            (format!("amneziawg{version}.server_private_key"), key(41)),
            (format!("amneziawg{version}.server_public_key"), key(42)),
            (format!("amneziawg{version}.profile_seed"), key(43)),
        ]);
        if version == 3 {
            result.insert("amneziawg3.header_protection_key".into(), key(44));
        }
        result
    }

    fn expected_addresses(version: u8, peer: &User) -> [String; 2] {
        let bytes = STANDARD
            .decode(peer.wireguard_pubkey.as_ref().unwrap())
            .unwrap();
        let host = u16::from_be_bytes([bytes[0], bytes[1]]) % 65533 + 2;
        [
            format!("10.{}.{}.{}/32", 70 + version, host >> 8, host & 255),
            format!("fd{}:{}::{host:x}/128", 70 + version, 70 + version),
        ]
    }

    fn normalized(name: &str) -> String {
        name.chars()
            .filter(|c| c.is_ascii_alphanumeric())
            .flat_map(char::to_lowercase)
            .collect()
    }

    fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
        let endpoint = value.as_object().expect("endpoint must be a JSON object");
        assert!(
            endpoint.contains_key(name),
            "missing flat endpoint field: {name}"
        );
        &endpoint[name]
    }

    fn absent(value: &Value, names: &[&str]) {
        let endpoint = value.as_object().expect("endpoint must be a JSON object");
        for name in names {
            assert!(
                !endpoint.contains_key(*name),
                "field must be omitted: {name}"
            );
        }
    }

    fn scalar(value: &Value) -> String {
        value
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| value.to_string())
    }

    fn ini(conf: &str) -> BTreeMap<(String, String), String> {
        let mut result = BTreeMap::new();
        let mut section = String::new();
        let mut sections = Vec::new();
        for line in conf.lines().map(str::trim) {
            if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
                continue;
            }
            if line.starts_with('[') && line.ends_with(']') {
                section = line[1..line.len() - 1].to_owned();
                sections.push(section.clone());
                continue;
            }
            let (key, value) = line
                .split_once('=')
                .expect("non-comment INI line must be key=value");
            assert!(!section.is_empty(), "INI values must belong to a section");
            assert!(
                result
                    .insert((section.clone(), key.trim().into()), value.trim().into())
                    .is_none(),
                "duplicate INI key"
            );
        }
        assert_eq!(sections, ["Interface", "Peer"]);
        result
    }

    fn option<'a>(
        conf: &'a BTreeMap<(String, String), String>,
        section: &str,
        name: &str,
    ) -> &'a str {
        conf.get(&(section.into(), name.into()))
            .expect("required INI option missing")
    }

    fn awg_fields() -> [(&'static str, &'static str); 11] {
        [
            ("Jc", "jc"),
            ("Jmin", "jmin"),
            ("Jmax", "jmax"),
            ("S1", "s1"),
            ("S2", "s2"),
            ("S3", "s3"),
            ("S4", "s4"),
            ("H1", "h1"),
            ("H2", "h2"),
            ("H3", "h3"),
            ("H4", "h4"),
        ]
    }

    fn range(text: &str) -> (u64, u64) {
        let (start, end) = text.split_once('-').unwrap_or((text, text));
        let result = (
            start.parse().expect("range lower bound"),
            end.parse().expect("range upper bound"),
        );
        assert!(result.0 > 0 && result.0 <= result.1 && result.1 <= u64::from(u32::MAX));
        result
    }

    fn redacted_error<T: std::fmt::Debug>(result: vpnctl_core::Result<T>, forbidden: &[String]) {
        let error = result.expect_err("invalid input must return an error");
        let diagnostic = format!("{error}\n{error:?}");
        for value in forbidden {
            assert!(
                !diagnostic.contains(value),
                "error leaked supplied key material"
            );
            let trimmed = value.trim();
            if trimmed.len() >= 16 {
                assert!(
                    !diagnostic.contains(trimmed),
                    "error leaked normalized key material"
                );
            }
        }
    }

    fn malformed_keys() -> Vec<String> {
        let canonical = key(19);
        let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut noncanonical = canonical.as_bytes().to_vec();
        let index = alphabet
            .iter()
            .position(|c| *c == noncanonical[42])
            .unwrap();
        noncanonical[42] = alphabet[index + 1];
        vec![
            "not-a-base64-key-secret-marker".into(),
            STANDARD.encode([5; 31]),
            STANDARD.encode([5; 33]),
            key(0),
            canonical.trim_end_matches('=').into(),
            URL_SAFE_NO_PAD.encode([255; 32]),
            String::from_utf8(noncanonical).unwrap(),
            format!("{canonical}\n"),
            format!(" {canonical}"),
            format!("{canonical}\nInjected = secret-marker"),
        ]
    }

    #[test]
    fn profile_is_coherent_and_matches_server_client_and_conf() {
        for version in [2, 3] {
            let server = server();
            let secrets = secrets(version);
            let peers = [user("alice", 258, 1)];
            let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
            let protocol = protocol(version);
            let endpoint = protocol.server_inbound(&ctx, &peers).unwrap();
            let client = protocol.client_config(&ctx, &peers[0]).unwrap();
            let text = render_amnezia_conf(version, &ctx, &peers[0]).unwrap();
            let conf = ini(&text);
            for (name, json_name) in awg_fields() {
                assert_eq!(
                    scalar(field(&endpoint, json_name)),
                    option(&conf, "Interface", name)
                );
                assert_eq!(field(&client, json_name), field(&endpoint, json_name));
            }
            let number = |name| option(&conf, "Interface", name).parse::<u64>().unwrap();
            for name in ["S1", "S2", "S3", "S4"] {
                assert!(number(name) >= 12);
            }
            assert_ne!(number("S1") + 148, number("S2") + 92);
            assert!(number("Jmin") <= number("Jmax"));
            let mut ranges: Vec<_> = ["H1", "H2", "H3", "H4"]
                .iter()
                .map(|name| range(option(&conf, "Interface", name)))
                .collect();
            ranges.sort_unstable();
            assert!(ranges.windows(2).all(|pair| pair[0].1 < pair[1].0));
            absent(&client, &["rekey_after_time"]);
            assert!(!normalized(&text).contains("rekeyaftertime"));
            let version_comment = if version == 3 { "3.1" } else { "2.0" };
            assert!(
                text.lines().any(|line| {
                    let line = line.trim();
                    (line.starts_with('#') || line.starts_with(';'))
                        && line.contains(version_comment)
                }),
                "conf comment must identify the actual AmneziaWG version"
            );
        }
    }

    #[test]
    fn other_grant_addition_removal_and_reordering_leave_client_bytes_unchanged() {
        for version in [2, 3] {
            let server = server();
            let secrets = secrets(version);
            let alice = user("alice", 258, 1);
            let bob = user("bob", 1024, 2);
            let carol = user("carol", 4096, 3);
            let populations = [
                vec![alice.clone()],
                vec![bob.clone(), alice.clone()],
                vec![alice.clone(), bob.clone(), carol.clone()],
                vec![carol, alice.clone(), bob],
            ];
            let mut confs = BTreeSet::new();
            let mut clients = BTreeSet::new();
            for peers in populations {
                let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
                confs.insert(render_amnezia_conf(version, &ctx, &alice).unwrap());
                let protocol = protocol(version);
                clients.insert(protocol.client_config(&ctx, &alice).unwrap().to_string());
                let endpoint = protocol.server_inbound(&ctx, &peers).unwrap();
                let entry = endpoint["peers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["public_key"].as_str() == alice.wireguard_pubkey.as_deref())
                    .unwrap();
                assert_eq!(
                    entry["allowed_ips"],
                    json!(expected_addresses(version, &alice))
                );
            }
            assert_eq!(confs.len(), 1);
            assert_eq!(clients.len(), 1);
        }
    }

    #[test]
    fn full_tunnel_rendering_includes_ipv6_even_with_ipv4_transport() {
        let server = server();
        let peers = [user("alice", 258, 1)];
        for (version, server_addresses, client_addresses) in [
            (
                2,
                ["10.72.0.1/32", "fd72:72::1/128"],
                ["10.72.1.4/32", "fd72:72::104/128"],
            ),
            (
                3,
                ["10.73.0.1/32", "fd73:73::1/128"],
                ["10.73.1.4/32", "fd73:73::104/128"],
            ),
        ] {
            let secrets = secrets(version);
            let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
            let protocol = protocol(version);
            let inbound = protocol.server_inbound(&ctx, &peers).unwrap();
            let client = protocol.client_config(&ctx, &peers[0]).unwrap();
            assert_eq!(inbound["address"], json!(server_addresses));
            assert_eq!(inbound["peers"][0]["allowed_ips"], json!(client_addresses));
            assert_eq!(client["address"], json!(client_addresses));
            assert_eq!(client["peers"][0]["address"], "203.0.113.7");
            assert_eq!(client["peers"].as_array().unwrap().len(), 1);
            assert_eq!(
                client["peers"][0]["allowed_ips"],
                json!(["0.0.0.0/0", "::/0"])
            );
            let text = render_amnezia_conf(version, &ctx, &peers[0]).unwrap();
            let conf = ini(&text);
            assert_eq!(
                option(&conf, "Interface", "Address"),
                client_addresses.join(", ")
            );
            assert_eq!(option(&conf, "Peer", "AllowedIPs"), "0.0.0.0/0, ::/0");
            for name in ["PreUp", "PostUp", "PreDown", "PostDown", "Table"] {
                assert!(!conf.contains_key(&("Interface".into(), name.into())));
            }
        }
    }

    #[test]
    fn duplicate_keys_and_both_kinds_of_address_collisions_are_rejected() {
        for version in [2, 3] {
            let server = server();
            let secrets = secrets(version);
            for peers in [
                vec![user("alice", 258, 1), user("duplicate-key", 258, 1)],
                vec![user("alice", 258, 1), user("same-prefix", 258, 2)],
                vec![user("alice", 0, 1), user("modulo-collision", 65533, 2)],
            ] {
                let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
                let protocol = protocol(version);
                assert!(protocol.server_inbound(&ctx, &peers).is_err());
                assert!(protocol.client_config(&ctx, &peers[0]).is_err());
                assert!(render_amnezia_conf(version, &ctx, &peers[0]).is_err());
            }
        }
    }

    #[test]
    fn user_public_and_private_keys_are_strictly_validated_without_disclosure() {
        for version in [2, 3] {
            let server = server();
            let secrets = secrets(version);
            for bad in malformed_keys() {
                for corrupt_private in [false, true] {
                    let mut alice = user("alice", 258, 1);
                    if corrupt_private {
                        alice.wireguard_private = Some(bad.clone());
                    } else {
                        alice.wireguard_pubkey = Some(bad.clone());
                    }
                    let peers = [alice];
                    let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
                    let forbidden = vec![bad.clone()];
                    if !corrupt_private {
                        redacted_error(protocol(version).server_inbound(&ctx, &peers), &forbidden);
                    }
                    redacted_error(protocol(version).client_config(&ctx, &peers[0]), &forbidden);
                    redacted_error(render_amnezia_conf(version, &ctx, &peers[0]), &forbidden);
                }
            }
            let mut alice = user("alice", 258, 1);
            alice.wireguard_pubkey = None;
            let peers = [alice];
            let ctx = RenderCtx::with_peers(&server, &secrets, &peers);
            assert!(protocol(version).client_config(&ctx, &peers[0]).is_err());
            assert!(render_amnezia_conf(version, &ctx, &peers[0]).is_err());
        }
    }
}
