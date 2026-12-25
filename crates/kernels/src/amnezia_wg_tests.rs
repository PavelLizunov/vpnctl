#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
use super::*;
use std::collections::HashMap;
use vpnctl_core::{Server, ServerId};
use vpnctl_protocols::WireGuard;

fn dummy_server() -> Server {
    Server {
        id: ServerId("awg-node-1".into()),
        address: "203.0.113.7".into(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("amneziawg".into())],
        enabled_protocols: vec![ProtocolId("wireguard".into())],
        trusted_host_fingerprint: None,
        hoster: "generic".into(),
        jump_via: None,
        usage_coefficient: 1.0,
    }
}

fn server_secrets() -> HashMap<String, String> {
    let mut s = HashMap::new();
    s.insert(
        "wireguard.server_private_key".into(),
        "AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKKLLLMMMNNNn=".into(),
    );
    s
}

#[test]
fn firewall_hooks_insert_and_remove_every_deny_rule_before_allowing_forwarding() {
    let server = dummy_server();
    let secrets = server_secrets();
    let ctx = RenderCtx::new(&server, &secrets);
    let config = AmneziaWg::new()
        .render_config(&ctx, &[], &[&WireGuard::new()])
        .unwrap();
    let config = std::str::from_utf8(&config).unwrap();
    let hook = |key| {
        config
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .unwrap()
            .replace("%i", "awg0")
            .replace(EGRESS_IFACE_PLACEHOLDER, "eth0")
    };
    let up = hook("PostUp = ");
    let down = hook("PostDown = ");
    let mock = r#"
        PATH=
        declare -A rules
        xtables() {
            local tool=$1 operation=$3
            [ "$2" = -w ] || return 2
            shift 3
            local rule="$tool $*"
            case "$operation" in
                -C) [ "${rules[$rule]:-}" = 1 ]; return $? ;;
                -I|-A) [ "${rules[$rule]:-}" != 1 ] || return 2; rules[$rule]=1 ;;
                -D) [ "${rules[$rule]:-}" = 1 ] || return 2; unset 'rules[$rule]' ;;
                *) return 2 ;;
            esac
            printf '%s %s\n' "$operation" "$rule"
        }
        iptables() { xtables iptables "$@"; }
        if [ "$IPV6" = yes ]; then
            ip6tables() { xtables ip6tables "$@"; }
        fi
    "#;
    for ipv6 in ["yes", "no"] {
        let output = std::process::Command::new("bash")
            .args(["-c", &format!("{mock}\n{up}\n{up}\n{down}\n{down}")])
            .env("IPV6", ipv6)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let commands = String::from_utf8(output.stdout).unwrap();
        let mut input_expected = vec!["-I iptables INPUT -i awg0 -j DROP".to_string()];
        if ipv6 == "yes" {
            input_expected.push("-I ip6tables INPUT -i awg0 -j DROP".to_string());
        }
        let mut forward_deny = Vec::new();
        for cidr in crate::USER_TRAFFIC_DENIED_CIDRS {
            let tool = if cidr.contains(':') {
                if ipv6 == "no" {
                    continue;
                }
                "ip6tables"
            } else {
                "iptables"
            };
            forward_deny.push(format!("-I {tool} FORWARD -i awg0 -d {cidr} -j DROP"));
        }
        let nat = "iptables POSTROUTING -t nat -s 10.66.0.0/24 -o eth0 -j MASQUERADE";
        let forward = "iptables FORWARD -i awg0 -j ACCEPT";
        let mut expected = input_expected.clone();
        expected.extend(forward_deny.iter().cloned());
        expected.extend([
            format!("-A {nat}"),
            format!("-A {forward}"),
            format!("-D {forward}"),
            format!("-D {nat}"),
        ]);
        expected.extend(forward_deny.iter().map(|rule| rule.replacen("-I", "-D", 1)));
        expected.extend(
            input_expected
                .iter()
                .map(|rule| rule.replacen("-I", "-D", 1)),
        );
        assert_eq!(commands.lines().collect::<Vec<_>>(), expected);
    }
}

#[test]
fn apply_script_failed_reload_rolls_back_without_leaking_keys() {
    let dir = tempfile::TempDir::new().unwrap();
    let root = dir.path();
    let bin = root.join("bin");
    let conf_dir = root.join("etc/amnezia/amneziawg");
    std::fs::create_dir_all(&bin).unwrap();
    std::fs::create_dir_all(&conf_dir).unwrap();
    std::fs::write(conf_dir.join("awg0.conf"), "OLD\n").unwrap();
    std::fs::write(
        conf_dir.join("awg0.conf.new"),
        "[Interface]\nPrivateKey = fixture-private-key\n[Peer]\nPresharedKey = fixture-preshared-key\n",
    )
    .unwrap();
    // reload fails while the old interface keeps reporting active.
    let stubs = [
        (
            "systemctl",
            "case \"$1\" in reload-or-restart) exit 1;; is-active) echo active;; esac; exit 0",
        ),
        ("awg-quick", "cat \"$2\""),
        ("ip", "exit 0"),
        ("sysctl", "exit 0"),
        ("chown", "exit 0"),
        ("journalctl", "exit 0"),
        ("sleep", "exit 0"),
    ];
    for (name, body) in stubs {
        let path = bin.join(name);
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        let mut perms = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut perms, 0o755);
        std::fs::set_permissions(&path, perms).unwrap();
    }
    let script = awg_apply_script().replace("/etc/", &format!("{}/etc/", root.display()));
    let path = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let out = std::process::Command::new("sh")
        .arg("-c")
        .arg(&script)
        .env("PATH", path)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8_lossy(&out.stderr);
    for secret in [
        "PrivateKey",
        "PresharedKey",
        "fixture-private-key",
        "fixture-preshared-key",
    ] {
        assert!(
            !stderr.contains(secret),
            "diagnostics leaked {secret}: {stderr}"
        );
    }
    assert!(stderr.contains("did not become active"));
    assert_eq!(
        std::fs::read_to_string(conf_dir.join("awg0.conf")).unwrap(),
        "OLD\n",
        "a failed reload must restore the previous config"
    );
}

#[test]
fn apply_script_restart_failure_reaches_rollback() {
    let s = awg_apply_script();
    let restart = s
        .find("systemctl reload-or-restart awg-quick@awg0")
        .expect("restart step");
    let line = s[restart..].lines().next().unwrap_or_default();
    assert!(
        line.trim_end().ends_with("|| restart_rc=$?"),
        "under set -eu a failed restart must not skip the .bak rollback: {line}"
    );
}
