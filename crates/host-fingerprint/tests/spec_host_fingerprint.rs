#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use vpnctl_host_fingerprint::{build_keyscan_args, fingerprints_match};

#[test]
fn keyscan_args_include_double_dash_before_host() {
    let args = build_keyscan_args("2222", "-fmalicious");
    let dash_dash_pos = args
        .iter()
        .position(|&a| a == "--")
        .expect("ssh-keyscan argv MUST include `--`");
    let host_pos = args
        .iter()
        .position(|&a| a == "-fmalicious")
        .expect("host must be passed as an argv element");
    assert!(
        dash_dash_pos < host_pos,
        "`--` must come BEFORE host in argv: got args={args:?}"
    );
    assert_eq!(
        host_pos,
        dash_dash_pos + 1,
        "`--` must be immediately before host: got args={args:?}"
    );
}

#[test]
fn fingerprints_match_rejects_different_keys() {
    let key_a = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4";
    let key_b = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    assert!(!fingerprints_match(key_a, key_b));
    assert!(!fingerprints_match(key_b, key_a));
}
