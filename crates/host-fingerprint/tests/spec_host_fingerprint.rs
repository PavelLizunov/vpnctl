#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use vpnctl_host_fingerprint::{
    Error, build_keyscan_args, canonicalize_sha256, extract_sha256_token, fingerprints_match,
    normalize_sha256, pick_key_line, validate_shape,
};

#[test]
fn validate_shape_table() {
    for (input, ok) in [
        ("SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4", true),
        ("SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ=", true),
        ("SHA256:-cuHezsjR805tS_zcSG25H1InN2OHqpzIJlTmCDctS4", true),
        ("MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99", false),
        ("+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4", false),
        ("SHA256:", false),
        ("SHA256:!!cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4", false),
        ("SHA256: cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4", false),
        ("", false),
        ("SHA256::", false),
    ] {
        assert_eq!(validate_shape(input), ok, "{input:?}");
    }
    for len in [42, 45] {
        let input = format!("SHA256:{}", "A".repeat(len));
        assert!(!validate_shape(&input), "len {len}");
    }
}

#[test]
fn pick_key_line_table() {
    let ed_pref = "\
example.com ssh-rsa AAAAB3NzaC1yc2EAAAA...rsa-body-here
example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...ed25519-body
";
    let rsa_only = "\
example.com ssh-rsa AAAAB3NzaC1yc2EAAAA...rsa-body
";
    let positional = "\
ssh-ed25519.example.com ssh-rsa AAAAB3NzaC1yc2EAAAA...rsa-body
real.example.com ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI...ed25519-body
";
    let comments = "\
# example.com:22 SSH-2.0-OpenSSH_9.2p1
# host hash bytes...
example.com ssh-ed25519 AAAA...key-body
";
    let only_comments = "\
# nothing useful
# but a header
";

    let chosen = pick_key_line(ed_pref).expect("expected key line");
    assert!(
        chosen.contains("ssh-ed25519") && !chosen.contains("ssh-rsa"),
        "{chosen}"
    );
    let chosen = pick_key_line(rsa_only).expect("expected key line");
    assert!(chosen.contains("ssh-rsa"), "{chosen}");
    let chosen = pick_key_line(positional).expect("expected key line");
    assert!(
        chosen.starts_with("real.example.com") && chosen.contains(" ssh-ed25519 "),
        "{chosen}"
    );
    let chosen = pick_key_line(comments).expect("expected key line");
    assert!(
        chosen.contains("ssh-ed25519") && !chosen.starts_with('#'),
        "{chosen}"
    );
    for (i, input) in [only_comments, ""].into_iter().enumerate() {
        assert!(pick_key_line(input).is_none(), "none case {i}");
    }
}

#[test]
fn extract_single_fingerprint_table() {
    for (i, (input, expected)) in [
        (
            "256 SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4 root@host (ED25519)\n",
            Some("SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4"),
        ),
        (
            "   256    SHA256:abcXYZ012   weird-comment   (ED25519)  \n",
            Some("SHA256:abcXYZ012"),
        ),
        ("256 MD5:aa:bb:cc root@host (RSA)\n", None),
        ("", None),
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(extract_sha256_token(input).as_deref(), expected, "case {i}");
    }
}

#[test]
fn keyscan_args_and_error_display_table() {
    let args = build_keyscan_args("2222", "-fmalicious");
    let pos = |needle: &str| {
        args.iter()
            .position(|&a| a == needle)
            .unwrap_or_else(|| panic!("missing {needle:?} in {args:?}"))
    };
    let dash_dash = pos("--");
    let host = pos("-fmalicious");
    assert!(
        dash_dash < host && host == dash_dash + 1,
        "`--` must immediately precede host: {args:?}"
    );

    let args = build_keyscan_args("22", "example.com");
    let flag_value = |flag: &str| {
        let i = args
            .iter()
            .position(|&a| a == flag)
            .unwrap_or_else(|| panic!("missing {flag:?} in {args:?}"));
        args.get(i + 1).copied()
    };
    assert_eq!(flag_value("-t"), Some("ed25519,rsa"), "{args:?}");
    assert_eq!(flag_value("-T"), Some("10"), "{args:?}");

    let e = Error::KeyscanFailed {
        host: "example.com".into(),
        port: 2222,
        code: Some(1),
        stderr: "Connection refused".into(),
    };
    let msg = e.to_string();
    for needle in ["example.com", "2222", "Connection refused"] {
        assert!(msg.contains(needle), "missing {needle:?} in {msg}");
    }
    let e = Error::NoFingerprintToken {
        output: "256 garbage root@host".into(),
    };
    let msg = e.to_string();
    assert!(msg.contains("garbage"), "{msg}");
}

#[test]
fn canonicalize_and_normalize_valid_variants_table() {
    let canonical = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4";
    for (input, expected) in [
        (canonical, canonical),
        (
            "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4=",
            canonical,
        ),
        (
            "SHA256:-cuHezsjR805tS_zcSG25H1InN2OHqpzIJlTmCDctS4",
            canonical,
        ),
        (
            "SHA256:-cuHezsjR805tS_zcSG25H1InN2OHqpzIJlTmCDctS4=",
            canonical,
        ),
    ] {
        assert_eq!(
            canonicalize_sha256(input).as_deref(),
            Some(expected),
            "{input:?}"
        );
        assert_eq!(
            normalize_sha256(input).as_deref(),
            Some(expected),
            "{input:?}"
        );
    }
}

#[test]
fn canonicalize_rejects_malformed_inputs() {
    for input in [
        "",
        "SHA256:",
        "MD5:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99",
        "+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4",
        "SHA256:!!cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4",
        "SHA256: cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4",
    ] {
        assert_eq!(canonicalize_sha256(input), None, "{input:?}");
    }
    for (len, padding) in [(42, ""), (45, ""), (44, ""), (42, "=")] {
        let input = format!("SHA256:{}{padding}", "A".repeat(len));
        assert_eq!(canonicalize_sha256(&input), None, "len {len}{padding}");
    }
}

#[test]
fn fingerprints_match_accepts_equivalent_variants() {
    let canonical = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4";
    let padded = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4=";
    let url_safe = "SHA256:-cuHezsjR805tS_zcSG25H1InN2OHqpzIJlTmCDctS4";
    let url_safe_padded = "SHA256:-cuHezsjR805tS_zcSG25H1InN2OHqpzIJlTmCDctS4=";

    assert!(fingerprints_match(canonical, canonical));
    assert!(fingerprints_match(canonical, padded));
    assert!(fingerprints_match(padded, canonical));
    assert!(fingerprints_match(canonical, url_safe));
    assert!(fingerprints_match(url_safe, canonical));
    assert!(fingerprints_match(canonical, url_safe_padded));
    assert!(fingerprints_match(url_safe_padded, canonical));
    assert!(fingerprints_match(padded, url_safe));
    assert!(fingerprints_match(url_safe, padded));
    assert!(fingerprints_match(padded, url_safe_padded));
    assert!(fingerprints_match(url_safe_padded, padded));
    assert!(fingerprints_match(url_safe, url_safe_padded));
}

#[test]
fn fingerprints_match_rejects_different_keys() {
    let key_a = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4";
    let key_b = "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQ";
    assert!(!fingerprints_match(key_a, key_b));
    assert!(!fingerprints_match(key_b, key_a));
}

#[test]
fn fingerprints_match_rejects_malformed_inputs() {
    let valid = "SHA256:+cuHezsjR805tS/zcSG25H1InN2OHqpzIJlTmCDctS4";
    for (a, b) in [
        (valid, "not-a-fingerprint"),
        ("not-a-fingerprint", valid),
        (valid, ""),
        ("", valid),
        ("MD5:aa:bb:cc", valid),
        (valid, "SHA256:"),
        ("SHA256:invalid!", "SHA256:invalid!"),
    ] {
        assert!(!fingerprints_match(a, b), "{a:?} vs {b:?}");
    }
}
