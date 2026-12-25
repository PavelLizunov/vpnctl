#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use vpnctl_host_fingerprint::extract_all_sha256_tokens;

#[test]
fn extract_all_fingerprints_table() {
    let line = "256 SHA256:Jl4XlKj9/e2igS3EoZmKshf5x6UqkWRjqoEavJaizp4 213.155.9.39 (ED25519)";
    let t1 = "SHA256:Jl4XlKj9/e2igS3EoZmKshf5x6UqkWRjqoEavJaizp4";
    let t2 = "SHA256:szQm1QS8dN6awI29eG1hLbKah/156RmJV1EpNFqlNwc";
    let t3 = "SHA256:abcdEFGHijklMNOPqrstUVWXyz0123456789AbCdEfGh";
    let cases = [
        ("", vec![]),
        (
            "256 MD5:1f:0a:7e:9c:33:aa:bc:de:01:23:45:67:89:ab:cd:ef host (ED25519)",
            vec![],
        ),
        ("   \n\t  \n", vec![]),
        (line, vec![t1]),
        (
            "256 SHA256:Jl4XlKj9/e2igS3EoZmKshf5x6UqkWRjqoEavJaizp4 213.155.9.39 (ED25519)\n\
                3072 SHA256:szQm1QS8dN6awI29eG1hLbKah/156RmJV1EpNFqlNwc 213.155.9.39 (RSA)\n",
            vec![t1, t2],
        ),
        (
            "256 SHA256:Jl4XlKj9/e2igS3EoZmKshf5x6UqkWRjqoEavJaizp4 10.0.0.1 (ED25519)\n\
                3072 SHA256:szQm1QS8dN6awI29eG1hLbKah/156RmJV1EpNFqlNwc 10.0.0.1 (RSA)\n\
                256 SHA256:abcdEFGHijklMNOPqrstUVWXyz0123456789AbCdEfGh 10.0.0.1 (ECDSA)\n",
            vec![t1, t2, t3],
        ),
        ("256 SHA256:short comment (ED25519)", vec!["SHA256:short"]),
        ("256 NOTSHA256:Jl4XlKj9 host (ED25519)", vec![]),
    ];

    for (i, (input, expected)) in cases.into_iter().enumerate() {
        let out = extract_all_sha256_tokens(input);
        let got: Vec<&str> = out.iter().map(String::as_str).collect();
        assert_eq!(got, expected, "case {i}");
    }

    let out = extract_all_sha256_tokens(line);
    assert_eq!(out.len(), 1, "{out:?}");
    let tok = &out[0];
    assert!(
        tok.starts_with("SHA256:")
            && !tok.contains(' ')
            && !tok.contains("(ED25519)")
            && !tok.contains(')'),
        "unexpected token shape: {tok:?}"
    );
}
