use std::borrow::Cow;
use std::net::Ipv6Addr;

pub fn host_for_url(addr: &str) -> Cow<'_, str> {
    if addr.parse::<Ipv6Addr>().is_ok() {
        Cow::Owned(format!("[{addr}]"))
    } else {
        Cow::Borrowed(addr)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn url_host_bracketing_table() {
        for (input, expected) in [
            ("203.0.113.7", "203.0.113.7"),
            ("vpn-de1.example.org", "vpn-de1.example.org"),
            ("2a00:1450::1", "[2a00:1450::1]"),
            (
                "2001:0db8:0000:0000:0000:0000:0000:0001",
                "[2001:0db8:0000:0000:0000:0000:0000:0001]",
            ),
            ("::1", "[::1]"),
            ("[2a00:1450::1]", "[2a00:1450::1]"),
            ("example.org", "example.org"),
        ] {
            assert_eq!(host_for_url(input), expected, "input {input:?}");
        }
        for input in ["203.0.113.7", "vpn-de1.example.org", "[2a00:1450::1]"] {
            assert!(
                matches!(host_for_url(input), Cow::Borrowed(_)),
                "input {input:?}"
            );
        }
        let input = "2a00:1450::1";
        let out = host_for_url(input);
        assert!(matches!(out, Cow::Owned(_)), "input {input:?}");
    }
}
