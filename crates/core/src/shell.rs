pub fn single_quote(s: &str) -> String {
    let escaped = s.replace('\'', r"'\''");
    format!("'{escaped}'")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::single_quote;

    #[test]
    fn shell_quote_escaping_table() {
        for (input, expected) in [
            ("hello world", "'hello world'"),
            ("", "''"),
            ("a'b", "'a'\\''b'"),
            ("'x'", "''\\''x'\\'''"),
            ("$HOME", "'$HOME'"),
            ("`whoami`", "'`whoami`'"),
            ("line1\nline2", "'line1\nline2'"),
        ] {
            assert_eq!(single_quote(input), expected, "input {input:?}");
        }
        let line = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAID7example vpnctld-deploy";
        assert_eq!(single_quote(line), format!("'{line}'"), "input {line:?}");
    }
}
