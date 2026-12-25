pub fn single_quote(s: &str) -> String {
    let escaped = s.replace('\'', r"'\''");
    format!("'{escaped}'")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::single_quote;

    #[test]
    fn embedded_single_quote_escapes_with_close_escape_reopen() {
        assert_eq!(single_quote("a'b"), "'a'\\''b'");
    }
}
