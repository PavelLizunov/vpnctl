use std::borrow::Cow;

pub(crate) fn redact_uuid_literals(text: &str) -> Cow<'_, str> {
    const UUID_LEN: usize = 36;
    let mut output = String::new();
    let mut copied = 0;
    for (start, ch) in text.char_indices() {
        if start < copied || !ch.is_ascii_hexdigit() {
            continue;
        }
        let end = start + UUID_LEN;
        if text
            .get(start..end)
            .is_some_and(vpnctl_crypto::is_valid_uuid)
        {
            output.push_str(&text[copied..start]);
            output.push_str("<redacted UUID>");
            copied = end;
        }
    }
    if copied == 0 {
        return Cow::Borrowed(text);
    }
    output.push_str(&text[copied..]);
    Cow::Owned(output)
}
