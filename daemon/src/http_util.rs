use axum::http::HeaderMap;

/// Return a text header only if the request supplies exactly one value.
pub(crate) fn single_header<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub fn decode_form_value(s: &str) -> String {
    let mut decoded: Vec<u8> = Vec::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                decoded.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(h) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(byte) = u8::from_str_radix(h, 16)
                {
                    decoded.push(byte);
                    i += 3;
                    continue;
                }
                decoded.push(b'%');
                i += 1;
            }
            other => {
                decoded.push(other);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&decoded).into_owned()
}

pub fn form_field(body: &str, key: &str) -> Option<String> {
    let prefix_buf = format!("{key}=");
    body.split('&')
        .find_map(|kv| kv.strip_prefix(prefix_buf.as_str()))
        .map(decode_form_value)
}

pub fn path_segment_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for &b in s.as_bytes() {
        let unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if unreserved {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod extraction_tests {
    use super::{decode_form_value, form_field, path_segment_encode};

    #[test]
    fn form_field_extraction_table() {
        let cases: [(&str, &str, Option<&str>); 9] = [
            ("name=alice&age=30", "name", Some("alice")),
            ("name=alice&age=30", "age", Some("30")),
            ("name=alice", "missing", None),
            ("greeting=%D0%B0", "greeting", Some("а")),
            ("city=New+York", "city", Some("New York")),
            ("name=", "name", Some("")),
            ("other=x", "name", None),
            ("username=bob", "name", None),
            ("k=first&k=second", "k", Some("first")),
        ];
        for (body, key, expected) in cases {
            assert_eq!(
                form_field(body, key).as_deref(),
                expected,
                "form_field({body:?}, {key:?})"
            );
        }
    }

    #[test]
    fn path_segment_encode_table() {
        let cases = [
            ("abcXYZ-._~0123456789", "abcXYZ-._~0123456789"),
            ("hello world", "hello%20world"),
            ("a/b", "a%2Fb"),
            ("?#&", "%3F%23%26"),
            ("à", "%C3%A0"),
            ("", ""),
        ];
        for (input, expected) in cases {
            assert_eq!(
                path_segment_encode(input),
                expected,
                "path_segment_encode({input:?})"
            );
        }
    }

    #[test]
    fn decode_form_value_table() {
        let cases = [
            ("hello", "hello"),
            ("hello+world", "hello world"),
            ("20%2F30", "20/30"),
            ("%D0%B0", "а"),
            ("%D0%BF%D1%80%D0%B8%D0%B2%D0%B5%D1%82", "привет"),
            ("%F0%9F%A6%80", "🦀"),
            ("%ZZ", "%ZZ"),
        ];
        for (input, expected) in cases {
            assert_eq!(
                decode_form_value(input),
                expected,
                "decode_form_value({input:?})"
            );
        }
        assert!(
            decode_form_value("%C0%C0").contains('\u{FFFD}'),
            "malformed UTF-8 must decode lossily, not panic"
        );
    }
}
