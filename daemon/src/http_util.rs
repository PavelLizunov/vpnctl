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
