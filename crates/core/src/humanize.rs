pub fn format_size_bytes(n: u64) -> String {
    const KB: u64 = 1024;
    const MB: u64 = 1024 * KB;
    const GB: u64 = 1024 * MB;
    if n < KB {
        format!("{n} B")
    } else if n < MB {
        format!("{:.1} KB", n as f64 / KB as f64)
    } else if n < GB {
        format!("{:.1} MB", n as f64 / MB as f64)
    } else {
        format!("{:.2} GB", n as f64 / GB as f64)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn format_bytes_boundaries_table() {
        for (bytes, expected) in [
            (0, "0 B"),
            (42, "42 B"),
            (1023, "1023 B"),
            (1024, "1.0 KB"),
            (1536, "1.5 KB"),
            (1024 * 1024, "1.0 MB"),
            (1024 * 1024 * 1024, "1.00 GB"),
            (1024_u64 * 1024 * 1024 * 3 / 2, "1.50 GB"),
        ] {
            assert_eq!(
                format_size_bytes(bytes),
                expected,
                "format_size_bytes({bytes})"
            );
        }
        for (bytes, suffix) in [
            (1024 * 1024 - 1, " KB"),
            (1024 * 1024 * 1024 - 1, " MB"),
            (u64::MAX, " GB"),
        ] {
            let out = format_size_bytes(bytes);
            assert!(out.ends_with(suffix), "format_size_bytes({bytes}): {out:?}");
        }
        let bytes = (7_u64 * 1024 + 200) * 1024;
        let out = format_size_bytes(bytes);
        assert!(out.ends_with(" MB"), "format_size_bytes({bytes}): {out:?}");
        assert!(out.starts_with("7."), "format_size_bytes({bytes}): {out:?}");
    }
}
