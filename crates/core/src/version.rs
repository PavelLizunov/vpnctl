//! Build provenance stamp shared by every product surface.
//!
//! One string — `<semver>+<short-git-sha>` (or `<semver>+unknown`) — is
//! shown by the daemon `/api/v1/health` `build` field, the admin UI
//! masthead/footer, and `vpnctl --version`, so a deployed binary is always
//! traceable to the exact commit it came from.
//!
//! No build script and no runtime `git`: the SemVer is `CARGO_PKG_VERSION`
//! and each executable embeds `VPNCTL_BUILD_SHA` at compile time. Keeping
//! the commit out of the library lets Cargo reuse unchanged dependencies.
//! Missing or malformed stamps fall back to `+unknown`.

use std::sync::OnceLock;

static VERSION: OnceLock<String> = OnceLock::new();

/// Register the executable's compile-time stamp before parsing any arguments.
/// A second registration or an earlier read leaves the first value intact.
pub fn init_build_version(sha: Option<&'static str>) -> Result<(), &'static str> {
    VERSION
        .set(with_provenance(env!("CARGO_PKG_VERSION"), sha))
        .map_err(|_| "build version already initialized")
}

/// The full provenance string for the running binary:
/// `<semver>+<short-sha>`, or `<semver>+unknown` when no SHA was supplied
/// at compile time.
///
/// Returns a memoized `&'static str` (computed once via [`std::sync::OnceLock`])
/// so it can feed clap's `#[command(version = …)]` — which needs a
/// `&'static str`, not an owned `String` — as well as serde and maud, with
/// no per-call allocation.
#[must_use]
pub fn build_version() -> &'static str {
    VERSION
        .get_or_init(|| with_provenance(env!("CARGO_PKG_VERSION"), None))
        .as_str()
}

/// Pure core of [`build_version`], split out so the SHA validation and
/// shortening rules are unit-testable without controlling the compile-time
/// environment.
fn with_provenance(semver: &str, sha: Option<&str>) -> String {
    match sha.and_then(shorten_sha) {
        Some(sha) => format!("{semver}+{sha}"),
        None => format!("{semver}+unknown"),
    }
}

/// Validate and shorten a supplied SHA to the conventional 7-char prefix.
///
/// Accepts a 7..=64 character hex string (a `git rev-parse --short` value
/// up to a full SHA-1/SHA-256), lowercased. Returns `None` for empty,
/// non-hex, or too-short input so the caller falls back to `unknown`
/// rather than stamping garbage into the version string.
fn shorten_sha(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if !(7..=64).contains(&trimmed.len()) {
        return None;
    }
    if !trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(trimmed[..7].to_ascii_lowercase())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn short_sha_parsing_table() {
        for (sha, expected) in [
            (
                Some("a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"),
                "0.9.0+a1b2c3d",
            ),
            (Some("a1b2c3d"), "0.9.0+a1b2c3d"),
            (Some("A1B2C3D"), "0.9.0+a1b2c3d"),
            (Some("  a1b2c3d\n"), "0.9.0+a1b2c3d"),
            (None, "0.9.0+unknown"),
            (Some(""), "0.9.0+unknown"),
            (Some("   "), "0.9.0+unknown"),
            (Some("a1b2c3"), "0.9.0+unknown"),
            (Some("notasha"), "0.9.0+unknown"),
            (Some("zzzzzzz"), "0.9.0+unknown"),
        ] {
            assert_eq!(with_provenance("0.9.0", sha), expected, "sha {sha:?}");
        }
    }

    #[test]
    fn build_version_carries_the_package_semver() {
        let v = build_version();
        assert!(
            v.starts_with(&format!("{}+", env!("CARGO_PKG_VERSION"))),
            "build_version() must be prefixed by CARGO_PKG_VERSION: {v}"
        );
    }
}
