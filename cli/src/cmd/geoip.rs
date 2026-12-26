use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, anyhow, ensure};
use chrono::{Datelike, NaiveDate, Utc};
use futures_util::{Stream, StreamExt};

#[derive(Clone, Copy)]
struct Limits {
    gz_bytes: u64,
    mmdb_bytes: u64,
}

// Keep in sync with scripts/vpnctl-geoip-fetch-via-node.sh.
const GEOIP_LIMITS: Limits = Limits {
    gz_bytes: 128 * 1024 * 1024,
    mmdb_bytes: 512 * 1024 * 1024,
};

#[derive(Copy, Clone, Debug)]
enum DbKind {
    City,
    Asn,
}

impl DbKind {
    fn url_segment(self) -> &'static str {
        match self {
            DbKind::City => "city",
            DbKind::Asn => "asn",
        }
    }
    fn output_filename(self) -> &'static str {
        match self {
            DbKind::City => "GeoLite2-City.mmdb",
            DbKind::Asn => "GeoLite2-ASN.mmdb",
        }
    }
    fn human(self) -> &'static str {
        match self {
            DbKind::City => "City",
            DbKind::Asn => "ASN",
        }
    }
}

fn url_for(kind: DbKind, month: NaiveDate) -> String {
    format!(
        "https://download.db-ip.com/free/dbip-{seg}-lite-{year}-{mm:02}.mmdb.gz",
        seg = kind.url_segment(),
        year = month.year(),
        mm = month.month(),
    )
}

pub(crate) async fn run(dir: Option<PathBuf>) -> Result<()> {
    let dir = match dir {
        Some(d) => d,
        None => std::env::var_os("VPNCTLD_GEOIP_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from("/var/lib/vpnctl/geoip")),
    };
    std::fs::create_dir_all(&dir).with_context(|| format!("create geoip dir {}", dir.display()))?;
    println!("vpnctl geoip-update — target dir: {}", dir.display());

    let client = vpnctl_http::client_builder()?
        .https_only(true)
        .user_agent("vpnctl-geoip-update/0.1 (+https://github.com/PavelLizunov/vpnctl)")
        .timeout(std::time::Duration::from_secs(300))
        .build()
        .context("build reqwest client")?;

    let now = Utc::now().date_naive();
    let this_month = NaiveDate::from_ymd_opt(now.year(), now.month(), 1)
        .ok_or_else(|| anyhow!("compute current month"))?;
    let prev_month = if this_month.month() == 1 {
        NaiveDate::from_ymd_opt(this_month.year() - 1, 12, 1)
    } else {
        NaiveDate::from_ymd_opt(this_month.year(), this_month.month() - 1, 1)
    }
    .ok_or_else(|| anyhow!("compute previous month"))?;

    for kind in [DbKind::City, DbKind::Asn] {
        match fetch_one(&client, kind, this_month, &dir).await {
            Ok(path) => {
                println!(
                    "  ✓ {} → {} ({} bytes)",
                    kind.human(),
                    path.display(),
                    std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
                );
            }
            Err(e_now) => {
                eprintln!(
                    "  ⚠ {} current-month fetch failed ({e_now:?}); retrying previous month",
                    kind.human()
                );
                match fetch_one(&client, kind, prev_month, &dir).await {
                    Ok(path) => println!(
                        "  ✓ {} (prev month) → {} ({} bytes)",
                        kind.human(),
                        path.display(),
                        std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0)
                    ),
                    Err(e_prev) => {
                        return Err(anyhow!(
                            "{} update failed (current month: {e_now:?}; previous month: {e_prev:?})",
                            kind.human()
                        ));
                    }
                }
            }
        }
    }
    println!("done. restart vpnctld for the new DBs to load.");
    Ok(())
}

async fn fetch_one(
    client: &reqwest::Client,
    kind: DbKind,
    month: NaiveDate,
    dir: &Path,
) -> Result<PathBuf> {
    let url = url_for(kind, month);
    let resp = client
        .get(&url)
        .send()
        .await
        .with_context(|| format!("GET {url}"))?;
    if !resp.status().is_success() {
        return Err(anyhow!("HTTP {} for {url}", resp.status()));
    }
    let length = resp.content_length();
    let stream = resp
        .bytes_stream()
        .map(|chunk| chunk.with_context(|| format!("stream {url}")));
    install_download(dir, kind, length, stream, GEOIP_LIMITS, validate_mmdb).await
}

struct PartialFile<'a> {
    file: File,
    remove_on_drop: Option<&'a Path>,
}

impl<'a> PartialFile<'a> {
    fn create(path: &'a Path) -> Result<Self> {
        // A pre-existing path (including a reused PID) belongs to another attempt.
        let file = File::create_new(path).with_context(|| format!("create {}", path.display()))?;
        Ok(Self {
            file,
            remove_on_drop: Some(path),
        })
    }
}

impl Drop for PartialFile<'_> {
    fn drop(&mut self) {
        if let Some(path) = self.remove_on_drop {
            let _ = std::fs::remove_file(path);
        }
    }
}

async fn install_download<B: AsRef<[u8]>>(
    dir: &Path,
    kind: DbKind,
    length: Option<u64>,
    mut stream: impl Stream<Item = Result<B>> + Unpin,
    limits: Limits,
    validate: impl FnOnce(&Path, DbKind) -> Result<()>,
) -> Result<PathBuf> {
    ensure!(
        length.is_none_or(|size| size <= limits.gz_bytes),
        "GeoIP Content-Length exceeds {} bytes",
        limits.gz_bytes
    );
    let (tmp_gz, tmp_mmdb) = partial_paths(dir, kind);
    let mut gz = PartialFile::create(&tmp_gz)?;
    let mut remaining = limits.gz_bytes;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk?;
        let bytes = chunk.as_ref();
        remaining = remaining
            .checked_sub(bytes.len() as u64)
            .with_context(|| format!("GeoIP download exceeds {} bytes", limits.gz_bytes))?;
        gz.file.write_all(bytes).context("write gz chunk")?;
    }
    gz.file.sync_all().context("fsync gz")?;
    gz.file.rewind().context("rewind gz")?;

    let mut mmdb = PartialFile::create(&tmp_mmdb)?;
    let mut decoder = flate2::read::MultiGzDecoder::new(&gz.file).take(limits.mmdb_bytes);
    std::io::copy(&mut decoder, &mut mmdb.file).context("gz → mmdb decompress")?;
    // At the exact limit, still check the gzip trailer and probe for one extra byte.
    ensure!(
        decoder.into_inner().read(&mut [0]).context("finish gzip")? == 0,
        "expanded GeoIP MMDB exceeds {} bytes",
        limits.mmdb_bytes
    );
    mmdb.file.sync_all().context("fsync mmdb")?;
    validate(&tmp_mmdb, kind).with_context(|| format!("validate {}", tmp_mmdb.display()))?;

    let final_path = dir.join(kind.output_filename());
    std::fs::rename(&tmp_mmdb, &final_path)
        .with_context(|| format!("rename {} → {}", tmp_mmdb.display(), final_path.display()))?;
    mmdb.remove_on_drop = None;
    Ok(final_path)
}

fn partial_paths(dir: &Path, kind: DbKind) -> (PathBuf, PathBuf) {
    let prefix = format!("{}.{}", kind.output_filename(), std::process::id());
    (
        dir.join(format!("{prefix}.partial.gz")),
        dir.join(format!("{prefix}.partial")),
    )
}

fn validate_mmdb(path: &Path, kind: DbKind) -> Result<()> {
    use maxminddb::geoip2;
    let reader = maxminddb::Reader::open_readfile(path)
        .with_context(|| format!("maxminddb open {}", path.display()))?;
    let probe = "8.8.8.8"
        .parse()
        .context("parse 8.8.8.8 (compile-time should never fail)")?;
    let lookup = reader.lookup(probe).context("validate-probe lookup")?;
    match kind {
        DbKind::City => {
            let _city = lookup
                .decode::<geoip2::City>()
                .context("validate-probe decode City")?
                .ok_or_else(|| anyhow!("validate-probe: City record missing for 8.8.8.8"))?;
        }
        DbKind::Asn => {
            let _asn = lookup
                .decode::<geoip2::Asn>()
                .context("validate-probe decode Asn")?
                .ok_or_else(|| anyhow!("validate-probe: ASN record missing for 8.8.8.8"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use std::fs;

    use flate2::{Compression, write::GzEncoder};
    use futures_util::stream;

    use super::*;

    fn gzip(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::fast());
        encoder.write_all(bytes).unwrap();
        encoder.finish().unwrap()
    }

    #[tokio::test]
    async fn exact_limits_allow_replacement_only_after_validation() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join(DbKind::City.output_filename());
        fs::write(&installed, b"old database").unwrap();
        let bytes = b"new database";
        let gz = gzip(bytes);
        let limits = Limits {
            gz_bytes: gz.len() as u64,
            mmdb_bytes: bytes.len() as u64,
        };
        let path = install_download(
            dir.path(),
            DbKind::City,
            Some(limits.gz_bytes),
            stream::iter(gz.chunks(3).map(Ok)),
            limits,
            |candidate, _| {
                assert_eq!(fs::read(&installed)?, b"old database");
                assert_eq!(fs::read(candidate)?, bytes);
                Ok(())
            },
        )
        .await
        .unwrap();
        assert_eq!(path, installed);
        assert_eq!(fs::read(path).unwrap(), bytes);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    async fn assert_rejected(
        length: Option<u64>,
        chunks: Vec<Result<&[u8]>>,
        limits: Limits,
        reason: &str,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join(DbKind::City.output_filename());
        let other = dir.path().join("GeoLite2-City.mmdb.other.partial.gz");
        fs::write(&installed, b"old database").unwrap();
        fs::write(&other, b"another updater").unwrap();
        let error = install_download(
            dir.path(),
            DbKind::City,
            length,
            stream::iter(chunks),
            limits,
            validate_mmdb,
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains(reason), "{error:#}");
        assert_eq!(fs::read(installed).unwrap(), b"old database");
        assert_eq!(fs::read(other).unwrap(), b"another updater");
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 2);
    }

    #[tokio::test]
    async fn compressed_limit_checks_declared_and_cumulative_streamed_bytes() {
        let limits = Limits {
            gz_bytes: 4,
            mmdb_bytes: 32,
        };
        assert_rejected(
            Some(5),
            vec![Err(anyhow!("must not read body"))],
            limits,
            "Content-Length",
        )
        .await;
        for length in [None, Some(1)] {
            assert_rejected(
                length,
                vec![Ok(b"123"), Ok(b"45")],
                limits,
                "download exceeds",
            )
            .await;
        }
        assert_rejected(
            None,
            vec![Ok(b"12"), Err(anyhow!("interrupted stream"))],
            limits,
            "interrupted stream",
        )
        .await;
    }

    #[tokio::test]
    async fn invalid_or_oversized_expansion_preserves_database_and_cleans_partials() {
        let limits = Limits {
            gz_bytes: 128,
            mmdb_bytes: 4,
        };
        let gz = gzip(b"1234");
        let multi = [gz.clone(), gzip(b"5")].concat();
        for excess in [gzip(b"12345"), multi] {
            assert_rejected(None, vec![Ok(&excess)], limits, "MMDB exceeds").await;
        }
        assert_rejected(None, vec![Ok(b"bad gzip")], limits, "decompress").await;
        let truncated = &gz[..gz.len() - 1];
        assert_rejected(None, vec![Ok(truncated)], limits, "finish gzip").await;
        assert_rejected(None, vec![Ok(&gz)], limits, "validate").await;
    }

    #[tokio::test]
    async fn preexisting_partial_is_never_truncated_or_removed() {
        let dir = tempfile::tempdir().unwrap();
        let (gz, mmdb) = partial_paths(dir.path(), DbKind::Asn);
        let body = gzip(b"fixture");
        for existing in [gz, mmdb] {
            fs::write(&existing, b"another attempt").unwrap();
            let error = install_download(
                dir.path(),
                DbKind::Asn,
                None,
                stream::iter([Ok(&body)]),
                GEOIP_LIMITS,
                validate_mmdb,
            )
            .await
            .unwrap_err();
            assert!(error.to_string().contains("create"), "{error:#}");
            assert_eq!(fs::read(&existing).unwrap(), b"another attempt");
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
            fs::remove_file(existing).unwrap();
        }
    }

    #[tokio::test]
    async fn failed_rename_still_removes_both_partials() {
        let dir = tempfile::tempdir().unwrap();
        let destination = dir.path().join(DbKind::Asn.output_filename());
        fs::create_dir(&destination).unwrap();
        let error = install_download(
            dir.path(),
            DbKind::Asn,
            None,
            stream::iter([Ok(gzip(b"fixture"))]),
            GEOIP_LIMITS,
            |_, _| Ok(()),
        )
        .await
        .unwrap_err();
        assert!(error.to_string().contains("rename"), "{error:#}");
        assert!(destination.is_dir());
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn partial_paths_are_scoped_to_the_updater_process() {
        let dir = Path::new("/tmp/geoip");
        let (gz, mmdb) = partial_paths(dir, DbKind::City);
        let prefix = format!("GeoLite2-City.mmdb.{}", std::process::id());
        assert_eq!(gz, dir.join(format!("{prefix}.partial.gz")));
        assert_eq!(mmdb, dir.join(format!("{prefix}.partial")));
        assert_ne!(partial_paths(dir, DbKind::Asn), (gz, mmdb));
    }

    #[test]
    fn url_for_january_uses_two_digit_month() {
        let m = NaiveDate::from_ymd_opt(2026, 1, 1).unwrap();
        assert_eq!(
            url_for(DbKind::City, m),
            "https://download.db-ip.com/free/dbip-city-lite-2026-01.mmdb.gz"
        );
    }

    #[test]
    fn url_for_december() {
        let m = NaiveDate::from_ymd_opt(2026, 12, 1).unwrap();
        assert_eq!(
            url_for(DbKind::Asn, m),
            "https://download.db-ip.com/free/dbip-asn-lite-2026-12.mmdb.gz"
        );
    }

    #[test]
    fn output_filenames_match_maxmind_convention() {
        assert_eq!(DbKind::City.output_filename(), "GeoLite2-City.mmdb");
        assert_eq!(DbKind::Asn.output_filename(), "GeoLite2-ASN.mmdb");
    }
}
