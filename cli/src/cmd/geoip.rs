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

    let client = reqwest::Client::builder()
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
