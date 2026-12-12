use std::ffi::OsString;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use super::Job;

#[derive(Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum Request<'a> {
    Preflight {
        domain: Option<&'a str>,
        old_ip: Ipv4Addr,
    },
    Outage {
        ip: Ipv4Addr,
        ssh_port: u16,
        vpn_ports: &'a [u16],
    },
    Certificate {
        domain: &'a str,
    },
    Verify {
        ip: Ipv4Addr,
        profiles: &'a [String],
        published: bool,
    },
    DnsAddress {
        domain: &'a str,
    },
    SuspendDns {
        domain: &'a str,
        record: &'a DnsRecord,
    },
    WithdrawCandidateDns {
        domain: &'a str,
        ip: Ipv4Addr,
    },
    Dns {
        domain: &'a str,
        old_ip: Option<Ipv4Addr>,
        ip: Ipv4Addr,
        suspended_record: Option<&'a DnsRecord>,
    },
    Tls {
        domain: &'a str,
        ip: Ipv4Addr,
        port: u16,
    },
}

#[derive(Deserialize)]
struct Ack {
    ok: bool,
}

#[derive(Deserialize)]
pub(super) struct Outage {
    control_ok: bool,
    pub(super) route_ipv4: Ipv4Addr,
    pub(super) all_timed_out: bool,
}

#[derive(Deserialize)]
pub(super) struct Certificate {
    pub(super) chain: String,
    pub(super) key: String,
}

#[derive(Clone, Deserialize, Serialize)]
pub(super) struct DnsRecord {
    id: String,
    ip: Ipv4Addr,
    ttl: u32,
    comment: Option<String>,
    tags: Vec<String>,
}

pub(super) fn valid_domain(name: &str) -> bool {
    name.len() <= 253
        && name.contains('.')
        && name.split('.').all(|part| {
            !part.is_empty()
                && part.len() <= 63
                && part
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part
                    .as_bytes()
                    .last()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && part.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
        })
}

pub(super) fn runner_path(
    job: Option<&Job>,
    setting: impl Fn(&str) -> Option<OsString>,
) -> PathBuf {
    job.filter(|job| job.manual_clouding())
        .and_then(|_| setting("VPNCTLD_CLOUDING_REPLACEMENT_HELPER"))
        .or_else(|| setting("VPNCTLD_SERVERSCAMP_HELPER"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/opt/vpnctl/serverscamp-replacement-probe.py"))
}

async fn run<T: DeserializeOwned>(
    request: Request<'_>,
    label: &str,
    seconds: u64,
    job: Option<&Job>,
) -> anyhow::Result<T> {
    let runner = runner_path(job, |name| std::env::var_os(name));
    let runner = crate::protocol_assurance_poller::trusted_runner(&runner)
        .map_err(|_| anyhow!("The replacement verifier file must be a trusted executable."))?;
    let payload = serde_json::to_vec(&request)?;
    ensure!(
        payload.len() <= 64 * 1024,
        "The replacement probe request is too large."
    );
    let response = tokio::task::spawn_blocking(move || {
        crate::protocol_assurance_poller::run_bounded_process(
            &runner,
            &payload,
            Duration::from_secs(seconds),
            128 * 1024,
        )
    })
    .await
    .ok()
    .and_then(Result::ok)
    .flatten()
    .with_context(|| format!("{label} failed or timed out."))?;
    serde_json::from_slice(&response).map_err(|_| anyhow!("{label} returned invalid data."))
}

async fn acknowledged(
    request: Request<'_>,
    label: &str,
    seconds: u64,
    job: Option<&Job>,
) -> anyhow::Result<()> {
    let result: Ack = run(request, label, seconds, job).await?;
    ensure!(result.ok, "{label} did not pass.");
    Ok(())
}

// The manual Clouding helper uses the bundled preflight contract, including
// validation and read-back of the original DNS record when a domain is present.
pub(super) async fn preflight(
    job: &Job,
    domain: Option<&str>,
    old_ip: Ipv4Addr,
) -> anyhow::Result<Option<DnsRecord>> {
    #[derive(Deserialize)]
    struct Preflight {
        ok: bool,
        record: Option<DnsRecord>,
    }
    let result: Preflight = run(
        Request::Preflight { domain, old_ip },
        "Probe route and DNS preflight",
        35,
        Some(job),
    )
    .await?;
    ensure!(
        result.ok
            && result.record.is_some() == domain.is_some()
            && result
                .record
                .as_ref()
                .is_none_or(|record| record.ip == old_ip),
        "Probe route and DNS preflight did not pass."
    );
    Ok(result.record)
}

pub(super) async fn verify(
    job: &Job,
    ip: Ipv4Addr,
    profiles: &[String],
    published: bool,
) -> anyhow::Result<()> {
    acknowledged(
        Request::Verify {
            ip,
            profiles,
            published,
        },
        "VPN handshake and egress verification",
        100,
        Some(job),
    )
    .await
}

pub(super) async fn outage(
    ip: Ipv4Addr,
    ssh_port: u16,
    vpn_ports: &[u16],
) -> anyhow::Result<Outage> {
    let result: Outage = run(
        Request::Outage {
            ip,
            ssh_port,
            vpn_ports,
        },
        "Client route outage probe",
        30,
        None,
    )
    .await?;
    ensure!(result.control_ok, "The client route control did not pass.");
    Ok(result)
}

pub(super) async fn stage_certificate(domain: &str) -> anyhow::Result<Certificate> {
    let certificate: Certificate = run(
        Request::Certificate { domain },
        "WebSocket DNS-01 certificate staging",
        300,
        None,
    )
    .await?;
    ensure!(
        certificate.chain.starts_with("-----BEGIN CERTIFICATE-----")
            && certificate.key.starts_with("-----BEGIN ")
            && certificate.key.contains("PRIVATE KEY-----"),
        "Certificate staging did not return PEM files."
    );
    Ok(certificate)
}

pub(super) async fn publish_dns(
    domain: &str,
    old_ip: Option<Ipv4Addr>,
    ip: Ipv4Addr,
    suspended_record: Option<&DnsRecord>,
) -> anyhow::Result<()> {
    acknowledged(
        Request::Dns {
            domain,
            old_ip,
            ip,
            suspended_record,
        },
        "WebSocket DNS switch and verification",
        240,
        None,
    )
    .await
}

pub(super) async fn dns_address(domain: &str) -> anyhow::Result<Option<Ipv4Addr>> {
    #[derive(Deserialize)]
    struct Address {
        ip: Option<Ipv4Addr>,
    }
    let result: Address = run(
        Request::DnsAddress { domain },
        "WebSocket DNS readback",
        25,
        None,
    )
    .await?;
    Ok(result.ip)
}

pub(super) async fn suspend_dns(domain: &str, record: &DnsRecord) -> anyhow::Result<()> {
    acknowledged(
        Request::SuspendDns { domain, record },
        "WebSocket DNS suspension and verification",
        240,
        None,
    )
    .await
}

pub(super) async fn withdraw_candidate_dns(domain: &str, ip: Ipv4Addr) -> anyhow::Result<()> {
    acknowledged(
        Request::WithdrawCandidateDns { domain, ip },
        "Candidate WebSocket DNS withdrawal",
        240,
        None,
    )
    .await
}

pub(super) async fn verify_tls(
    job: &Job,
    domain: &str,
    ip: Ipv4Addr,
    port: u16,
) -> anyhow::Result<()> {
    acknowledged(
        Request::Tls { domain, ip, port },
        "Published WebSocket certificate verification",
        150,
        Some(job),
    )
    .await
}
