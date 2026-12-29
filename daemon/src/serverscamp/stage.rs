use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddrV4};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, anyhow, ensure};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use vpnctl_core::{
    Kernel, PinnedJumpRoute, Protocol, ProtocolId, RenderCtx, Server, ServerId, SshTransport, User,
    UserId,
};

use crate::AppState;
use crate::ssh_subprocess::SubprocessSshTransport;

use super::{
    Job, Phase, active_candidate, candidate_endpoint, check_source_key, original_source, probe,
    replacement_jump_route,
};

const CERT: &str = "/etc/caddy/vpnctl-replacement/fullchain.pem";
const KEY: &str = "/etc/caddy/vpnctl-replacement/key.pem";
const REALITY: &str = "vless+reality";
const XHTTP: &str = "vless+xhttp";
const WS: &str = "vless-ws";
const CREDENTIAL_FILES: [(&str, &str, &str); 3] = [
    ("sing-box", "/etc/sing-box/config.json", "sing-box"),
    ("xray", "/usr/local/etc/xray/config.json", "xray"),
    ("caddy", "/etc/caddy/vlessws-singbox.json", "caddy-vlessws"),
];

const CERT_SETUP: &str = "set -eu
install -d -o root -g caddy -m 0750 /etc/caddy/vpnctl-replacement
install -o root -g caddy -m 0640 /dev/null /etc/caddy/vpnctl-replacement/fullchain.pem.new
install -o root -g caddy -m 0640 /dev/null /etc/caddy/vpnctl-replacement/key.pem.new";

pub(super) async fn validate_source(
    state: &AppState,
    source: &Server,
) -> anyhow::Result<Option<String>> {
    ensure!(
        !state.inv.maintenance_paused(&source.id).await?,
        "Server maintenance is paused."
    );
    ensure!(
        !source.enabled_protocols.is_empty()
            && source
                .enabled_protocols
                .iter()
                .all(|p| matches!(p.0.as_str(), REALITY | XHTTP | WS))
            && source
                .kernels
                .iter()
                .all(|k| matches!(k.0.as_str(), "sing-box" | "xray" | "caddy")),
        "ServersCamp replacement supports REALITY, XHTTP and VLESS WebSocket."
    );
    for server in state.inv.list_servers().await? {
        ensure!(
            state.inv.client_detour_via(&server.id).await?.as_ref() != Some(&source.id),
            "Another node depends on this VPS as a VPN entry."
        );
    }
    ensure!(
        state.inv.client_detour_via(&source.id).await?.is_none(),
        "The source must use a direct client route."
    );
    let denials = state.inv.enabled_protocol_denials(&source.id).await?;
    ensure!(
        !denials.iter().any(|(protocol, users)| {
            matches!(protocol.0.as_str(), XHTTP | WS) && !users.is_empty()
        }),
        "This VPS has XHTTP or WebSocket per-user exceptions that need explicit migration."
    );
    let secrets = state.inv.list_server_secrets(&source.id).await?;
    state
        .registry
        .validate_server(source, &secrets)
        .map_err(|_| anyhow!("The existing protocol settings cannot be rendered."))?;
    if source.enabled_protocols.iter().any(|p| p.0 == WS) {
        let domain = secrets
            .get("vlessws.domain")
            .context("The WebSocket TLS hostname is missing.")?;
        ensure!(
            probe::valid_domain(domain),
            "The WebSocket TLS hostname is invalid."
        );
        Ok(Some(domain.to_owned()))
    } else {
        Ok(None)
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum PinError {
    Unavailable,
    Fatal,
}

impl From<vpnctl_host_fingerprint::Error> for PinError {
    fn from(error: vpnctl_host_fingerprint::Error) -> Self {
        use vpnctl_host_fingerprint::Error;
        match error {
            Error::KeyscanFailed { .. } | Error::KeyscanEmpty { .. } => Self::Unavailable,
            _ => Self::Fatal,
        }
    }
}

pub(super) async fn pin(ip: Ipv4Addr) -> Result<String, PinError> {
    let addr = ip.to_string();
    tokio::task::spawn_blocking(move || vpnctl_host_fingerprint::fetch_via_keyscan(&addr, 22))
        .await
        .map_err(|_| PinError::Fatal)?
        .map_err(PinError::from)
}

pub(super) fn digest(data: &str) -> String {
    format!("{:x}", Sha256::digest(data.as_bytes()))
}

fn probe_user(secret: &str, job: &Job) -> User {
    let value = digest(&format!(
        "vpnctl:serverscamp:probe:v1:{secret}:{}",
        job.create_key
    ));
    User {
        id: UserId(format!("vpnctl-replacement-{}", &value[32..48])),
        uuid: format!(
            "{}-{}-4{}-a{}-{}",
            &value[..8],
            &value[8..12],
            &value[13..16],
            &value[17..20],
            &value[20..32]
        ),
        tuic_password: None,
        wireguard_pubkey: None,
        wireguard_private: None,
        sub_token: None,
        vpn_router_device_id: None,
        disabled: false,
    }
}

struct Prepared<'a> {
    kernel: &'a dyn Kernel,
    protocols: Vec<&'a dyn Protocol>,
    credential_path: &'static str,
    unit: &'static str,
    test: Vec<u8>,
    clean: Vec<u8>,
}

async fn contains_probe(ssh: &dyn SshTransport, path: &str, uuid: &str) -> anyhow::Result<bool> {
    let config = ssh
        .read_file(path)
        .await
        .map_err(|_| anyhow!("The candidate credential configuration could not be read."))?;
    Ok(config
        .windows(uuid.len())
        .any(|part| part == uuid.as_bytes()))
}

async fn stop_for_cleanup(ssh: &dyn SshTransport, path: &str, unit: &str) -> anyhow::Result<()> {
    let remove = if unit == "sing-box" {
        format!(
            "install -o sing-box -g sing-box -m 0600 /dev/null {path}.probe-cleanup
printf '%s\\n' '{{\"inbounds\":[],\"outbounds\":[{{\"type\":\"direct\",\"tag\":\"direct\"}}]}}' > {path}.probe-cleanup
mv -f {path}.probe-cleanup {path}"
        )
    } else {
        format!("rm -f {path}")
    };
    ssh.exec(&format!("set -eu\nsystemctl stop {unit}\n{remove}"))
        .await
        .map_err(|_| {
            anyhow!("Could not stop the candidate {unit} service to revoke probe access.")
        })?;
    Ok(())
}

async fn stop_interrupted_probe(ssh: &dyn SshTransport, uuid: &str) -> anyhow::Result<()> {
    let mut cleanup = Ok(());
    for (_, path, unit) in CREDENTIAL_FILES {
        let result = async {
            let present = ssh
                .exec(&format!("if test -f {path}; then printf present; fi"))
                .await
                .map_err(|_| anyhow!("Could not check for an interrupted VPN probe."))?;
            if present == "present" && contains_probe(ssh, path, uuid).await? {
                stop_for_cleanup(ssh, path, unit).await?;
            } else {
                // A crash can leave the clean file on disk while the service
                // is still running its earlier configuration.
                let action = if present == "present" {
                    "restart"
                } else {
                    "stop"
                };
                ssh.exec(&format!(
                    "if systemctl is-active --quiet {unit}; then systemctl {action} {unit}; fi"
                ))
                .await
                .map_err(|_| {
                    anyhow!("Could not confirm the running {unit} service dropped probe access.")
                })?;
            }
            Ok(())
        }
        .await;
        if result.is_err() {
            cleanup = result;
        }
    }
    cleanup
}

fn candidate_transport(ip: Ipv4Addr, pin: &str) -> SubprocessSshTransport {
    SubprocessSshTransport::new(ip.to_string(), "root", crate::app::deploy_key_path())
        .timeout(Duration::from_secs(240))
        .trusted_fingerprint(Some(pin.into()))
}

pub(super) async fn verify_direct_candidate(
    state: &AppState,
    source: &Server,
    ip: Ipv4Addr,
    pin: &str,
) -> anyhow::Result<()> {
    candidate_transport(ip, pin)
        .timeout(Duration::from_secs(20))
        .exec("true")
        .await
        .map_err(|_| {
            anyhow!("The controller could not reach the pinned candidate over direct SSH.")
        })?;
    let secrets = state.inv.list_server_secrets(&source.id).await?;
    // REALITY and XHTTP declare their public service ports. WebSocket declares
    // the public front port and leaves its loopback backend out.
    let ports = crate::quality_poller::declared_tcp_ports(&state.registry, source, &secrets);
    verify_direct_tcp_ports(ip, ports).await
}

fn forwarding_route(gateway: &Server, target: &Server) -> Option<PinnedJumpRoute> {
    let host = target.address.trim_end_matches('.').to_ascii_lowercase();
    if host == "localhost"
        || host.ends_with(".localhost")
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.to_canonical().is_loopback() || ip.to_canonical().is_unspecified())
    {
        return None;
    }
    replacement_jump_route(target, gateway)
        .filter(|route| route.target_fingerprint != route.jump_fingerprint)
}

async fn authenticates_through(gateway: &Server, target: &Server) -> bool {
    let Some(route) = forwarding_route(gateway, target) else {
        return false;
    };
    check_source_key(target, Some(route)).await.is_ok()
}

#[derive(Deserialize)]
struct GatewayDeployInputs {
    ssh_dependents: Vec<SshDependent>,
}

#[derive(Deserialize)]
struct SshDependent {
    id: ServerId,
    address: String,
    ssh_port: u16,
    ssh_user: String,
    trusted_host_fingerprint: Option<String>,
}

fn ssh_dependent_targets(source: &Server, revision: &str) -> anyhow::Result<Vec<Server>> {
    let GatewayDeployInputs { ssh_dependents } =
        serde_json::from_str(revision).context("The gateway deployment inputs are invalid.")?;
    Ok(ssh_dependents
        .into_iter()
        .map(|dependent| Server {
            id: dependent.id,
            address: dependent.address,
            ssh_port: dependent.ssh_port,
            ssh_user: dependent.ssh_user,
            trusted_host_fingerprint: dependent.trusted_host_fingerprint,
            ..source.clone()
        })
        .collect())
}

async fn gateway_reaches(gateway: &Server, target: &Server) -> bool {
    let Some(route) = replacement_jump_route(target, gateway) else {
        return false;
    };
    check_source_key(target, Some(route)).await.is_ok()
}

pub(super) async fn reachable_gateway_dependents(
    state: &AppState,
    source: &Server,
    revision: &str,
) -> anyhow::Result<Vec<ServerId>> {
    let mut required = Vec::new();
    for dependent in ssh_dependent_targets(source, revision)? {
        let access = state
            .inv
            .ssh_access_for_server(
                &dependent.id,
                chrono::Utc::now(),
                crate::ssh_access::max_age_secs(),
            )
            .await?;
        if access
            .jump
            .is_some_and(|check| check.state == vpnctl_inventory::SshAccessState::Available)
            || gateway_reaches(source, &dependent).await
        {
            required.push(dependent.id);
        }
    }
    Ok(required)
}

pub(super) async fn verify_gateway_candidate(
    state: &AppState,
    job: &Job,
    source: &Server,
    ip: Ipv4Addr,
    pin: &str,
    revision: &str,
) -> anyhow::Result<bool> {
    // Probe the same dependent inputs the cutover transaction will compare.
    let dependents = ssh_dependent_targets(source, revision)?;
    if dependents.is_empty() {
        return Ok(false);
    }

    let gateway = candidate_endpoint(source.clone(), ip, pin);
    let mut verified = false;
    for target in dependents {
        if gateway_reaches(&gateway, &target).await {
            verified |= forwarding_route(&gateway, &target).is_some();
            continue;
        }
        ensure!(
            !job.required_gateway_dependents.contains(&target.id)
                && check_source_key(&target, None).await.is_err()
                && !gateway_reaches(source, &target).await,
            "The candidate cannot forward SSH to a reachable dependent node."
        );
    }
    if !verified {
        // The dependent nodes can also be down. Demonstrate off-host forwarding
        // to another pinned node before publishing this candidate as a gateway.
        for target in state
            .inv
            .list_scheduled_servers()
            .await?
            .iter()
            .filter(|target| target.jump_via.is_none() && target.id != source.id)
        {
            if authenticates_through(&gateway, target).await {
                verified = true;
                break;
            }
        }
    }
    ensure!(
        verified,
        "The candidate could not forward SSH to any other pinned node."
    );
    Ok(true)
}

async fn verify_direct_tcp_ports(ip: Ipv4Addr, ports: BTreeSet<u16>) -> anyhow::Result<()> {
    ensure!(
        !ports.is_empty(),
        "No candidate TCP service ports could be verified."
    );
    for port in ports {
        let target = SocketAddrV4::new(ip, port);
        ensure!(
            tokio::time::timeout(
                Duration::from_secs(3),
                tokio::net::TcpStream::connect(target)
            )
            .await
            .is_ok_and(|result| result.is_ok()),
            "The controller could not reach the candidate directly on TCP port {port}."
        );
    }
    Ok(())
}

async fn staging_source(
    state: &AppState,
    job: &Job,
    ip: Ipv4Addr,
    pin: &str,
) -> anyhow::Result<Server> {
    if job.phase == Phase::Retire {
        active_candidate(state, job, ip, pin).await
    } else {
        original_source(state, job).await
    }
}

pub(super) async fn clouding_key() -> anyhow::Result<(PathBuf, String)> {
    let path = std::env::var_os(super::CLOUDING_BOOTSTRAP_KEY)
        .map(PathBuf::from)
        .context("The Clouding bootstrap key is not configured.")?;
    let metadata = path
        .symlink_metadata()
        .context("The Clouding bootstrap key is unavailable.")?;
    ensure!(
        path.is_absolute() && metadata.is_file() && metadata.permissions().mode() & 0o077 == 0,
        "The Clouding bootstrap key must be an absolute private file."
    );
    let key = tokio::process::Command::new("ssh-keygen")
        .args(["-y", "-P", "", "-f"])
        .arg(&path)
        .stdin(Stdio::null())
        .output()
        .await
        .context("The Clouding bootstrap public key could not be derived.")?;
    let public = std::str::from_utf8(&key.stdout).unwrap_or_default();
    let mut parts = public.split_whitespace();
    ensure!(
        key.status.success() && parts.next() == Some("ssh-rsa"),
        "Clouding bootstrap requires an RSA key."
    );
    let material = parts
        .next()
        .context("The Clouding bootstrap RSA key is empty.")?;
    Ok((path, format!("ssh-rsa {material}")))
}

pub(super) async fn clouding_handoff(job: &Job, ip: Ipv4Addr, pin: &str) -> anyhow::Result<()> {
    let (path, public) = clouding_key().await?;
    ensure!(
        job.bootstrap_key_fingerprint.as_deref() == Some(digest(&public).as_str()),
        "The Clouding bootstrap key changed. Restore the key recorded for this order."
    );
    let ssh = candidate_transport(ip, pin);
    if ssh.exec("true").await.is_err() {
        let deploy_key = crate::ssh_subprocess::read_public_key(&crate::app::deploy_key_path())
            .context("The controller deploy public key is unavailable.")?;
        SubprocessSshTransport::new(ip.to_string(), "root", path)
            .trusted_fingerprint(Some(pin.to_owned()))
            .exec(&crate::wizard_bootstrap::authorized_key_push_cmd(
                &deploy_key,
            ))
            .await
            .map_err(|_| {
                anyhow!("The Clouding bootstrap key could not install the controller deploy key.")
            })?;
        ssh.exec("true").await.map_err(|_| {
            anyhow!("The controller deploy key was not accepted after Clouding bootstrap.")
        })?;
    }
    let material = public
        .strip_prefix("ssh-rsa ")
        .context("The Clouding bootstrap RSA key is invalid.")?;
    ssh.exec(&format!(
        "set -eu; umask 077; file=\"$HOME/.ssh/authorized_keys\"; \
         tmp=$(mktemp \"$HOME/.ssh/.vpnctl-keys.XXXXXX\"); trap 'rm -f -- \"$tmp\"' EXIT; \
         awk -v key={} '$1 != \"ssh-rsa\" || $2 != key' \"$file\" > \"$tmp\"; \
         mv -f -- \"$tmp\" \"$file\"",
        vpnctl_core::shell::single_quote(material),
    ))
    .await
    .map_err(|_| anyhow!("The Clouding bootstrap key could not be retired from the candidate."))?;
    ssh.exec("true").await.map_err(|_| {
        anyhow!("The controller deploy key was not accepted after bootstrap key removal.")
    })?;
    Ok(())
}

pub(super) async fn revoke_probe(secret: &str, job: &Job, ip: Ipv4Addr) -> anyhow::Result<()> {
    let pin = job
        .candidate_pin
        .as_deref()
        .context("Replacement pin is missing.")?;
    let ssh = candidate_transport(ip, pin);
    stop_interrupted_probe(&ssh, &probe_user(secret, job).uuid).await
}

pub(super) async fn prepare(
    state: &AppState,
    job: &Job,
    ip: Ipv4Addr,
    pin: &str,
    published: bool,
) -> anyhow::Result<String> {
    let ssh = candidate_transport(ip, pin);
    ssh.exec("true").await.map_err(|_| {
        anyhow!("The controller deploy key could not authenticate on the candidate.")
    })?;
    let test_user = probe_user(&state.admin_session_secret, job);
    // Stage is durable before any test profile can be installed. On replay
    // stop leftover listeners before any validation can interrupt cleanup.
    stop_interrupted_probe(&ssh, &test_user.uuid).await?;

    let revision = state.inv.deploy_input_revision(&job.source.id).await?;
    let source = staging_source(state, job, ip, pin).await?;
    ensure!(
        validate_source(state, &source).await? == job.ws_domain,
        "The WebSocket hostname changed after planning."
    );
    let server = candidate_endpoint(source, ip, pin);
    let secrets = state.inv.list_server_secrets(&server.id).await?;
    let users = state.inv.users_for_server(&server.id).await?;
    let mut test_users = users.clone();
    test_users.push(test_user.clone());
    let denials = state.inv.enabled_protocol_denials(&server.id).await?;
    let mut known = state.inv.known_user_uuids().await?;
    known.insert(test_user.uuid.clone());
    let reserved = state.inv.get_reserved_ports(&server.id).await?;
    let clean_ctx =
        RenderCtx::with_peers(&server, &secrets, &users).with_protocol_denials(denials.clone());
    let test_ctx =
        RenderCtx::with_peers(&server, &secrets, &test_users).with_protocol_denials(denials);
    let mut prepared = Vec::new();
    for kid in &server.kernels {
        let kernel = state
            .registry
            .kernel(kid)
            .context("An existing kernel is unavailable.")?;
        let protocols: Vec<_> = server
            .enabled_protocols
            .iter()
            .filter(|id| kernel.supported_protocols().contains(id))
            .map(|id| {
                state
                    .registry
                    .protocol(id)
                    .context("An existing protocol is unavailable.")
            })
            .collect::<anyhow::Result<_>>()?;
        if protocols.is_empty() {
            continue;
        }
        let (_, credential_path, unit) = CREDENTIAL_FILES
            .into_iter()
            .find(|(id, _, _)| *id == kid.0)
            .context("Could not identify the candidate credential file.")?;
        kernel
            .ensure_installed(&ssh)
            .await
            .map_err(|_| anyhow!("Installation of {} failed.", kid.0))?;
        let render = |ctx: &RenderCtx<'_>, users: &[User]| -> anyhow::Result<Vec<u8>> {
            let config = kernel.render_config(ctx, users, &protocols).map_err(|_| {
                anyhow!(
                    "The {} candidate configuration could not be rendered.",
                    kid.0
                )
            })?;
            if kid.0 == "caddy" && !published {
                configure_certificate(
                    config,
                    job.ws_domain.as_deref().context("Missing TLS hostname.")?,
                )
            } else {
                Ok(config)
            }
        };
        let clean = render(&clean_ctx, &users)?;
        let test = render(&test_ctx, &test_users)?;
        if kid.0 == "sing-box" {
            vpnctl_kernels::validate_config_excludes_ports(&test, &reserved).map_err(|_| {
                anyhow!("The candidate configuration conflicts with reserved ports.")
            })?;
        }
        prepared.push(Prepared {
            kernel,
            protocols,
            credential_path,
            unit,
            test,
            clean,
        });
    }
    if let Some(host) = job.ws_domain.as_deref().filter(|_| !published) {
        let certificate = probe::stage_certificate(host).await?;
        install_certificate(&ssh, &certificate).await?;
    }
    let mut profiles = Vec::new();
    for id in &server.enabled_protocols {
        let protocol = state
            .registry
            .protocol(id)
            .context("An existing protocol is unavailable.")?;
        profiles.push(
            protocol
                .share_link(&test_ctx, &test_user)
                .map_err(|_| anyhow!("A probe profile could not be rendered."))?,
        );
    }
    let mut touched = 0;
    let verified = async {
        for setup in &prepared {
            let name = setup.kernel.id();
            touched += 1;
            setup
                .kernel
                .apply_config_with_known_users(&ssh, &setup.test, &known)
                .await
                .map_err(|_| {
                    anyhow!(
                        "The {} candidate configuration could not be applied.",
                        name.0
                    )
                })?;
            setup
                .kernel
                .open_firewall(&ssh, &test_ctx, &setup.protocols)
                .await
                .map_err(|_| anyhow!("The {} candidate listener did not open.", name.0))?;
        }
        probe::verify(job, ip, &profiles, published).await
    }
    .await;
    let mut cleanup_error = None;
    for setup in &prepared[..touched] {
        let path = setup.credential_path;
        let unit = setup.unit;
        let cleaned = setup
            .kernel
            .apply_config_with_known_users(&ssh, &setup.clean, &known)
            .await
            .is_ok()
            && contains_probe(&ssh, path, &test_user.uuid)
                .await
                .is_ok_and(|present| !present);
        if !cleaned {
            cleanup_error = Some(match stop_for_cleanup(&ssh, path, unit).await {
                Ok(()) => anyhow!(
                    "The candidate {unit} service was stopped because probe access could not be removed."
                ),
                Err(error) => error,
            });
        }
    }
    if let Some(error) = cleanup_error {
        return Err(error);
    }
    verified?;
    vpnctl_kernels::reconcile_firewall(&ssh, &state.registry, &clean_ctx, &reserved)
        .await
        .map_err(|_| anyhow!("The candidate firewall could not be reconciled."))?;
    ensure!(
        state.inv.deploy_input_revision(&server.id).await? == revision,
        "Node settings changed during deployment. Resume to stage again."
    );
    Ok(digest(&revision))
}

fn configure_certificate(config: Vec<u8>, domain: &str) -> anyhow::Result<Vec<u8>> {
    let text =
        String::from_utf8(config).context("The candidate Caddy configuration is invalid.")?;
    let opening = format!("{domain}:");
    let mut candidate = String::new();
    let mut count = 0;
    let mut in_site = false;
    for line in text.lines() {
        if line.starts_with(&opening) && line.ends_with(" {") {
            count += 1;
            in_site = true;
            candidate.push_str(line);
            candidate.push_str(&format!("\n\ttls {CERT} {KEY}\n"));
        } else if !(in_site && line.trim_start().starts_with("tls ")) {
            candidate.push_str(line);
            candidate.push('\n');
        }
        if line == "}" {
            in_site = false;
        }
    }
    ensure!(
        count == 1,
        "The expected Caddy TLS site is missing or duplicated."
    );
    Ok(candidate.into_bytes())
}

async fn install_certificate(
    ssh: &dyn SshTransport,
    tls: &probe::Certificate,
) -> anyhow::Result<()> {
    ssh.exec(CERT_SETUP)
        .await
        .map_err(|_| anyhow!("Could not prepare the candidate TLS files."))?;
    ssh.upload(&format!("{CERT}.new"), tls.chain.as_bytes())
        .await
        .map_err(|_| anyhow!("Could not upload the candidate TLS chain."))?;
    ssh.upload(&format!("{KEY}.new"), tls.key.as_bytes())
        .await
        .map_err(|_| anyhow!("Could not upload the candidate TLS key."))?;
    ssh.exec(&format!(
        "set -eu; mv -f {CERT}.new {CERT}; mv -f {KEY}.new {KEY}"
    ))
    .await
    .map_err(|_| anyhow!("Could not stage the candidate TLS certificate."))?;
    Ok(())
}

pub(super) async fn finalize_websocket(
    state: &AppState,
    job: &Job,
    ip: Ipv4Addr,
) -> anyhow::Result<()> {
    let Some(host) = job.ws_domain.as_deref() else {
        return Ok(());
    };
    let pin = job
        .candidate_pin
        .as_deref()
        .context("Replacement pin is missing.")?;
    let source = staging_source(state, job, ip, pin).await?;
    let server = candidate_endpoint(source, ip, pin);
    let secrets = state.inv.list_server_secrets(&server.id).await?;
    let users = state.inv.users_for_server(&server.id).await?;
    let ctx = RenderCtx::with_peers(&server, &secrets, &users);
    let caddy = state
        .registry
        .kernel(&vpnctl_core::KernelId("caddy".into()))
        .context("Caddy is unavailable.")?;
    let ws = state
        .registry
        .protocol(&ProtocolId(WS.into()))
        .context("WebSocket is unavailable.")?;
    let config = caddy
        .render_config(&ctx, &users, &[ws])
        .map_err(|_| anyhow!("WebSocket could not return to automatic certificate management."))?;
    let ssh = candidate_transport(ip, pin);
    caddy
        .apply_config(&ssh, &config)
        .await
        .map_err(|_| anyhow!("Could not enable automatic WebSocket certificate renewal."))?;
    if let Err(error) = probe::verify_tls(
        job,
        host,
        ip,
        ws.effective_listen_ports(&secrets)
            .first()
            .context("WebSocket port missing.")?
            .1,
    )
    .await
    {
        let fallback = configure_certificate(config, host)?;
        caddy.apply_config(&ssh, &fallback).await.map_err(|_| {
            anyhow!("WebSocket TLS verification and certificate fallback both failed.")
        })?;
        return Err(error);
    }
    Ok(())
}

pub(super) async fn remove_staged_certificate(job: &Job, ip: Ipv4Addr) -> anyhow::Result<()> {
    if job.ws_domain.is_none() {
        return Ok(());
    }
    let pin = job
        .candidate_pin
        .as_deref()
        .context("Replacement pin is missing.")?;
    candidate_transport(ip, pin)
        .exec(&format!("rm -f {CERT} {KEY}"))
        .await
        .map_err(|_| anyhow!("Could not remove the staged TLS files."))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn gateway_forwarding_proof_requires_an_off_host_ssh_target() {
        let mut gateway = super::super::tests::queued_job().source;
        gateway.trusted_host_fingerprint =
            Some("SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA".into());
        let mut target = gateway.clone();
        target.id.0 = "dependent".into();
        target.trusted_host_fingerprint =
            Some("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBA".into());

        for addr in ["127.0.0.1", "::1", "localhost.", "192.0.2.10"] {
            target.address = addr.into();
            assert!(forwarding_route(&gateway, &target).is_none());
        }

        target.address = "192.0.2.11".into();
        let route = forwarding_route(&gateway, &target).unwrap();
        assert_eq!(route.host, gateway.address);
        assert_ne!(route.target_fingerprint, route.jump_fingerprint);
    }

    #[derive(Debug, Default)]
    struct InterruptedTransport(std::sync::Mutex<Vec<String>>);

    #[async_trait::async_trait]
    impl SshTransport for InterruptedTransport {
        async fn exec(&self, command: &str) -> vpnctl_core::Result<String> {
            self.0.lock().unwrap().push(command.into());
            Ok(if command.contains("test -f /etc/sing-box/config.json") {
                "present".into()
            } else {
                String::new()
            })
        }

        async fn exec_unprivileged(&self, command: &str) -> vpnctl_core::Result<String> {
            self.exec(command).await
        }

        async fn upload(&self, _: &str, _: &[u8]) -> vpnctl_core::Result<()> {
            Ok(())
        }

        async fn read_file(&self, _: &str) -> vpnctl_core::Result<Vec<u8>> {
            Ok(b"{}".to_vec())
        }
    }

    #[tokio::test]
    async fn direct_verification_requires_every_declared_tcp_port() {
        let ip = Ipv4Addr::LOCALHOST;
        let error = verify_direct_tcp_ports(ip, BTreeSet::new())
            .await
            .unwrap_err();
        assert_eq!(
            error.to_string(),
            "No candidate TCP service ports could be verified."
        );

        let listening = tokio::net::TcpListener::bind(SocketAddrV4::new(ip, 0))
            .await
            .unwrap();
        let blocked = tokio::net::TcpSocket::new_v4().unwrap();
        blocked.bind(SocketAddrV4::new(ip, 0).into()).unwrap();
        let open_port = listening.local_addr().unwrap().port();
        let blocked_port = blocked.local_addr().unwrap().port();

        verify_direct_tcp_ports(ip, BTreeSet::from([open_port]))
            .await
            .unwrap();
        let error = verify_direct_tcp_ports(ip, BTreeSet::from([open_port, blocked_port]))
            .await
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains(&format!("TCP port {blocked_port}"))
        );
    }

    #[tokio::test]
    async fn interruption_after_writing_clean_file_reloads_the_service() {
        let ssh = InterruptedTransport::default();
        stop_interrupted_probe(&ssh, "12345678-1234-4234-8234-123456789abc")
            .await
            .unwrap();
        let commands = ssh.0.lock().unwrap();
        assert!(
            commands
                .iter()
                .any(|command| command.contains("systemctl restart sing-box"))
        );
    }

    #[test]
    fn staged_tls_only_overrides_the_selected_virtual_host() {
        let original = b"====FILE: /etc/caddy/Caddyfile ====\n{\n}\nfixture.example:8443 {\n\ttls admin@example.invalid\n\tencode\n}\n====FILE: /etc/caddy/vlessws-singbox.json ====\n{}\n";
        let result =
            String::from_utf8(configure_certificate(original.to_vec(), "fixture.example").unwrap())
                .unwrap();
        assert!(result.contains(&format!(
            "fixture.example:8443 {{\n\ttls {CERT} {KEY}\n\tencode"
        )));
        assert!(result.contains("====FILE: /etc/caddy/vlessws-singbox.json ====\n{}\n"));
        assert!(!result.contains("admin@example.invalid"));
        assert!(configure_certificate(original.to_vec(), "mismatch.example").is_err());
    }

    #[test]
    fn certificate_staging_command_creates_restricted_files() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("tls");
        let setup = CERT_SETUP
            .replace("-o root -g caddy ", "")
            .replace("/etc/caddy/vpnctl-replacement", path.to_str().unwrap());
        let result = std::process::Command::new("sh")
            .args(["-c", &setup])
            .output()
            .unwrap();
        assert!(result.status.success());
        for name in ["fullchain.pem.new", "key.pem.new"] {
            let file = path.join(name).metadata().unwrap();
            assert!(file.is_file());
            assert_eq!(file.permissions().mode() & 0o777, 0o640);
        }
    }
}
