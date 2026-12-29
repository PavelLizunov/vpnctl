use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use tokio_stream::StreamExt as _;
use vpnctl_core::{KernelId, PinnedJumpRoute, ProtocolId, Server, ServerId, SshTransport};
use vpnctl_inventory::SqliteInventoryError;

use crate::AppState;
use crate::ssh_subprocess::{SubprocessSshTransport, read_public_key};
use crate::wizard_bootstrap::{
    BootstrapEvent, PINNED_DEPLOY_CONFLICT, PINNED_DEPLOY_STORAGE, authorized_key_push_cmd,
    run_pinned_redeploy, same_server_configuration,
};

use super::order::{
    OrderApproval, OrderPlatform, ProviderKind, ProviderResource, SshReady, StepError,
};

const CLOUDING_BOOTSTRAP_KEY: &str = "VPNCTLD_CLOUDING_BOOTSTRAP_KEY";
const SSH_TIMEOUT: Duration = Duration::from_secs(20);

pub(super) struct Platform<'a>(pub(super) &'a AppState);

pub(crate) fn deploy_public_key() -> Result<String, StepError> {
    read_public_key(&crate::app::deploy_key_path()).map_err(|_| StepError::SshKeyChanged)
}

fn public_key_fingerprint(blob: &str) -> Option<String> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(blob)
        .ok()?;
    if bytes.is_empty() {
        return None;
    }
    let digest = base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(bytes));
    Some(format!("SHA256:{digest}"))
}

fn controller_key_fingerprint() -> Result<String, StepError> {
    let public = deploy_public_key()?;
    let mut fields = public.split_ascii_whitespace();
    if fields.next() != Some("ssh-ed25519") {
        return Err(StepError::SshKeyChanged);
    }
    fields
        .next()
        .and_then(public_key_fingerprint)
        .ok_or(StepError::SshKeyChanged)
}

pub(super) async fn pinned_gateway(state: &AppState, id: &ServerId) -> Result<Server, StepError> {
    if !matches!(state.inv.maintenance_paused(id).await, Ok(false)) {
        return Err(StepError::SshUnavailable);
    }
    state
        .inv
        .get_server(id)
        .await
        .ok()
        .flatten()
        .filter(|server| {
            server.jump_via.is_none()
                && server
                    .trusted_host_fingerprint
                    .as_deref()
                    .is_some_and(vpnctl_host_fingerprint::validate_shape)
        })
        .ok_or(StepError::SshUnavailable)
}

fn transport(ip: Ipv4Addr, key: PathBuf, pin: &str) -> SubprocessSshTransport {
    SubprocessSshTransport::new(ip.to_string(), "root", key)
        .trusted_fingerprint(Some(pin.to_owned()))
}

fn jump_route(host: &Server, target_pin: &str) -> Result<PinnedJumpRoute, StepError> {
    Ok(PinnedJumpRoute {
        host: host.address.clone(),
        user: host.ssh_user.clone(),
        port: host.ssh_port,
        jump_fingerprint: host
            .trusted_host_fingerprint
            .as_deref()
            .and_then(vpnctl_host_fingerprint::canonicalize_sha256)
            .ok_or(StepError::SshUnavailable)?,
        target_fingerprint: target_pin.to_owned(),
    })
}

fn gateway_transport(gateway: &Server) -> SubprocessSshTransport {
    SubprocessSshTransport::new(
        &gateway.address,
        &gateway.ssh_user,
        crate::app::deploy_key_path(),
    )
    .port(gateway.ssh_port)
    .trusted_fingerprint(gateway.trusted_host_fingerprint.clone())
    .timeout(SSH_TIMEOUT)
}

async fn find_host_key(ip: Ipv4Addr, gateway: Option<&Server>) -> Result<String, StepError> {
    if let Some(gateway) = gateway {
        let lines = gateway_transport(gateway)
            .exec(&format!("ssh-keyscan -T 5 -t ed25519 {ip}"))
            .await
            .map_err(|_| StepError::SshUnavailable)?;
        let key =
            vpnctl_host_fingerprint::pick_key_line(&lines).ok_or(StepError::SshUnavailable)?;
        let mut fields = key.split_ascii_whitespace();
        let ip = ip.to_string();
        if fields.next() != Some(ip.as_str()) || fields.next() != Some("ssh-ed25519") {
            return Err(StepError::SshUnavailable);
        }
        return fields
            .next()
            .and_then(public_key_fingerprint)
            .ok_or(StepError::SshUnavailable);
    }
    tokio::task::spawn_blocking(move || {
        vpnctl_host_fingerprint::fetch_via_keyscan(&ip.to_string(), 22)
    })
    .await
    .ok()
    .and_then(Result::ok)
    .ok_or(StepError::SshUnavailable)
}

pub(crate) fn clouding_bootstrap_path() -> Result<PathBuf, StepError> {
    let path = std::env::var_os(CLOUDING_BOOTSTRAP_KEY)
        .map(PathBuf::from)
        .ok_or(StepError::CredentialUnavailable)?;
    let metadata = path
        .symlink_metadata()
        .map_err(|_| StepError::CredentialUnavailable)?;
    if !path.is_absolute() || !metadata.is_file() || metadata.permissions().mode() & 0o077 != 0 {
        return Err(StepError::CredentialUnavailable);
    }
    Ok(path)
}

pub(crate) async fn clouding_public_key(path: &Path) -> Result<String, StepError> {
    let mut keygen = tokio::process::Command::new("ssh-keygen");
    keygen
        .args(["-y", "-P", "", "-f"])
        .arg(path)
        .stdin(std::process::Stdio::null())
        .kill_on_drop(true);
    let output = tokio::time::timeout(SSH_TIMEOUT, keygen.output())
        .await
        .map_err(|_| StepError::TimedOut)?
        .map_err(|_| StepError::CredentialUnavailable)?;
    let raw = std::str::from_utf8(&output.stdout).map_err(|_| StepError::CredentialUnavailable)?;
    let mut fields = raw.split_ascii_whitespace();
    if !output.status.success() || fields.next() != Some("ssh-rsa") {
        return Err(StepError::CredentialUnavailable);
    }
    let blob = fields.next().ok_or(StepError::CredentialUnavailable)?;
    Ok(format!("ssh-rsa {blob}"))
}

fn normalized_hoster(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Clouding => "clouding",
        ProviderKind::Serverspace => "serverspace",
    }
}

#[async_trait]
impl OrderPlatform for Platform<'_> {
    async fn ssh_key_fingerprint(&self) -> Result<String, StepError> {
        controller_key_fingerprint()
    }

    async fn verify_approval(&self, approval: &OrderApproval) -> Result<(), StepError> {
        if let Some(id) = &approval.ssh_jump {
            let gateway = pinned_gateway(self.0, id).await?;
            gateway_transport(&gateway)
                .exec("true")
                .await
                .map_err(|_| StepError::SshUnavailable)?;
        }
        Ok(())
    }

    async fn verify_ssh(
        &self,
        approval: &OrderApproval,
        resource: &ProviderResource,
    ) -> Result<SshReady, StepError> {
        let ip = resource.public_ipv4.ok_or(StepError::SshUnavailable)?;
        let gateway = match &approval.ssh_jump {
            Some(id) => Some(pinned_gateway(self.0, id).await?),
            None => None,
        };
        let pin = find_host_key(ip, gateway.as_ref()).await?;
        let route = gateway.as_ref().map(|g| jump_route(g, &pin)).transpose()?;
        let ssh = transport(ip, crate::app::deploy_key_path(), &pin)
            .timeout(SSH_TIMEOUT)
            .with_jump(route.clone());
        if ssh.exec("true").await.is_err() {
            if gateway.is_some() || approval.provider != ProviderKind::Clouding {
                return Err(StepError::SshUnavailable);
            }
            let public_key = deploy_public_key()?;
            transport(ip, clouding_bootstrap_path()?, &pin)
                .timeout(SSH_TIMEOUT)
                .exec(&authorized_key_push_cmd(&public_key))
                .await
                .map_err(|_| StepError::SshUnavailable)?;
            ssh.exec("true")
                .await
                .map_err(|_| StepError::SshUnavailable)?;
        }
        Ok(SshReady {
            host_key: pin,
            route,
        })
    }

    async fn register(
        &self,
        id: &ServerId,
        approval: &OrderApproval,
        resource: &ProviderResource,
        ssh: &SshReady,
    ) -> Result<(), StepError> {
        let ip = resource.public_ipv4.ok_or(StepError::SshUnavailable)?;
        if !vpnctl_host_fingerprint::validate_shape(&ssh.host_key) {
            return Err(StepError::SshUnavailable);
        }
        let expected = expected_server(id, approval, ip, &ssh.host_key);
        if let Some(server) = self
            .0
            .inv
            .get_server(id)
            .await
            .map_err(|_| StepError::RegistrationFailed)?
        {
            return verify_registration(&server, &expected);
        }
        match crate::boosty_bandwidth::register_new_unlisted_server(
            &self.0.inv,
            &expected,
            &self.0.boosty_roster_url,
        )
        .await
        {
            Ok(_) => Ok(()),
            Err(SqliteInventoryError::AlreadyExists(_)) => self
                .0
                .inv
                .get_server(id)
                .await
                .map_err(|_| StepError::RegistrationFailed)?
                .as_ref()
                .ok_or(StepError::InventoryConfigurationConflict)
                .and_then(|server| verify_registration(server, &expected)),
            Err(_) => Err(StepError::RegistrationFailed),
        }
    }

    async fn deploy(
        &self,
        id: &ServerId,
        approval: &OrderApproval,
        resource: &ProviderResource,
        ssh: &SshReady,
    ) -> Result<(), StepError> {
        let state = self.0;
        let server = state
            .inv
            .get_server(id)
            .await
            .map_err(|_| StepError::RegistrationFailed)?
            .ok_or(StepError::InventoryConfigurationConflict)?;
        let ip = resource.public_ipv4.ok_or(StepError::SshUnavailable)?;
        verify_registration(&server, &expected_server(id, approval, ip, &ssh.host_key))?;
        let gateway = if let Some(id) = &server.jump_via {
            state
                .inv
                .get_server(id)
                .await
                .map_err(|_| StepError::RegistrationFailed)?
        } else {
            None
        };
        let jump = vpnctl_inventory::jump_resolver::resolve_jump_host(&server, gateway.as_ref())
            .map_err(|_| StepError::InventoryConfigurationConflict)?;
        if jump != ssh.route {
            return Err(StepError::InventoryConfigurationConflict);
        }
        let path = crate::app::deploy_key_path();
        let transport = transport(ip, path.clone(), &ssh.host_key).with_jump(jump);
        let events = run_pinned_redeploy(
            server,
            state.inv.clone(),
            Arc::clone(&state.registry),
            path,
            Arc::new(transport),
        );
        tokio::pin!(events);
        while let Some(event) = events.next().await {
            match event {
                BootstrapEvent::Ok { .. } => return Ok(()),
                BootstrapEvent::Error {
                    phase: PINNED_DEPLOY_CONFLICT,
                    ..
                } => {
                    return Err(StepError::InventoryConfigurationConflict);
                }
                BootstrapEvent::Error {
                    phase: PINNED_DEPLOY_STORAGE,
                    ..
                } => {
                    return Err(StepError::RegistrationFailed);
                }
                BootstrapEvent::Error { .. } => return Err(StepError::DeploymentFailed),
                BootstrapEvent::Step { .. } => {}
            }
        }
        Err(StepError::DeploymentFailed)
    }
}

fn expected_server(
    id: &ServerId,
    approval: &OrderApproval,
    ip: Ipv4Addr,
    host_key: &str,
) -> Server {
    Server {
        id: id.clone(),
        address: ip.to_string(),
        ssh_port: 22,
        ssh_user: "root".into(),
        kernels: vec![KernelId("sing-box".into())],
        enabled_protocols: vec![ProtocolId("vless+reality".into())],
        trusted_host_fingerprint: Some(host_key.into()),
        hoster: normalized_hoster(approval.provider).into(),
        jump_via: approval.ssh_jump.clone(),
        usage_coefficient: 1.0,
    }
}

fn verify_registration(server: &Server, expected: &Server) -> Result<(), StepError> {
    if !same_server_configuration(server, expected) {
        return Err(StepError::InventoryConfigurationConflict);
    }
    Ok(())
}
