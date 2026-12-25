use crate::ui;
use serde_json::json;
use std::path::PathBuf;
use vpnctl_core::{Protocol, RenderCtx, ServerId};
use vpnctl_inventory::{NodeOperationLock, SqliteInventory};
use vpnctl_ssh::SubprocessSshTransport;

pub(crate) async fn run(
    server_id: &str,
    ssh_key: Option<PathBuf>,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let sid = ServerId(server_id.to_string());
    let server = inv
        .get_server(&sid)
        .await?
        .ok_or_else(|| anyhow::anyhow!("no such server: {server_id}"))?;
    let _operation_lock = NodeOperationLock::try_acquire(&server.id.0)?
        .ok_or_else(|| anyhow::anyhow!("server '{}' is busy with deploy/update", server.id))?;

    let registry = crate::registry::build()?;
    let secrets = inv.list_server_secrets(&sid).await?;
    registry.validate_server(&server, &secrets)?;

    if server.kernels.is_empty() {
        anyhow::bail!("server '{}' has no kernels declared", server.id);
    }
    println!("→ bootstrapping per-protocol server secrets (idempotent)");
    let (_, minted) = vpnctl_inventory::bootstrap_server_secrets(&inv, &server, &registry)
        .await
        .map_err(|e| anyhow::anyhow!("secret bootstrap failed: {e}"))?;
    for label in &minted {
        println!("  minted {label}");
    }

    inv.wg_octets_for_server(&sid).await?;
    let deploy_revision = inv.deploy_input_revision(&sid).await?;
    let server = inv
        .get_server(&sid)
        .await?
        .ok_or_else(|| anyhow::anyhow!("server was removed before deploy: {server_id}"))?;
    let secrets = inv.list_server_secrets(&sid).await?;
    let users = inv.users_for_server(&sid).await?;
    let wg_octets = inv.wg_octets_for_server(&sid).await?;
    registry.validate_server(&server, &secrets)?;
    if server.kernels.is_empty() {
        anyhow::bail!("server '{}' has no kernels declared", server.id);
    }
    inv.assert_no_uuid_collisions(&sid).await?;
    if inv.deploy_input_revision(&sid).await? != deploy_revision {
        anyhow::bail!("inventory changed while preparing deploy; retry");
    }

    let kernels: Vec<&dyn vpnctl_core::Kernel> = server
        .kernels
        .iter()
        .map(|kid| {
            registry
                .kernel(kid)
                .ok_or_else(|| anyhow::anyhow!("kernel not registered: {kid}"))
        })
        .collect::<anyhow::Result<_>>()?;

    let key_path = resolve_key_path(ssh_key)?;
    println!(
        "→ connecting to {}@{}:{} (key {})",
        server.ssh_user,
        server.address,
        server.ssh_port,
        key_path.display()
    );
    let jump = inv.resolve_jump_host(&server).await?;
    let fingerprint = if let Some(value) = server.trusted_host_fingerprint.clone() {
        Some(value)
    } else if jump.is_none() {
        let observed =
            vpnctl_host_fingerprint::fetch_via_keyscan(&server.address, server.ssh_port)?;
        crate::cmd::server::save_fingerprint(&inv, &server, &observed, "ssh-keyscan").await?;
        println!("  TOFU: stored host fingerprint {observed}");
        Some(observed)
    } else {
        None
    };
    let ssh = SubprocessSshTransport::new(&server.address, &server.ssh_user, key_path)
        .port(server.ssh_port)
        .trusted_fingerprint(fingerprint)
        .with_jump(jump);

    let retired = inv.retired_server_kernels(&sid).await?;
    vpnctl_kernels::reconcile_disabled_kernels(&registry, &server, &retired, &ssh).await?;

    let ctx = RenderCtx::with_peers(&server, &secrets, &users)
        .with_wg_octets(wg_octets)
        .with_protocol_denials(inv.enabled_protocol_denials(&sid).await?);
    let known_user_uuids = inv.known_user_uuids().await?;

    let mut total_config_bytes = 0usize;
    let mut rendered_kernels: Vec<String> = Vec::new();
    for k in &kernels {
        let supported = k.supported_protocols();
        let protocols_for_k: Vec<&dyn Protocol> = server
            .enabled_protocols
            .iter()
            .filter(|pid| supported.contains(pid))
            .map(|pid| {
                registry
                    .protocol(pid)
                    .ok_or_else(|| anyhow::anyhow!("protocol not registered: {pid}"))
            })
            .collect::<anyhow::Result<_>>()?;
        if protocols_for_k.is_empty()
            && !(k.id().0 == "sing-box"
                && vpnctl_kernels::SingBox::has_live_trusttunnel_or_mieru(&ssh).await?)
        {
            println!("→ disabled {} (no enabled protocols)", k.id());
            continue;
        }
        println!("→ ensuring kernel '{}' is installed", k.id());
        k.ensure_installed(&ssh).await?;
        println!(
            "→ rendering config for {} ({} users × {} protocols)",
            k.id(),
            users.len(),
            protocols_for_k.len()
        );
        let filtered_users;
        let deploy_users = if k.id().0 == "dnstt" {
            filtered_users = inv
                .users_for_server_protocol(&sid, &vpnctl_core::ProtocolId("dnstt".into()))
                .await?;
            filtered_users.as_slice()
        } else {
            users.as_slice()
        };
        let config = k.render_config(&ctx, deploy_users, &protocols_for_k)?;
        if k.id().0 == "sing-box" {
            let reserved = inv.get_reserved_ports(&server.id).await?;
            vpnctl_kernels::validate_config_excludes_ports(&config, &reserved)?;
        }
        println!(
            "→ uploading and restarting {} ({} bytes)",
            k.id(),
            config.len()
        );
        k.apply_config_with_known_users(&ssh, &config, &known_user_uuids)
            .await?;
        if let Err(e) = k.open_firewall(&ssh, &ctx, &protocols_for_k).await {
            anyhow::bail!("{}: open_firewall failed: {e}", k.id());
        }
        vpnctl_inventory::bootstrap::refresh_deployed_server_secrets(&inv, *k, &ssh, &ctx, "cli")
            .await
            .map_err(|e| anyhow::anyhow!("{}: {e}", k.id()))?;
        total_config_bytes += config.len();
        rendered_kernels.push(k.id().0);
    }

    let reserved = inv.get_reserved_ports(&sid).await?;
    let firewall_warning = if inv.deploy_input_revision(&sid).await? == deploy_revision {
        vpnctl_kernels::reconcile_firewall(&ssh, &registry, &ctx, &reserved)
            .await
            .map_err(|e| anyhow::anyhow!("firewall cleanup failed: {e}"))?
    } else {
        None
    };
    if let Some(warning) = &firewall_warning {
        println!("⚠ {warning}");
    }

    let payload = json!({
        "users": users.len(),
        "protocols": server.enabled_protocols.iter().map(|p| p.0.as_str()).collect::<Vec<_>>(),
        "kernels_rendered": rendered_kernels,
        "firewall_warning": firewall_warning,
        "config_bytes_total": total_config_bytes,
        "inputs_changed": false,
    });
    let audit_action = if rendered_kernels.is_empty() && !server.enabled_protocols.is_empty() {
        inv.audit(
            "cli",
            "server.deploy.skipped",
            Some(server_id),
            Some(&payload),
        )
        .await?;
        "server.deploy.skipped"
    } else if inv
        .audit_deploy_if_revision("cli", &sid, &deploy_revision, &payload)
        .await?
    {
        "server.deploy"
    } else {
        "server.deploy.stale"
    };

    if audit_action != "server.deploy" {
        anyhow::bail!(if audit_action == "server.deploy.stale" {
            "inventory changed during deploy; the server remains pending — deploy again"
        } else {
            "deploy skipped — no kernel config was applied"
        });
    }

    println!("✔ deploy complete");
    Ok(())
}

pub(crate) fn resolve_key_path(flag: Option<PathBuf>) -> anyhow::Result<PathBuf> {
    resolve_key_path_inner(flag, default_key_path()?)
}

fn resolve_key_path_inner(flag: Option<PathBuf>, default: PathBuf) -> anyhow::Result<PathBuf> {
    if let Some(p) = flag {
        return Ok(p);
    }
    if !default.exists() {
        anyhow::bail!(
            "default SSH key '{}' not found — pass --key <path> \
             (note: under sudo $HOME is /root, so the default differs from your login shell)",
            default.display()
        );
    }
    Ok(default)
}

pub(crate) fn default_key_path() -> anyhow::Result<PathBuf> {
    let home = dirs::home_dir().ok_or_else(|| anyhow::anyhow!("cannot resolve $HOME"))?;
    Ok(home.join(".ssh/id_ed25519"))
}
