use std::io::Write;
use std::path::PathBuf;

use crate::registry;
use crate::ui;
use vpnctl_core::{KernelId, Protocol, Registry, RenderCtx, ServerId};
use vpnctl_inventory::SqliteInventory;

pub(crate) async fn run(
    server: &str,
    kernel_filter: Option<&str>,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;
    let reg = registry::build()?;
    let sid = ServerId(server.to_string());
    render_server_configs(
        &inv,
        &reg,
        &sid,
        kernel_filter,
        &mut std::io::stdout(),
        &mut std::io::stderr(),
    )
    .await
}

pub(crate) async fn render_server_configs<W1: Write, W2: Write>(
    inv: &SqliteInventory,
    reg: &Registry,
    sid: &ServerId,
    kernel_filter: Option<&str>,
    stdout: &mut W1,
    stderr: &mut W2,
) -> anyhow::Result<()> {
    let server_row = inv
        .get_server(sid)
        .await?
        .ok_or_else(|| anyhow::anyhow!("server not in inventory: {}", sid.0))?;

    let secrets = inv.list_server_secrets(sid).await?;

    reg.validate_server(&server_row, &secrets)?;

    let target_kid: KernelId = match kernel_filter {
        Some(k_str) => {
            let kid = KernelId(k_str.to_string());
            if reg.kernel(&kid).is_none() {
                anyhow::bail!("kernel not registered: {k_str}");
            }
            if !server_row.kernels.contains(&kid) {
                let available = if server_row.kernels.is_empty() {
                    "none".to_string()
                } else {
                    server_row
                        .kernels
                        .iter()
                        .map(|k| k.0.as_str())
                        .collect::<Vec<_>>()
                        .join(", ")
                };
                anyhow::bail!(
                    "server '{}' does not use kernel '{k_str}' (configured kernels: {available})",
                    sid.0
                );
            }
            kid
        }
        None => match server_row.kernels.as_slice() {
            [] => anyhow::bail!("server '{}' has no configured kernels", sid.0),
            [single] => single.clone(),
            _ => {
                let kernels_str = server_row
                    .kernels
                    .iter()
                    .map(|k| k.0.as_str())
                    .collect::<Vec<_>>()
                    .join(", ");
                anyhow::bail!(
                    "server '{}' has multiple kernels ({kernels_str}); specify which kernel to render with --kernel <name>",
                    sid.0
                );
            }
        },
    };

    let kernel = reg
        .kernel(&target_kid)
        .ok_or_else(|| anyhow::anyhow!("kernel not registered: {target_kid}"))?;

    let users = inv.users_for_server(sid).await?;
    let ctx = RenderCtx::with_peers(&server_row, &secrets, &users)
        .with_wg_octets(inv.wg_octets_for_server(sid).await?)
        .with_protocol_denials(inv.enabled_protocol_denials(sid).await?);

    let supported = kernel.supported_protocols();
    let protocols: Vec<&dyn Protocol> = server_row
        .enabled_protocols
        .iter()
        .filter(|pid| supported.contains(pid))
        .map(|pid| {
            reg.protocol(pid)
                .ok_or_else(|| anyhow::anyhow!("protocol not registered: {pid}"))
        })
        .collect::<anyhow::Result<_>>()?;

    if protocols.is_empty() {
        writeln!(
            stderr,
            "# === kernel: {target_kid} (no enabled_protocols this kernel can render — skipped) ==="
        )?;
        return Ok(());
    }

    writeln!(stderr, "# === kernel: {target_kid} ===")?;
    let filtered_users;
    let deploy_users = if kernel.id().0 == "dnstt" {
        filtered_users = inv
            .users_for_server_protocol(sid, &vpnctl_core::ProtocolId("dnstt".into()))
            .await?;
        filtered_users.as_slice()
    } else {
        users.as_slice()
    };
    let bytes = kernel.render_config(&ctx, deploy_users, &protocols)?;
    stdout.write_all(&bytes)?;
    if !bytes.ends_with(b"\n") {
        writeln!(stdout)?;
    }
    Ok(())
}
