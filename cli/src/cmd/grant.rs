use crate::ui;
use std::path::PathBuf;
use vpnctl_core::{ProtocolId, ServerId, UserId};
use vpnctl_inventory::SqliteInventory;

pub(crate) async fn run_grant(
    user: &str,
    server: &str,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let uid = UserId(user.to_string());
    let sid = ServerId(server.to_string());

    if inv.get_user(&uid).await?.is_none() {
        return Err(anyhow::anyhow!("no such user: {user}"));
    }
    if inv.get_server(&sid).await?.is_none() {
        return Err(anyhow::anyhow!("no such server: {server}"));
    }

    inv.grant_audited(&uid, &sid, "cli", "cli").await?;
    println!("granted '{user}' access to '{server}'");
    Ok(())
}

pub(crate) async fn run_revoke(
    user: &str,
    server: &str,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let uid = UserId(user.to_string());
    let sid = ServerId(server.to_string());
    inv.revoke_audited(&uid, &sid, "cli", "cli").await?;
    println!("revoked '{user}' from '{server}'");
    Ok(())
}

pub(crate) async fn run_protocol_disable(
    user: &str,
    server: &str,
    protocol: &str,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let uid = UserId(user.to_string());
    let sid = ServerId(server.to_string());
    let pid = ProtocolId(protocol.to_string());

    if inv.get_user(&uid).await?.is_none() {
        return Err(anyhow::anyhow!("no such user: {user}"));
    }
    if inv.get_server(&sid).await?.is_none() {
        return Err(anyhow::anyhow!("no such server: {server}"));
    }

    inv.set_grant_protocol_override(&uid, &sid, &pid, true)
        .await?;
    println!("disabled protocol '{protocol}' for '{user}' on '{server}'");
    Ok(())
}

pub(crate) async fn run_protocol_enable(
    user: &str,
    server: &str,
    protocol: &str,
    db_flag: Option<PathBuf>,
) -> anyhow::Result<()> {
    let db_path = ui::resolve_db_path(db_flag)?;
    let inv = SqliteInventory::open(&db_path).await?;

    let uid = UserId(user.to_string());
    let sid = ServerId(server.to_string());
    let pid = ProtocolId(protocol.to_string());

    if inv.get_user(&uid).await?.is_none() {
        return Err(anyhow::anyhow!("no such user: {user}"));
    }
    if inv.get_server(&sid).await?.is_none() {
        return Err(anyhow::anyhow!("no such server: {server}"));
    }

    inv.set_grant_protocol_override(&uid, &sid, &pid, false)
        .await?;
    println!("enabled protocol '{protocol}' for '{user}' on '{server}'");
    Ok(())
}
