use vpnctl_core::{CoreError, RenderCtx, Result, User};

const MAX_HOST_OCTET: u16 = 254;

pub(crate) fn peer_octet_in_slash24(
    ctx: &RenderCtx<'_>,
    user: &User,
    base_octet: u16,
) -> Result<u16> {
    if let Some(octets) = &ctx.wg_octets {
        let octet = octets.get(&user.id).copied().ok_or_else(|| {
            CoreError::Render(format!(
                "missing persisted WireGuard address for user '{}' on server '{}'",
                user.id.0, ctx.server.id.0
            ))
        })?;
        if !(2..=MAX_HOST_OCTET).contains(&octet) {
            return Err(CoreError::Render(format!(
                "WireGuard /24 address overflow: invalid octet {octet} for user '{}'",
                user.id.0
            )));
        }
        return Ok(octet);
    }
    if ctx.peers.is_empty() {
        return Ok(base_octet);
    }
    let idx = ctx
        .peers
        .iter()
        .position(|u| u.id == user.id)
        .ok_or_else(|| {
            CoreError::Render(format!(
                "user '{}' not present in granted-peers list of {} peers — \
                 caller likely built RenderCtx for the wrong server or the \
                 grant was revoked mid-render",
                user.id.0,
                ctx.peers.len()
            ))
        })?;
    let octet = base_octet.saturating_add(u16::try_from(idx).unwrap_or(u16::MAX));
    if octet > MAX_HOST_OCTET {
        return Err(CoreError::Render(format!(
            "/24 has only {} peer slots; user '{}' index {idx} would overflow",
            MAX_HOST_OCTET - base_octet + 1,
            user.id.0
        )));
    }
    Ok(octet)
}
