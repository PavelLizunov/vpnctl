mod collectors;
mod compat;
mod routes;

#[cfg(test)]
mod tests;

pub(crate) use self::collectors::{
    NINITUX_QUOTE, collect_extra_protocol_uris, collect_vless_uris_for_user, relabel_uri_fragment,
};
pub(crate) use self::compat::*;
pub(crate) use self::routes::*;
