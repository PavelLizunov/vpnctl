use std::borrow::Cow;
use std::net::Ipv6Addr;

pub fn host_for_url(addr: &str) -> Cow<'_, str> {
    if addr.parse::<Ipv6Addr>().is_ok() {
        Cow::Owned(format!("[{addr}]"))
    } else {
        Cow::Borrowed(addr)
    }
}
