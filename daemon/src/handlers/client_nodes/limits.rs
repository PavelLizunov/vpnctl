use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::rate_limit::RateLimiter;

const MAX_IP_BUCKETS: usize = 4096;
const MAX_CREDENTIAL_BUCKETS: usize = 4096;
const WINDOW: Duration = Duration::from_secs(60);
const IDLE_TTL: Duration = Duration::from_secs(3600);

struct Bucket {
    owner: Weak<RateLimiter>,
    used: u32,
    started: Instant,
    touched: Instant,
}

#[derive(Default)]
struct PollLimits {
    anonymous_ips: HashMap<(usize, [u8; 32]), Bucket>,
    credentials: HashMap<(usize, [u8; 32]), Bucket>,
}

impl PollLimits {
    fn acquire(
        &mut self,
        owner: &Arc<RateLimiter>,
        namespace: &[u8],
        key: [u8; 32],
        capacity: u32,
    ) -> Result<(), u64> {
        let now = Instant::now();
        let anonymous = matches!(
            namespace,
            b"nodes:ip"
                | b"nina:ip"
                | b"vpnrouter:assistant:ip"
                | b"vpnrouter:probes:ip"
                | b"vpnrouter:source-diagnosis:ip"
                | b"suflyor:assistant:ip"
                | b"p100:meta:ip"
                | b"p100:inference:ip"
        );
        let (buckets, max_buckets) = if anonymous {
            (&mut self.anonymous_ips, MAX_IP_BUCKETS)
        } else {
            (&mut self.credentials, MAX_CREDENTIAL_BUCKETS)
        };
        buckets.retain(|_, bucket| {
            bucket.owner.strong_count() > 0
                && if anonymous {
                    now.duration_since(bucket.started) < WINDOW
                } else {
                    now.duration_since(bucket.touched) < IDLE_TTL
                }
        });
        let key = (Arc::as_ptr(owner) as usize, key);
        if buckets.len() >= max_buckets && !buckets.contains_key(&key) {
            if !anonymous {
                return Err(WINDOW.as_secs());
            }
            // Anonymous churn cannot reserve credential capacity or deny a new
            // legitimate source IP. Expired windows were removed above; if all
            // remaining windows are active, replace the least recently used IP.
            if let Some(oldest) = buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.touched)
                .map(|(key, _)| *key)
            {
                buckets.remove(&oldest);
            }
        }
        let bucket = buckets.entry(key).or_insert_with(|| Bucket {
            owner: Arc::downgrade(owner),
            used: 0,
            started: now,
            touched: now,
        });
        if now.duration_since(bucket.started) >= WINDOW {
            bucket.used = 0;
            bucket.started = now;
        }
        bucket.touched = now;
        if bucket.used < capacity {
            bucket.used += 1;
            Ok(())
        } else {
            Err(WINDOW
                .as_secs()
                .saturating_sub(now.duration_since(bucket.started).as_secs())
                .max(1))
        }
    }
}

fn pool(namespace: &[u8]) -> &'static OnceLock<Mutex<PollLimits>> {
    static NODE_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static NINA_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static VPNROUTER_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static PROBES_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static VPNROUTER_SOURCE_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static SUFLYOR_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    static P100_LIMITS: OnceLock<Mutex<PollLimits>> = OnceLock::new();
    if namespace.starts_with(b"nina:") {
        &NINA_LIMITS
    } else if namespace.starts_with(b"vpnrouter:assistant:") {
        &VPNROUTER_LIMITS
    } else if namespace == b"vpnrouter:probes:ip" {
        &PROBES_LIMITS
    } else if namespace.starts_with(b"vpnrouter:source-diagnosis:") {
        &VPNROUTER_SOURCE_LIMITS
    } else if namespace.starts_with(b"suflyor:assistant:") {
        &SUFLYOR_LIMITS
    } else if namespace.starts_with(b"p100:") {
        &P100_LIMITS
    } else {
        &NODE_LIMITS
    }
}

pub(in crate::handlers) fn acquire(
    owner: &Arc<RateLimiter>,
    namespace: &[u8],
    identity: &str,
    capacity: u32,
) -> Result<(), u64> {
    let mut digest = Sha256::new();
    digest.update(namespace);
    digest.update([0]);
    digest.update(identity.as_bytes());
    pool(namespace)
        .get_or_init(|| Mutex::new(PollLimits::default()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .acquire(owner, namespace, digest.finalize().into(), capacity)
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn probe_bursts_never_consume_node_or_assistant_capacity() {
        let probe = b"vpnrouter:probes:ip";
        for other in [
            b"nodes:ip".as_slice(),
            b"vpnrouter:assistant:ip",
            b"vpnrouter:source-diagnosis:ip",
        ] {
            assert!(!std::ptr::eq(pool(probe), pool(other)));
        }
        let owner = Arc::new(RateLimiter::default());
        let mut limits = PollLimits::default();
        assert!(limits.acquire(&owner, probe, [1; 32], 1).is_ok());
        assert!(limits.acquire(&owner, probe, [1; 32], 1).is_err());
        assert_eq!(limits.anonymous_ips.len(), 1);
        assert!(limits.credentials.is_empty());
    }
}
