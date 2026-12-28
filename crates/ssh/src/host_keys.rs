//! Bounded reuse of host keys that were already verified against an
//! inventory pin.
//!
//! The pinned subprocess path asks `ssh-keyscan` for the raw host key matching
//! the recorded fingerprint before it writes a private `known_hosts` file and
//! lets OpenSSH connect with `StrictHostKeyChecking yes`. That probe is an
//! unauthenticated request to the node, so repeating it for every command of a
//! maintenance operation produced hundreds of connections and node-side rate
//! limiting.
//!
//! A cache entry never establishes trust by itself: OpenSSH still has to see
//! exactly that raw key on the connection it pins. Entries are keyed by the
//! exact endpoint, the recorded fingerprint and, for probes through a jump
//! host, the jump endpoint with its own fingerprint, so a changed address, port
//! or pin misses and every mismatch stays a hard failure. Entries are bounded
//! by a short lifetime and a fixed capacity, so a long-lived transport cannot
//! pin an arbitrarily old observation.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use vpnctl_core::{CoreError, Result};

/// Maximum age since verification. Cache hits never extend this window.
pub(crate) const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(900);

const CACHE_CAPACITY: usize = 128;

/// Identity of one unauthenticated key probe: the probed endpoint, the
/// fingerprint that endpoint has to match and the route used to reach it.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(crate) struct HostKeyCacheKey {
    host: String,
    port: u16,
    fingerprint: String,
    via: Option<JumpScope>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct JumpScope {
    host: String,
    port: u16,
    fingerprint: String,
}

impl HostKeyCacheKey {
    /// Probe from the controller to `host:port`.
    pub(crate) fn direct(host: &str, port: u16, fingerprint: &str) -> Self {
        Self {
            host: normalize_host(host),
            port,
            fingerprint: normalize_fingerprint(fingerprint),
            via: None,
        }
    }

    /// Probe for `host:port` executed through a jump host. The route is part of
    /// the identity: a target key observed through one jump host is not reused
    /// for another.
    pub(crate) fn through_jump(
        host: &str,
        port: u16,
        fingerprint: &str,
        jump_host: &str,
        jump_port: u16,
        jump_fingerprint: &str,
    ) -> Self {
        Self {
            host: normalize_host(host),
            port,
            fingerprint: normalize_fingerprint(fingerprint),
            via: Some(JumpScope {
                host: normalize_host(jump_host),
                port: jump_port,
                fingerprint: normalize_fingerprint(jump_fingerprint),
            }),
        }
    }
}

fn normalize_host(host: &str) -> String {
    host.trim().to_ascii_lowercase()
}

fn normalize_fingerprint(fingerprint: &str) -> String {
    vpnctl_host_fingerprint::canonicalize_sha256(fingerprint)
        .unwrap_or_else(|| fingerprint.trim().to_ascii_lowercase())
}

#[derive(Debug)]
struct CachedKey {
    raw_key: String,
    observed: Instant,
}

#[derive(Debug, Default)]
enum ProbeState {
    #[default]
    New,
    Abandoned,
    Done(std::result::Result<String, String>),
}

#[derive(Debug, Default)]
struct CacheState {
    pending: HashMap<HostKeyCacheKey, Arc<Mutex<ProbeState>>>,
    entries: HashMap<HostKeyCacheKey, CachedKey>,
}

/// Bounded, thread-safe cache of raw host keys already matched to a pin.
///
/// Cloning is cheap and shares the entries, which is what lets a transport and
/// its per-command working copies reuse one verified observation.
pub(crate) struct HostKeyCache {
    state: Mutex<CacheState>,
    ttl: Duration,
    capacity: usize,
}

impl std::fmt::Debug for HostKeyCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HostKeyCache")
            .field(
                "entries",
                &self
                    .state
                    .lock()
                    .map(|state| state.entries.len())
                    .unwrap_or(0),
            )
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl HostKeyCache {
    pub(crate) fn new(ttl: Duration) -> Self {
        Self {
            state: Mutex::new(CacheState::default()),
            ttl,
            capacity: CACHE_CAPACITY,
        }
    }

    fn lock(&self) -> MutexGuard<'_, CacheState> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Deduplicate a cold lookup without holding the map lock during I/O.
    /// The SSH subprocess runs on a blocking worker. Only waiters for this
    /// exact route and pin wait on the same cell.
    pub(crate) fn get_or_probe(
        &self,
        key: &HostKeyCacheKey,
        cancelled: impl Fn() -> bool,
        probe: impl FnOnce() -> Result<String>,
    ) -> Result<String> {
        loop {
            if cancelled() {
                return Err(CoreError::Transport("SSH monitor lookup cancelled".into()));
            }
            let pending = {
                let mut state = self.lock();
                if let Some(raw) = self.fresh_key(&mut state, key) {
                    return Ok(raw);
                }
                Arc::clone(state.pending.entry(key.clone()).or_default())
            };
            // Only the per-identity lock spans I/O. A dropped waiter must
            // not block runtime shutdown on another caller's live scan.
            let mut slot = loop {
                match pending.try_lock() {
                    Ok(slot) => break slot,
                    Err(TryLockError::Poisoned(error)) => break error.into_inner(),
                    Err(TryLockError::WouldBlock) if cancelled() => {
                        return Err(CoreError::Transport("SSH monitor lookup cancelled".into()));
                    }
                    Err(TryLockError::WouldBlock) => std::thread::sleep(Duration::from_millis(20)),
                }
            };
            match &*slot {
                ProbeState::Abandoned => continue,
                ProbeState::Done(result) => return result.clone().map_err(CoreError::Transport),
                ProbeState::New => {}
            }
            let result = probe().map_err(|error| match error {
                CoreError::Transport(message) => message,
                other => other.to_string(),
            });
            if let Ok(raw) = &result {
                self.insert(key.clone(), raw.clone());
            }
            self.lock().pending.remove(key);
            *slot = if result.is_err() && cancelled() {
                ProbeState::Abandoned
            } else {
                ProbeState::Done(result.clone())
            };
            return result.map_err(CoreError::Transport);
        }
    }

    #[cfg(test)]
    fn get(&self, key: &HostKeyCacheKey) -> Option<String> {
        self.fresh_key(&mut self.lock(), key)
    }

    /// Raw key that the same probe already returned for this exact identity.
    /// Expired entries are dropped so a later lookup has to probe again.
    fn fresh_key(&self, state: &mut CacheState, key: &HostKeyCacheKey) -> Option<String> {
        let fresh = state
            .entries
            .get(key)
            .filter(|entry| entry.observed.elapsed() <= self.ttl)
            .map(|entry| entry.raw_key.clone());
        if fresh.is_none() {
            state.entries.remove(key);
        }
        fresh
    }

    fn insert(&self, key: HostKeyCacheKey, raw_key: String) {
        let mut state = self.lock();
        if !state.entries.contains_key(&key) && state.entries.len() >= self.capacity {
            let oldest = state
                .entries
                .iter()
                .min_by_key(|(_, entry)| entry.observed)
                .map(|(cached, _)| cached.clone());
            if let Some(oldest) = oldest {
                state.entries.remove(&oldest);
            }
        }
        state.entries.insert(
            key,
            CachedKey {
                raw_key,
                observed: Instant::now(),
            },
        );
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().entries.len()
    }
}

impl Default for HostKeyCache {
    fn default() -> Self {
        Self::new(DEFAULT_CACHE_TTL)
    }
}

/// Shared handle used by the transport; cloning keeps one operation's entries.
pub(crate) type SharedHostKeyCache = Arc<HostKeyCache>;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    const FP_A: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    const FP_B: &str = "SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB";

    // The map, the active lookup and its waiter each own one reference.
    fn wait_for_shared_probe(cache: &HostKeyCache, key: &HostKeyCacheKey) {
        let until = Instant::now() + Duration::from_secs(5);
        while Arc::strong_count(&cache.lock().pending[key]) < 3 {
            assert!(Instant::now() < until);
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn cancelled_lookup_leaves_live_waiter_free_to_verify_its_own_key() {
        let cache = HostKeyCache::default();
        let key = HostKeyCacheKey::direct("fixture.invalid", 22, FP_A);
        let (started, wait) = std::sync::mpsc::channel();
        let abandoned = std::cell::Cell::new(false);
        std::thread::scope(|threads| {
            let (shared, identity) = (&cache, &key);
            let waiter = threads.spawn(move || {
                wait.recv_timeout(Duration::from_secs(5)).unwrap();
                shared.get_or_probe(identity, || false, || Ok("verified".into()))
            });
            let owner = cache.get_or_probe(
                &key,
                || abandoned.get(),
                || {
                    started.send(()).unwrap();
                    wait_for_shared_probe(&cache, &key);
                    abandoned.set(true);
                    Err(CoreError::Transport("abandoned".into()))
                },
            );
            assert!(owner.is_err());
            assert_eq!(waiter.join().unwrap().unwrap(), "verified");
        });
        assert_eq!(cache.get(&key).as_deref(), Some("verified"));
    }

    #[test]
    fn dropped_waiter_can_leave_before_the_shared_probe_finishes() {
        let cache = HostKeyCache::default();
        let key = HostKeyCacheKey::direct("fixture.invalid", 22, FP_A);
        let (finished, receive) = std::sync::mpsc::channel();
        let drop_waiter = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|threads| {
            let (shared, identity, cancelled) = (&cache, &key, &drop_waiter);
            let owner = cache.get_or_probe(
                &key,
                || false,
                || {
                    threads.spawn(move || {
                        let result = shared.get_or_probe(
                            identity,
                            || cancelled.load(std::sync::atomic::Ordering::Acquire),
                            || Ok("wrong".into()),
                        );
                        finished.send(result.is_err()).unwrap();
                    });
                    wait_for_shared_probe(&cache, &key);
                    drop_waiter.store(true, std::sync::atomic::Ordering::Release);
                    assert!(receive.recv_timeout(Duration::from_secs(5)).unwrap());
                    Ok("verified".into())
                },
            );
            assert_eq!(owner.unwrap(), "verified");
        });
        assert_eq!(cache.get(&key).as_deref(), Some("verified"));
    }

    #[test]
    fn same_identity_is_reused_and_reports_the_verified_key() {
        let cache = HostKeyCache::new(DEFAULT_CACHE_TTL);
        let key = HostKeyCacheKey::direct("host.al", 22, FP_A);
        assert!(cache.get(&key).is_none());
        cache.insert(key.clone(), "host.al ssh-ed25519 RAW-A".into());
        assert_eq!(
            cache.get(&key).as_deref(),
            Some("host.al ssh-ed25519 RAW-A")
        );
        assert_eq!(cache.len(), 1);
    }

    #[test]
    fn changed_endpoint_or_pin_is_a_different_identity() {
        let cache = HostKeyCache::new(DEFAULT_CACHE_TTL);
        cache.insert(HostKeyCacheKey::direct("host.al", 22, FP_A), "raw-a".into());
        for other in [
            HostKeyCacheKey::direct("host.al", 2222, FP_A),
            HostKeyCacheKey::direct("acdn.example", 22, FP_A),
            HostKeyCacheKey::direct("host.al", 22, FP_B),
            HostKeyCacheKey::through_jump("host.al", 22, FP_A, "jump.example", 22, FP_B),
        ] {
            assert!(cache.get(&other).is_none(), "{other:?} must not reuse");
        }
    }

    #[test]
    fn jump_route_is_part_of_the_identity() {
        let cache = HostKeyCache::new(DEFAULT_CACHE_TTL);
        let via_a = HostKeyCacheKey::through_jump("host.al", 22, FP_A, "jump-a", 22, FP_B);
        let via_b = HostKeyCacheKey::through_jump("host.al", 22, FP_A, "jump-b", 22, FP_B);
        cache.insert(via_a.clone(), "via-a".into());
        assert_eq!(cache.get(&via_a).as_deref(), Some("via-a"));
        assert!(cache.get(&via_b).is_none());
    }

    #[test]
    fn expired_observation_requires_a_fresh_probe() {
        let cache = HostKeyCache::new(Duration::from_millis(1));
        let key = HostKeyCacheKey::direct("host.al", 22, FP_A);
        cache.insert(key.clone(), "raw-a".into());
        std::thread::sleep(Duration::from_millis(5));
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.len(), 0, "expired entries are dropped");
    }

    #[test]
    fn capacity_stays_bounded() {
        let cache = HostKeyCache::new(DEFAULT_CACHE_TTL);
        for index in 0..CACHE_CAPACITY + 8 {
            let host = format!("host-{index}.example");
            cache.insert(
                HostKeyCacheKey::direct(&host, 22, FP_A),
                format!("{host} ssh-ed25519 RAW"),
            );
        }
        assert!(cache.len() <= CACHE_CAPACITY);
        let newest = format!("host-{}.example", CACHE_CAPACITY + 7);
        assert!(
            cache
                .get(&HostKeyCacheKey::direct(&newest, 22, FP_A))
                .is_some()
        );
    }

    #[test]
    fn fingerprint_encoding_variants_share_one_identity() {
        let cache = HostKeyCache::new(DEFAULT_CACHE_TTL);
        let padded = format!("{FP_A}=");
        cache.insert(HostKeyCacheKey::direct("host.al", 22, FP_A), "raw-a".into());
        assert_eq!(
            cache
                .get(&HostKeyCacheKey::direct("HOST.AL", 22, &padded))
                .as_deref(),
            Some("raw-a")
        );
    }
}
