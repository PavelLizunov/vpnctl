use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub const DEFAULT_BUCKET_CAPACITY: f64 = 5.0;

pub const DEFAULT_REFILL_PER_SEC: f64 = 1.0 / 30.0;

pub const DEFAULT_BUCKET_IDLE_TTL: Duration = Duration::from_secs(3600);

pub const K_DENIALS_TO_BAN: u32 = 10;

pub const DEFAULT_BAN_TTL_SECS: u64 = 24 * 3600;

#[derive(Debug, Clone, Copy)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(capacity: f64) -> Self {
        Self {
            tokens: capacity,
            last_refill: Instant::now(),
        }
    }

    fn refill(&mut self, capacity: f64, refill_per_sec: f64) {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last_refill).as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_per_sec).min(capacity);
        self.last_refill = now;
    }

    fn try_consume(&mut self, capacity: f64, refill_per_sec: f64) -> bool {
        self.refill(capacity, refill_per_sec);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn seconds_until_one_token(&self, refill_per_sec: f64) -> u64 {
        if self.tokens >= 1.0 {
            return 1;
        }
        let deficit = 1.0 - self.tokens;
        let secs = (deficit / refill_per_sec).ceil();
        let secs_u64 = secs.max(1.0) as u64;
        secs_u64.max(1)
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    by_ip: Mutex<HashMap<IpAddr, TokenBucket>>,
    by_token: Mutex<HashMap<String, TokenBucket>>,
    denials_by_ip: Mutex<HashMap<IpAddr, u32>>,
    denials_by_token: Mutex<HashMap<String, u32>>,
    capacity: f64,
    refill_per_sec: f64,
    idle_ttl: Duration,
}

impl Default for RateLimiter {
    fn default() -> Self {
        Self::new(
            DEFAULT_BUCKET_CAPACITY,
            DEFAULT_REFILL_PER_SEC,
            DEFAULT_BUCKET_IDLE_TTL,
        )
    }
}

impl RateLimiter {
    pub fn new(capacity: f64, refill_per_sec: f64, idle_ttl: Duration) -> Self {
        Self {
            by_ip: Mutex::new(HashMap::new()),
            by_token: Mutex::new(HashMap::new()),
            denials_by_ip: Mutex::new(HashMap::new()),
            denials_by_token: Mutex::new(HashMap::new()),
            capacity,
            refill_per_sec,
            idle_ttl,
        }
    }

    pub fn try_acquire_ip(&self, ip: IpAddr) -> Result<(), (u64, u32)> {
        let mut map = self
            .by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = map
            .entry(ip)
            .or_insert_with(|| TokenBucket::new(self.capacity));
        if bucket.try_consume(self.capacity, self.refill_per_sec) {
            drop(map);
            self.denials_by_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&ip);
            Ok(())
        } else {
            let retry = bucket.seconds_until_one_token(self.refill_per_sec);
            drop(map);
            let mut denials = self
                .denials_by_ip
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let count = denials.entry(ip).or_insert(0);
            *count = count.saturating_add(1);
            Err((retry, *count))
        }
    }

    pub fn try_acquire_token(&self, token: &str) -> Result<(), (u64, u32)> {
        let mut map = self
            .by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let bucket = map
            .entry(token.to_owned())
            .or_insert_with(|| TokenBucket::new(self.capacity));
        if bucket.try_consume(self.capacity, self.refill_per_sec) {
            drop(map);
            self.denials_by_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(token);
            Ok(())
        } else {
            let retry = bucket.seconds_until_one_token(self.refill_per_sec);
            drop(map);
            let mut denials = self
                .denials_by_token
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let count = denials.entry(token.to_owned()).or_insert(0);
            *count = count.saturating_add(1);
            Err((retry, *count))
        }
    }

    pub fn reset_denials_ip(&self, ip: IpAddr) {
        self.denials_by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&ip);
    }

    pub fn reset_denials_token(&self, token: &str) {
        self.denials_by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(token);
    }

    pub fn clamp_denials_ip(&self, ip: IpAddr) {
        if let Some(count) = self
            .denials_by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(&ip)
        {
            *count = K_DENIALS_TO_BAN.saturating_sub(1);
        }
    }

    pub fn clamp_denials_token(&self, token: &str) {
        if let Some(count) = self
            .denials_by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get_mut(token)
        {
            *count = K_DENIALS_TO_BAN.saturating_sub(1);
        }
    }

    pub fn cleanup(&self) -> (usize, usize) {
        let now = Instant::now();
        let cutoff = now - self.idle_ttl;

        let mut ip_map = self
            .by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_ip = ip_map.len();
        ip_map.retain(|_, b| b.last_refill > cutoff);
        let after_ip = ip_map.len();
        let live_ips: HashSet<IpAddr> = ip_map.keys().copied().collect();
        drop(ip_map);
        self.denials_by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| live_ips.contains(k));

        let mut token_map = self
            .by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before_token = token_map.len();
        token_map.retain(|_, b| b.last_refill > cutoff);
        let after_token = token_map.len();
        let live_tokens: HashSet<String> = token_map.keys().cloned().collect();
        drop(token_map);
        self.denials_by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|k, _| live_tokens.contains(k));

        (before_ip - after_ip, before_token - after_token)
    }

    pub fn sizes(&self) -> (usize, usize) {
        let ip_n = self
            .by_ip
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let token_n = self
            .by_token
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        (ip_n, token_n)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn try_consume_drains_then_denies() {
        let mut b = TokenBucket::new(3.0);
        assert!(b.try_consume(3.0, 0.0));
        assert!(b.try_consume(3.0, 0.0));
        assert!(b.try_consume(3.0, 0.0));
        assert!(
            !b.try_consume(3.0, 0.0),
            "4th consume must fail when capacity=3 and no refill"
        );
    }

    #[test]
    fn limiter_per_ip_and_per_token_are_independent_axes() {
        let lim = RateLimiter::new(2.0, 0.0, Duration::from_secs(60));
        let ip: IpAddr = "1.1.1.1".parse().unwrap();
        assert!(lim.try_acquire_ip(ip).is_ok());
        assert!(lim.try_acquire_ip(ip).is_ok());
        assert!(lim.try_acquire_ip(ip).is_err());
        assert!(lim.try_acquire_token("tok-A").is_ok());
        assert!(lim.try_acquire_token("tok-A").is_ok());
        assert!(lim.try_acquire_token("tok-A").is_err());
        assert!(lim.try_acquire_token("tok-B").is_ok());
    }
}
