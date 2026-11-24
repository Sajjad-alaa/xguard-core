//! A small, bounded in-memory throttle (token bucket per key), used before database work that
//! an unauthenticated caller can trigger, such as the posture challenge of a device Core does
//! not track yet.

use std::{
    collections::HashMap,
    hash::Hash,
    time::{Duration, Instant},
};

/// Token buckets per key, at most `max_keys` of them.
#[derive(Debug)]
pub struct KeyedThrottle<K> {
    buckets: HashMap<K, (f64, Instant)>,
    capacity: f64,
    /// Tokens added per second.
    rate: f64,
    max_keys: usize,
    pruned_at: Option<Instant>,
}

/// Forgetting full buckets scans the map, so it runs at most this often.
const PRUNE_EVERY: Duration = Duration::from_secs(1);

impl<K: Eq + Hash + Clone> KeyedThrottle<K> {
    /// `capacity` requests at once, then one every `per`.
    #[must_use]
    pub fn new(capacity: u32, per: Duration, max_keys: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            capacity: f64::from(capacity.max(1)),
            rate: 1.0 / per.as_secs_f64().max(0.001),
            max_keys,
            pruned_at: None,
        }
    }

    fn refilled(&self, tokens: f64, updated: Instant, now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(updated).as_secs_f64();
        (tokens + elapsed * self.rate).min(self.capacity)
    }

    /// Takes one token for `key`. Returns `false` when the key used up its budget, or when
    /// the table is full of keys that did.
    pub fn take(&mut self, key: &K, now: Instant) -> bool {
        if !self.buckets.contains_key(key) && self.buckets.len() >= self.max_keys {
            self.prune(now);
            if self.buckets.len() >= self.max_keys {
                return false;
            }
        }
        let (tokens, updated) = self
            .buckets
            .get(key)
            .copied()
            .unwrap_or((self.capacity, now));
        let tokens = self.refilled(tokens, updated, now);
        if tokens >= 1.0 {
            self.buckets.insert(key.clone(), (tokens - 1.0, now));
            true
        } else {
            self.buckets.insert(key.clone(), (tokens, now));
            false
        }
    }

    /// Forgets keys whose bucket is full again (they behave like new keys).
    fn prune(&mut self, now: Instant) {
        if self
            .pruned_at
            .is_some_and(|at| now.saturating_duration_since(at) < PRUNE_EVERY)
        {
            return;
        }
        self.pruned_at = Some(now);
        let (capacity, rate) = (self.capacity, self.rate);
        self.buckets.retain(|_, (tokens, updated)| {
            let elapsed = now.saturating_duration_since(*updated).as_secs_f64();
            (*tokens + elapsed * rate) < capacity
        });
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.buckets.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.buckets.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn burst_then_refill() {
        let mut throttle = KeyedThrottle::new(3, Duration::from_secs(10), 100);
        let t0 = Instant::now();
        assert!((0..3).all(|_| throttle.take(&"a", t0)));
        assert!(!throttle.take(&"a", t0));
        // Other keys have their own budget.
        assert!(throttle.take(&"b", t0));
        assert!(!throttle.take(&"a", t0 + Duration::from_secs(9)));
        assert!(throttle.take(&"a", t0 + Duration::from_secs(20)));
    }

    #[test]
    fn bounded_and_pruned() {
        let mut throttle = KeyedThrottle::new(1, Duration::from_secs(10), 2);
        let t0 = Instant::now();
        assert!(throttle.take(&1, t0));
        assert!(throttle.take(&2, t0));
        // Full of keys that used their budget: a new key is refused.
        assert!(!throttle.take(&3, t0));
        assert_eq!(throttle.len(), 2);
        // Once their buckets refilled they are forgotten and new keys fit.
        assert!(throttle.take(&3, t0 + Duration::from_secs(11)));
        assert!(throttle.len() <= 2);
    }
}
