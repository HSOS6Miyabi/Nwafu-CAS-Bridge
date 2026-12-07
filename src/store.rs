use crate::Failure;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use parking_lot::Mutex;
use std::{
    collections::{hash_map::Entry as MapEntry, BTreeSet, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
    time::Duration,
};
use tokio::{sync::Notify, time::Instant};

type Key = [u8; 32];
const CLEANUP_BATCH: usize = 64;

fn reserve_counter(counter: &AtomicUsize, amount: usize, limit: usize) -> bool {
    let mut current = counter.load(Ordering::Relaxed);
    loop {
        let Some(next) = current.checked_add(amount).filter(|value| *value <= limit) else { return false };
        match counter.compare_exchange_weak(current, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => return true,
            Err(actual) => current = actual,
        }
    }
}

struct Entry<T> {
    expires: Instant,
    value: T,
    weight: usize,
}

struct Shard<T> {
    entries: HashMap<Key, Entry<T>>,
    expiry: BTreeSet<(Instant, Key)>,
}

impl<T> Shard<T> {
    fn remove(&mut self, key: &Key) -> Option<Entry<T>> {
        let entry = self.entries.remove(key)?;
        self.expiry.remove(&(entry.expires, *key));
        Some(entry)
    }

    fn release_empty_capacity(&mut self) {
        if self.entries.is_empty() && self.entries.capacity() > 64 {
            self.entries = HashMap::new();
        }
    }
}

pub(crate) struct Store<T> {
    shards: Box<[Mutex<Shard<T>>]>,
    count: AtomicUsize,
    bytes: AtomicUsize,
    changed: Notify,
    ttl: Duration,
    capacity: usize,
    byte_capacity: usize,
    invalid: Failure,
}

impl<T> Store<T> {
    pub(crate) fn new(ttl: Duration, capacity: usize, byte_capacity: usize, shards: usize, invalid: Failure) -> Self {
        assert!(shards.is_power_of_two() && shards <= 256);
        Self {
            shards: (0..shards)
                .map(|_| Mutex::new(Shard { entries: HashMap::new(), expiry: BTreeSet::new() }))
                .collect(),
            count: AtomicUsize::new(0),
            bytes: AtomicUsize::new(0),
            changed: Notify::new(),
            ttl,
            capacity,
            byte_capacity,
            invalid,
        }
    }

    fn shard(&self, key: &Key) -> &Mutex<Shard<T>> {
        &self.shards[usize::from(key[0]) & (self.shards.len() - 1)]
    }

    fn reserve(&self, weight: usize) -> bool {
        if !reserve_counter(&self.count, 1, self.capacity) {
            return false;
        }
        if !reserve_counter(&self.bytes, weight, self.byte_capacity) {
            self.count.fetch_sub(1, Ordering::Relaxed);
            return false;
        }
        true
    }

    fn release(&self, count: usize, weight: usize) {
        self.bytes.fetch_sub(weight, Ordering::Relaxed);
        self.count.fetch_sub(count, Ordering::Relaxed);
    }

    pub(crate) fn insert(&self, value: T, weight: usize) -> Result<String, Failure> {
        if weight > self.byte_capacity {
            return Err(Failure::busy());
        }
        // Reserve capacity before touching the map, including on rejected insertions.
        if !self.reserve(weight) {
            self.purge_and_next();
            if !self.reserve(weight) {
                return Err(Failure::busy());
            }
        }
        loop {
            let mut key = [0u8; 32];
            if getrandom::getrandom(&mut key).is_err() {
                self.release(1, weight);
                return Err(Failure::unavailable());
            }
            let mut shard = self.shard(&key).lock();
            let was_empty = shard.entries.is_empty();
            let MapEntry::Vacant(entry) = shard.entries.entry(key) else {
                continue;
            };
            let expires = Instant::now() + self.ttl;
            entry.insert(Entry { expires, value, weight });
            shard.expiry.insert((expires, key));
            drop(shard);
            if was_empty {
                self.changed.notify_one();
            }
            return Ok(URL_SAFE_NO_PAD.encode(key));
        }
    }

    // Run a synchronous validation or transfer before consuming the entry.
    // The callback must not re-enter this store. A failure preserves a valid entry.
    pub(crate) fn consume_with<R>(
        &self,
        encoded: &str,
        action: impl FnOnce(&T) -> Result<R, Failure>,
    ) -> Result<(T, R), Failure> {
        let key = decode_key(encoded).ok_or(self.invalid)?;
        let mut shard = self.shard(&key).lock();
        let entry = shard.entries.get(&key).ok_or(self.invalid)?;
        let outcome = if entry.expires <= Instant::now() {
            None
        } else {
            Some(action(&entry.value)?)
        };
        let entry = shard.remove(&key).expect("entry exists while shard is locked");
        self.release(1, entry.weight);
        let empty = shard.entries.is_empty();
        shard.release_empty_capacity();
        drop(shard);
        if empty {
            self.changed.notify_one();
        }
        match outcome {
            Some(result) => Ok((entry.value, result)),
            None => Err(self.invalid),
        }
    }

    pub(crate) fn take_if(
        &self,
        encoded: &str,
        validate: impl FnOnce(&T) -> Result<(), Failure>,
    ) -> Result<T, Failure> {
        self.consume_with(encoded, validate).map(|(value, ())| value)
    }

    #[cfg(test)]
    pub(crate) fn take(&self, encoded: &str) -> Result<T, Failure> {
        self.take_if(encoded, |_| Ok(()))
    }

    // Return the next expiration, removing at most one bounded batch per shard.
    // Values are dropped after unlocking to keep critical sections short.
    fn purge_and_next(&self) -> Option<Instant> {
        let now = Instant::now();
        let mut next = None;
        for lock in self.shards.iter() {
            let mut retired = Vec::new();
            let mut shard = lock.lock();
            for _ in 0..CLEANUP_BATCH {
                let Some(&(deadline, key)) = shard.expiry.first() else { break };
                if deadline > now {
                    break;
                }
                shard.expiry.pop_first();
                if let Some(entry) = shard.entries.remove(&key) {
                    retired.push(entry);
                }
            }
            if !retired.is_empty() {
                self.release(retired.len(), retired.iter().map(|entry| entry.weight).sum());
                shard.release_empty_capacity();
            }
            if let Some(&(deadline, _)) = shard.expiry.first() {
                next = Some(next.map_or(deadline, |earliest: Instant| earliest.min(deadline)));
            }
            drop(shard);
            drop(retired);
        }
        next
    }

    // No periodic timer: when empty, wait indefinitely for the next insertion.
    pub(crate) async fn expire(&self) {
        loop {
            let notified = self.changed.notified();
            match self.purge_and_next() {
                None => notified.await,
                Some(deadline) if deadline <= Instant::now() => tokio::task::yield_now().await,
                Some(deadline) => {
                    tokio::select! {
                        _ = notified => {},
                        _ = tokio::time::sleep_until(deadline) => {},
                    }
                }
            }
        }
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.count.load(Ordering::Relaxed)
    }
}

impl<T: Clone> Store<T> {
    pub(crate) fn get(&self, encoded: &str) -> Result<T, Failure> {
        let key = decode_key(encoded).ok_or(self.invalid)?;
        let mut shard = self.shard(&key).lock();
        let entry = shard.entries.get(&key).ok_or(self.invalid)?;
        if entry.expires > Instant::now() {
            return Ok(entry.value.clone());
        }
        let expired = shard.remove(&key).expect("entry exists while shard is locked");
        self.release(1, expired.weight);
        let empty = shard.entries.is_empty();
        shard.release_empty_capacity();
        drop(shard);
        drop(expired);
        if empty {
            self.changed.notify_one();
        }
        Err(self.invalid)
    }
}

pub(crate) fn decode_key(value: &str) -> Option<Key> {
    if value.len() != 43 {
        return None;
    }
    let mut buffer = [0u8; 33];
    if URL_SAFE_NO_PAD.decode_slice(value, &mut buffer).ok()? != 32 {
        return None;
    }
    buffer[..32].try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};

    fn store(ttl: Duration, cap: usize) -> Store<u32> {
        Store::new(ttl, cap, cap * 4, 16, Failure::bad("invalid_or_expired_codes"))
    }

    #[test]
    fn capacity_and_expiry() {
        let s = store(Duration::from_secs(60), 1);
        let key = s.insert(7, 4).unwrap();
        assert_eq!(key.len(), 43);
        assert_eq!(s.insert(8, 4).unwrap_err().code, "bridge_busy");
        assert_eq!(s.get(&key).unwrap(), 7);
        assert_eq!(s.take(&key).unwrap(), 7);
        assert!(s.take(&key).is_err());
        assert_eq!(s.len(), 0);
        assert!(s.shards.iter().all(|s| s.lock().expiry.is_empty()));
        assert!(s.insert(8, 4).is_ok());

        let expired = store(Duration::ZERO, 1);
        let key = expired.insert(1, 4).unwrap();
        assert!(expired.get(&key).is_err());
        assert!(expired.insert(2, 4).is_ok());
        expired.purge_and_next();
        assert_eq!(expired.len(), 0);
    }

    #[test]
    fn byte_budget_is_released_on_removal() {
        let s = Store::new(Duration::from_secs(60), 100, 8, 4, Failure::bad("invalid"));
        let a = s.insert(1, 5).unwrap();
        assert_eq!(s.insert(2, 4).unwrap_err().code, "bridge_busy");
        assert_eq!(s.take(&a).unwrap(), 1);
        assert!(s.insert(2, 8).is_ok());
        assert_eq!(s.bytes.load(Ordering::Relaxed), 8);
    }

    #[test]
    fn failed_transfer_preserves_entry_and_budget() {
        let source = store(Duration::from_secs(60), 1);
        let destination = store(Duration::from_secs(60), 1);
        let code = source.insert(42, 4).unwrap();
        let existing = destination.insert(7, 4).unwrap();
        let transfer = || source.consume_with(&code, |value| destination.insert(*value, 4));
        assert_eq!(transfer().unwrap_err().code, "bridge_busy");
        assert_eq!(source.len(), 1);
        assert_eq!(source.bytes.load(Ordering::Relaxed), 4);
        assert_eq!(source.get(&code).unwrap(), 42);
        destination.take(&existing).unwrap();
        let (_, token) = transfer().unwrap();
        assert_eq!(destination.get(&token).unwrap(), 42);
        assert!(source.get(&code).is_err());
        assert_eq!(source.bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn concurrent_redemption_has_one_winner() {
        let s = Arc::new(store(Duration::from_secs(60), 1));
        let key = s.insert(42, 4).unwrap();
        let barrier = Arc::new(Barrier::new(16));
        let workers: Vec<_> = (0..16)
            .map(|_| {
                let s = Arc::clone(&s);
                let key = key.clone();
                let barrier = Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    s.take(&key).is_ok()
                })
            })
            .collect();
        assert_eq!(workers.into_iter().map(|t| t.join().unwrap()).filter(|v| *v).count(), 1);
    }

    #[test]
    fn capacity_is_global_under_contention() {
        let s = Arc::new(store(Duration::from_secs(60), 97));
        let workers: Vec<_> = (0..16).map(|_| {
            let s = Arc::clone(&s);
            std::thread::spawn(move || (0..100).filter(|_| s.insert(1, 4).is_ok()).count())
        }).collect();
        let inserted: usize = workers.into_iter().map(|t| t.join().unwrap()).sum();
        assert_eq!(inserted, 97);
        assert_eq!(s.len(), 97);
        assert_eq!(s.shards.iter().map(|s| s.lock().entries.len()).sum::<usize>(), 97);
    }

    #[tokio::test(start_paused = true)]
    async fn expiration_task_wakes_on_insertion_and_cleans_batches() {
        let s = Arc::new(store(Duration::from_secs(10), 4096));
        let worker = Arc::clone(&s);
        let task = tokio::spawn(async move { worker.expire().await });
        tokio::task::yield_now().await;
        assert_eq!(s.len(), 0);
        for _ in 0..4096 {
            s.insert(1, 4).unwrap();
        }
        tokio::task::yield_now().await;
        tokio::time::advance(Duration::from_secs(10)).await;
        for _ in 0..100 {
            if s.len() == 0 { break; }
            tokio::task::yield_now().await;
        }
        assert_eq!(s.len(), 0);
        let key = s.insert(2, 4).unwrap();
        assert_eq!(s.take(&key).unwrap(), 2);
        tokio::task::yield_now().await;
        assert_eq!(s.len(), 0);
        task.abort();
    }
}
