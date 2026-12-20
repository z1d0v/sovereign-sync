use anyhow::{anyhow, bail, Result};
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use tokio::sync::{Mutex, OwnedMutexGuard};

/// Per-peer concurrency gate:
/// - Different peers sync concurrently with zero blocking.
/// - Duplicate connections to the exact same peer serialize without AB-BA deadlock using a
///   deterministic `device_id` tie-breaker.
#[derive(Default)]
pub struct PeerLockMap {
    locks: RwLock<HashMap<String, Arc<Mutex<()>>>>,
}

impl PeerLockMap {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    fn get_or_create(&self, peer_id: &str) -> Arc<Mutex<()>> {
        if let Ok(r) = self.locks.read() {
            if let Some(m) = r.get(peer_id) {
                return m.clone();
            }
        }
        let mut w = self.locks.write().unwrap();
        w.entry(peer_id.to_string())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }

    pub fn is_busy(&self, peer_id: &str) -> bool {
        let lock = {
            let Ok(r) = self.locks.read() else {
                return false;
            };
            r.get(peer_id).cloned()
        };
        match lock {
            Some(m) => m.try_lock().is_err(),
            None => false,
        }
    }

    pub fn try_acquire_outbound(&self, peer_id: &str) -> Option<OwnedMutexGuard<()>> {
        self.get_or_create(peer_id).try_lock_owned().ok()
    }

    pub async fn acquire_inbound(
        &self,
        local_device_id: &str,
        peer_id: &str,
    ) -> Result<OwnedMutexGuard<()>> {
        let lock = self.get_or_create(peer_id);
        if let Ok(guard) = lock.clone().try_lock_owned() {
            return Ok(guard);
        }
        // Deterministic simultaneous-dial tie-breaker: larger ID yields its inbound immediately
        // so the smaller ID's outbound closes and releases its lock, avoiding AB-BA deadlock.
        if local_device_id > peer_id {
            bail!("session already active with peer {peer_id}");
        }
        tokio::time::timeout(std::time::Duration::from_secs(5), lock.lock_owned())
            .await
            .map_err(|_| anyhow!("session already active with peer {peer_id}"))
    }
}
