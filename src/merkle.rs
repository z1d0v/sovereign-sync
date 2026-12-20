//! Deterministic 256-bucket Merkle state roots and Blind Anchor anti-rollback guard.
//!
//! - **Fast parity checks (~2 ms):** Two devices exchange a single 32-byte `root_hex`. If equal,
//!   both sides hold the exact same catalog/namespace state with zero index transfer.
//! - **Dirty-subtree sync:** When roots differ, comparing non-empty bucket hashes (`00..ff`)
//!   pinpoints only the buckets that diverged.
//! - **Anti-rollback / equivocation defense:** [`RollbackGuard`] tracks the highest observed
//!   monotonic sequence per `(namespace, author_device_id)` so if a compromised Blind Anchor
//!   attempts to serve a stale snapshot (e.g. rolling back a password rotation or phone
//!   revocation), trusted clients immediately detect the regression and raise an alert.

use ring::digest::{self, SHA256};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Deterministic 256-bucket Merkle summary of a namespace or folder catalog.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct MerkleStateTree {
    /// Hex-encoded 32-byte SHA-256 root over all 256 prefix buckets.
    pub root_hex: String,
    /// Non-empty prefix bucket hashes (`bucket 0x00..=0xff -> 64-char SHA-256 hex`).
    pub buckets: BTreeMap<u8, String>,
    /// Total number of leaves hashed into this tree.
    pub leaf_count: usize,
}

impl MerkleStateTree {
    /// Computes the deterministic Merkle state tree from `(item_key, state_hash)` pairs.
    /// Input order does not matter: leaves are bucketed by `SHA-256(item_key)[0]` and sorted
    /// canonically inside each bucket.
    pub fn from_leaves<'a, I>(leaves: I) -> Self
    where
        I: IntoIterator<Item = (&'a str, &'a str)>,
    {
        let mut grouped: BTreeMap<u8, Vec<(&'a str, &'a str)>> = BTreeMap::new();
        let mut leaf_count = 0usize;
        for (k, v) in leaves {
            let b = bucket_for_key(k);
            grouped.entry(b).or_default().push((k, v));
            leaf_count += 1;
        }

        let mut buckets: BTreeMap<u8, String> = BTreeMap::new();
        for (b, mut items) in grouped {
            items.sort_unstable();
            let mut ctx = digest::Context::new(&SHA256);
            ctx.update(b"sovereign-sync-merkle-bucket-v1:");
            ctx.update(&[b]);
            for (k, v) in items {
                ctx.update(&(k.len() as u32).to_be_bytes());
                ctx.update(k.as_bytes());
                ctx.update(&(v.len() as u32).to_be_bytes());
                ctx.update(v.as_bytes());
            }
            buckets.insert(b, hex::encode(ctx.finish().as_ref()));
        }

        let mut root_ctx = digest::Context::new(&SHA256);
        root_ctx.update(b"sovereign-sync-merkle-root-v1:");
        for (b, h) in &buckets {
            root_ctx.update(&[*b]);
            root_ctx.update(h.as_bytes());
        }
        let root_hex = hex::encode(root_ctx.finish().as_ref());

        Self {
            root_hex,
            buckets,
            leaf_count,
        }
    }

    /// Returns the exact set of bucket indices (`0..=255`) whose hashes differ between `self` and `other`.
    pub fn diff_buckets(&self, other: &Self) -> Vec<u8> {
        if self.root_hex == other.root_hex {
            return Vec::new();
        }
        let mut keys: BTreeSet<u8> = self.buckets.keys().copied().collect();
        keys.extend(other.buckets.keys().copied());
        keys.into_iter()
            .filter(|b| self.buckets.get(b) != other.buckets.get(b))
            .collect()
    }
}

/// Maps any item key (relative path, UUID, or blind entry ID) uniformly into `0..=255`.
pub fn bucket_for_key(key: &str) -> u8 {
    digest::digest(&SHA256, key.as_bytes()).as_ref()[0]
}

/// Snapshot of observed monotonic state for a single namespace from a specific Blind Anchor peer.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct NamespaceCheckpoint {
    pub last_root_hex: String,
    pub max_epoch: u32,
    /// `author_device_id -> highest observed monotonic seq`
    pub author_max_seq: BTreeMap<String, u64>,
}

/// Result of checking a Blind Anchor's reported state against previously observed checkpoints.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackCheck {
    Ok,
    RegressionDetected { reasons: Vec<String> },
}

/// Client-side anti-rollback guard persisted per `(peer_id, namespace)` on trusted devices.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RollbackGuard {
    pub checkpoints: BTreeMap<String, NamespaceCheckpoint>,
}

impl RollbackGuard {
    /// Verifies that a Blind Anchor peer has neither regressed `max_epoch` nor dropped any
    /// previously observed `author_max_seq`, and advances the checkpoint if valid.
    pub fn verify_and_advance(
        &mut self,
        namespace: &str,
        observed_root_hex: &str,
        observed_max_epoch: u32,
        observed_author_seqs: &BTreeMap<String, u64>,
    ) -> RollbackCheck {
        let mut reasons = Vec::new();
        if let Some(prev) = self.checkpoints.get(namespace) {
            if observed_max_epoch < prev.max_epoch {
                reasons.push(format!(
                    "namespace '{namespace}' epoch rolled back from {} to {}",
                    prev.max_epoch, observed_max_epoch
                ));
            }
            for (author, &prev_seq) in &prev.author_max_seq {
                let obs = observed_author_seqs.get(author).copied().unwrap_or(0);
                if obs < prev_seq {
                    reasons.push(format!(
                        "namespace '{namespace}' author {author} seq rolled back from {prev_seq} to {obs}"
                    ));
                }
            }
        }

        if !reasons.is_empty() {
            return RollbackCheck::RegressionDetected { reasons };
        }

        let cp = self
            .checkpoints
            .entry(namespace.to_string())
            .or_default();
        cp.last_root_hex = observed_root_hex.to_string();
        cp.max_epoch = cp.max_epoch.max(observed_max_epoch);
        for (author, &seq) in observed_author_seqs {
            let slot = cp.author_max_seq.entry(author.clone()).or_insert(0);
            if seq > *slot {
                *slot = seq;
            }
        }
        RollbackCheck::Ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_merkle_tree_order_independent_and_single_bucket_diff() {
        let leaves_a = vec![
            ("entry-1", "hash-1"),
            ("entry-2", "hash-2"),
            ("entry-3", "hash-3"),
        ];
        let leaves_a_rev = vec![
            ("entry-3", "hash-3"),
            ("entry-1", "hash-1"),
            ("entry-2", "hash-2"),
        ];
        let t1 = MerkleStateTree::from_leaves(leaves_a.iter().copied());
        let t2 = MerkleStateTree::from_leaves(leaves_a_rev.iter().copied());
        assert_eq!(t1.root_hex, t2.root_hex);
        assert!(t1.diff_buckets(&t2).is_empty());

        // Mutating 1 entry changes ONLY its 1 bucket
        let leaves_b = vec![
            ("entry-1", "hash-1"),
            ("entry-2", "hash-2-updated"),
            ("entry-3", "hash-3"),
        ];
        let t3 = MerkleStateTree::from_leaves(leaves_b.iter().copied());
        assert_ne!(t1.root_hex, t3.root_hex);
        assert_eq!(t1.diff_buckets(&t3), vec![bucket_for_key("entry-2")]);
    }

    #[test]
    fn test_rollback_guard_catches_stale_blind_anchor_snapshot() {
        let mut guard = RollbackGuard::default();
        let mut seqs1 = BTreeMap::new();
        seqs1.insert("dev-pc".into(), 5);
        assert_eq!(
            guard.verify_and_advance("console", "root-v5", 1, &seqs1),
            RollbackCheck::Ok
        );

        // Advance cleanly to seq 6, epoch 2 (e.g. after revoking lost phone)
        let mut seqs2 = BTreeMap::new();
        seqs2.insert("dev-pc".into(), 6);
        assert_eq!(
            guard.verify_and_advance("console", "root-v6", 2, &seqs2),
            RollbackCheck::Ok
        );

        // Compromised Blind Anchor tries to replay old snapshot (seq 5, epoch 1)!
        match guard.verify_and_advance("console", "root-v5", 1, &seqs1) {
            RollbackCheck::RegressionDetected { reasons } => {
                assert_eq!(reasons.len(), 2);
                assert!(reasons.iter().any(|r| r.contains("epoch rolled back")));
                assert!(reasons.iter().any(|r| r.contains("seq rolled back")));
            }
            RollbackCheck::Ok => panic!("must detect Blind Anchor rollback!"),
        }
    }
}
