//! EIP-712-style domain-separated signed mutation envelopes and device revocation certificates.
//!
//! Why this matters for Zero-Knowledge Blind Anchors:
//! - Every encrypted entry revision carries a structured signature binding
//!   `(domain, namespace, item_id, rev_id, parent_rev_hash, author_device_id, seq, epoch, hlc_ms, ciphertext_hash)`.
//! - A Blind Anchor verifies the signature **without decrypting a single byte**, rejecting:
//!   1. Forged or tampered ciphertexts,
//!   2. Cross-app or cross-namespace replays (e.g. a compromised `burner` device attempting
//!      to write into `bunker` or `console`),
//!   3. Writes from a device revoked via a Root-signed [`DeviceRevocationCert`].

use anyhow::{bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::digest::{self, SHA256};
use serde::{Deserialize, Serialize};

use crate::crypto::{derive_device_id, verify_p256_signature, DeviceIdentity};

/// Domain-separated signed mutation envelope wrapping an opaque AEAD ciphertext.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignedEnvelope {
    /// Application domain tag (e.g. `"signet-v1"`, `"valise-v2"`).
    pub domain: String,
    /// Cryptographic compartment / namespace (e.g. `"burner"`, `"console"`, `"bunker"`, `"vault"`).
    pub namespace: String,
    /// Stable logical item identifier (UUID or blind entry ID).
    pub item_id: String,
    /// Unique revision identifier.
    pub rev_id: String,
    /// Previous revision's envelope digest (empty string for root revision). Forms a causal Hash-DAG.
    pub parent_rev_hash: String,
    /// Authoring device ID (must match SHA-256(author_pub)[0..16]).
    pub author_device_id: String,
    /// Monotonic per-author sequence number within this namespace.
    pub seq: u64,
    /// Role/Vault key epoch (incremented on device revocation/key rotation).
    pub epoch: u32,
    /// Hybrid Logical Clock timestamp in milliseconds.
    pub hlc_ms: i64,
    /// Soft-delete tombstone marker (still authenticated and padded).
    pub deleted: bool,
    /// Hex SHA-256 digest of the decoded ciphertext bytes.
    pub ciphertext_hash: String,
    /// Base64-encoded AEAD ciphertext (padded before encryption).
    pub ciphertext_b64: String,
    /// Base64-encoded 64-byte IEEE P1363 ECDSA P-256 signature over [`SignedEnvelope::signing_message`].
    pub signature_b64: String,
}

impl SignedEnvelope {
    /// Canonical Associated Data (AAD) for AEAD sealing/opening the ciphertext so ciphertext
    /// can never be transplanted across domains, namespaces, items, revisions, or epochs.
    pub fn aead_aad(&self) -> Vec<u8> {
        build_aad(
            &self.domain,
            &self.namespace,
            &self.item_id,
            &self.rev_id,
            &self.parent_rev_hash,
            self.epoch,
            self.hlc_ms,
            self.deleted,
        )
    }

    /// EIP-712-style canonical signing preimage:
    /// `SHA-256("sovereign-sync-eip712-domain:" || domain) || SHA-256(type_tag || length-prefixed fields)`.
    pub fn signing_message(&self) -> [u8; 32] {
        let domain_sep = hash_with_prefix(b"sovereign-sync-domain-v1:", self.domain.as_bytes());
        let mut s = digest::Context::new(&SHA256);
        s.update(b"sovereign-sync-envelope-v1:");
        for field in [
            self.domain.as_bytes(),
            self.namespace.as_bytes(),
            self.item_id.as_bytes(),
            self.rev_id.as_bytes(),
            self.parent_rev_hash.as_bytes(),
            self.author_device_id.as_bytes(),
            &self.seq.to_be_bytes(),
            &self.epoch.to_be_bytes(),
            &self.hlc_ms.to_be_bytes(),
            &[if self.deleted { 1u8 } else { 0u8 }],
            self.ciphertext_hash.as_bytes(),
        ] {
            s.update(&(field.len() as u32).to_be_bytes());
            s.update(field);
        }
        let struct_hash = s.finish();

        let mut final_ctx = digest::Context::new(&SHA256);
        final_ctx.update(b"\x19\x01");
        final_ctx.update(&domain_sep);
        final_ctx.update(struct_hash.as_ref());
        let out_d = final_ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(out_d.as_ref());
        out
    }

    /// Stable hex digest of this envelope (used as `parent_rev_hash` by child revisions and in Merkle trees).
    pub fn envelope_hash(&self) -> String {
        hex::encode(self.signing_message())
    }
}

/// Builds canonical AEAD AAD bytes for sealing a new payload before creating a [`SignedEnvelope`].
#[allow(clippy::too_many_arguments)]
pub fn build_aad(
    domain: &str,
    namespace: &str,
    item_id: &str,
    rev_id: &str,
    parent_rev_hash: &str,
    epoch: u32,
    hlc_ms: i64,
    deleted: bool,
) -> Vec<u8> {
    let mut out = Vec::new();
    for field in [
        b"sovereign-sync-aad-v1".as_slice(),
        domain.as_bytes(),
        namespace.as_bytes(),
        item_id.as_bytes(),
        rev_id.as_bytes(),
        parent_rev_hash.as_bytes(),
        &epoch.to_be_bytes(),
        &hlc_ms.to_be_bytes(),
        &[if deleted { 1u8 } else { 0u8 }],
    ] {
        out.extend_from_slice(&(field.len() as u32).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

/// Signs a new [`SignedEnvelope`] using `identity` over the already-encrypted `ciphertext`.
#[allow(clippy::too_many_arguments)]
pub fn sign_envelope(
    identity: &DeviceIdentity,
    domain: impl Into<String>,
    namespace: impl Into<String>,
    item_id: impl Into<String>,
    rev_id: impl Into<String>,
    parent_rev_hash: impl Into<String>,
    seq: u64,
    epoch: u32,
    hlc_ms: i64,
    deleted: bool,
    ciphertext: &[u8],
) -> Result<SignedEnvelope> {
    let ct_hash = hex::encode(digest::digest(&SHA256, ciphertext).as_ref());
    let mut env = SignedEnvelope {
        domain: domain.into(),
        namespace: namespace.into(),
        item_id: item_id.into(),
        rev_id: rev_id.into(),
        parent_rev_hash: parent_rev_hash.into(),
        author_device_id: identity.device_id.clone(),
        seq,
        epoch,
        hlc_ms,
        deleted,
        ciphertext_hash: ct_hash,
        ciphertext_b64: B64.encode(ciphertext),
        signature_b64: String::new(),
    };
    let msg = env.signing_message();
    let sig = identity.sign(&msg)?;
    env.signature_b64 = B64.encode(sig);
    Ok(env)
}

/// Verifies a [`SignedEnvelope`] purely on metadata + ciphertext hash (Zero-Knowledge friendly!):
/// 1. Matches `expected_domain` (and optional `expected_namespace`).
/// 2. Verifies `author_pub_bytes` derives `env.author_device_id`.
/// 3. Verifies `SHA-256(ciphertext) == env.ciphertext_hash`.
/// 4. Verifies the ECDSA P-256 signature over the EIP-712 canonical digest.
pub fn verify_envelope(
    env: &SignedEnvelope,
    author_pub_bytes: &[u8],
    expected_domain: &str,
    expected_namespace: Option<&str>,
) -> Result<Vec<u8>> {
    if env.domain != expected_domain {
        bail!(
            "envelope domain mismatch: expected '{}', got '{}'",
            expected_domain,
            env.domain
        );
    }
    if let Some(ns) = expected_namespace {
        if env.namespace != ns {
            bail!(
                "envelope namespace mismatch: expected '{}', got '{}'",
                ns,
                env.namespace
            );
        }
    }
    let derived = derive_device_id(author_pub_bytes);
    if derived != env.author_device_id {
        bail!(
            "envelope author key mismatch: pub derives {}, envelope claims {}",
            derived,
            env.author_device_id
        );
    }
    let ct = B64
        .decode(&env.ciphertext_b64)
        .context("invalid base64 envelope ciphertext")?;
    let actual_ct_hash = hex::encode(digest::digest(&SHA256, &ct).as_ref());
    if actual_ct_hash != env.ciphertext_hash {
        bail!("envelope ciphertext hash mismatch");
    }
    let sig = B64
        .decode(&env.signature_b64)
        .context("invalid base64 envelope signature")?;
    let msg = env.signing_message();
    verify_p256_signature(author_pub_bytes, &msg, &sig)
        .context("envelope ECDSA signature verification failed")?;
    Ok(ct)
}

/// Root-signed Device Revocation Certificate propagated to Blind Anchors and peers so a lost
/// or stolen device is immediately banned from writing further mutations.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DeviceRevocationCert {
    pub domain: String,
    pub revoked_device_id: String,
    pub issuer_device_id: String,
    pub new_epoch: u32,
    pub revoked_at_ms: i64,
    pub reason: String,
    pub signature_b64: String,
}

impl DeviceRevocationCert {
    pub fn signing_message(&self) -> [u8; 32] {
        let domain_sep = hash_with_prefix(b"sovereign-sync-domain-v1:", self.domain.as_bytes());
        let mut s = digest::Context::new(&SHA256);
        s.update(b"sovereign-sync-revoke-device-v1:");
        for field in [
            self.domain.as_bytes(),
            self.revoked_device_id.as_bytes(),
            self.issuer_device_id.as_bytes(),
            &self.new_epoch.to_be_bytes(),
            &self.revoked_at_ms.to_be_bytes(),
            self.reason.as_bytes(),
        ] {
            s.update(&(field.len() as u32).to_be_bytes());
            s.update(field);
        }
        let struct_hash = s.finish();

        let mut final_ctx = digest::Context::new(&SHA256);
        final_ctx.update(b"\x19\x01");
        final_ctx.update(&domain_sep);
        final_ctx.update(struct_hash.as_ref());
        let out_d = final_ctx.finish();
        let mut out = [0u8; 32];
        out.copy_from_slice(out_d.as_ref());
        out
    }
}

pub fn sign_revocation(
    issuer_identity: &DeviceIdentity,
    domain: impl Into<String>,
    revoked_device_id: impl Into<String>,
    new_epoch: u32,
    revoked_at_ms: i64,
    reason: impl Into<String>,
) -> Result<DeviceRevocationCert> {
    let mut cert = DeviceRevocationCert {
        domain: domain.into(),
        revoked_device_id: revoked_device_id.into(),
        issuer_device_id: issuer_identity.device_id.clone(),
        new_epoch,
        revoked_at_ms,
        reason: reason.into(),
        signature_b64: String::new(),
    };
    let sig = issuer_identity.sign(&cert.signing_message())?;
    cert.signature_b64 = B64.encode(sig);
    Ok(cert)
}

pub fn verify_revocation(
    cert: &DeviceRevocationCert,
    issuer_pub_bytes: &[u8],
    expected_domain: &str,
) -> Result<()> {
    if cert.domain != expected_domain {
        bail!(
            "revocation domain mismatch: expected '{}', got '{}'",
            expected_domain,
            cert.domain
        );
    }
    let derived = derive_device_id(issuer_pub_bytes);
    if derived != cert.issuer_device_id {
        bail!("revocation issuer key mismatch");
    }
    let sig = B64
        .decode(&cert.signature_b64)
        .context("invalid base64 revocation signature")?;
    verify_p256_signature(issuer_pub_bytes, &cert.signing_message(), &sig)
        .context("revocation certificate ECDSA verification failed")
}

fn hash_with_prefix(prefix: &[u8], data: &[u8]) -> [u8; 32] {
    let mut ctx = digest::Context::new(&SHA256);
    ctx.update(prefix);
    ctx.update(data);
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_signed_envelope_domain_isolation_and_revocation() {
        let dir = TempDir::new().unwrap();
        let ws = DeviceIdentity::load_or_generate(&dir.path().join("ws.key")).unwrap();
        let phone = DeviceIdentity::load_or_generate(&dir.path().join("phone.key")).unwrap();

        let ct = b"opaque-aead-ciphertext-bytes";
        let env = sign_envelope(
            &phone,
            "signet-v1",
            "burner",
            "entry-uuid-1",
            "rev-1",
            "",
            1,
            1,
            1_700_000_000_000,
            false,
            ct,
        )
        .unwrap();

        // Blind Anchor verifies without decrypting!
        let verified_ct =
            verify_envelope(&env, &phone.public_key, "signet-v1", Some("burner")).unwrap();
        assert_eq!(verified_ct, ct);

        // Cross-app & cross-namespace replays rejected
        assert!(verify_envelope(&env, &phone.public_key, "valise-v2", Some("burner")).is_err());
        assert!(verify_envelope(&env, &phone.public_key, "signet-v1", Some("bunker")).is_err());
        // Wrong author key rejected
        assert!(verify_envelope(&env, &ws.public_key, "signet-v1", Some("burner")).is_err());

        // Tampering with namespace or ciphertext rejected
        let mut forged_ns = env.clone();
        forged_ns.namespace = "bunker".into();
        assert!(verify_envelope(&forged_ns, &phone.public_key, "signet-v1", Some("bunker")).is_err());

        let mut forged_ct = env.clone();
        forged_ct.ciphertext_b64 = B64.encode(b"tampered");
        assert!(verify_envelope(&forged_ct, &phone.public_key, "signet-v1", Some("burner")).is_err());

        // Workstation signs Device Revocation Cert for lost phone
        let cert = sign_revocation(&ws, "signet-v1", &phone.device_id, 2, 1_700_000_005_000, "lost device").unwrap();
        verify_revocation(&cert, &ws.public_key, "signet-v1").unwrap();
        assert!(verify_revocation(&cert, &phone.public_key, "signet-v1").is_err());
        assert!(verify_revocation(&cert, &ws.public_key, "valise-v2").is_err());
    }
}
