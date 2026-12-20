use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};
use ring::digest::{self, SHA256};
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::recovery::{mnemonic_to_secret, secret_to_mnemonic};
use crate::MeshProfile;
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 256-bit symmetric Vault Key shared ONLY among trusted end-user devices (workstations & phones).
/// Zero-Knowledge Blind Anchor servers NEVER receive or store this key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct VaultKey {
    bytes: [u8; 32],
    #[zeroize(skip)]
    domain: String,
}

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "VaultKey(domain={}, fp={})", self.domain, self.fingerprint())
    }
}

/// Encrypted per-entry metadata payload stored opaquely on a Blind Anchor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindFileMeta {
    pub rel_path: String,
    pub size: u64,
    pub mtime_ms: i64,
    pub mode: u32,
    pub deleted: bool,
    pub file_hash: String,
}

/// Mapping between a plaintext chunk and its keyed-convergent encrypted chunk on a Blind Anchor.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlindChunkMap {
    pub plain_hash: String,
    pub enc_hash: String,
    pub offset: u64,
    pub plain_len: u32,
    pub enc_len: u32,
}

impl VaultKey {
    pub fn generate() -> Result<Self> {
        Self::generate_for("valise")
    }

    pub fn generate_for(domain: impl Into<String>) -> Result<Self> {
        let rng = SystemRandom::new();
        let mut bytes = [0u8; 32];
        rng.fill(&mut bytes)
            .map_err(|_| anyhow!("CSPRNG failure generating vault key"))?;
        Ok(Self {
            bytes,
            domain: domain.into(),
        })
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self::from_bytes_for(bytes, "valise")
    }

    pub fn from_bytes_for(bytes: [u8; 32], domain: impl Into<String>) -> Self {
        Self {
            bytes,
            domain: domain.into(),
        }
    }

    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    pub fn to_base64(&self) -> String {
        B64.encode(self.bytes)
    }

    pub fn from_base64(s: &str) -> Result<Self> {
        Self::from_base64_for(s, "valise")
    }

    pub fn from_base64_for(s: &str, domain: impl Into<String>) -> Result<Self> {
        let raw = B64.decode(s.trim()).context("invalid base64 vault key")?;
        if raw.len() != 32 {
            bail!("vault key must be 32 bytes, got {}", raw.len());
        }
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(&raw);
        Ok(Self {
            bytes,
            domain: domain.into(),
        })
    }

    /// Exports this 256-bit key as a standard BIP-39 24-word recovery phrase.
    pub fn to_mnemonic(&self) -> Result<String> {
        secret_to_mnemonic(&self.bytes)
    }

    /// Imports a 256-bit key from a standard BIP-39 24-word recovery phrase.
    pub fn from_mnemonic(phrase: &str) -> Result<Self> {
        Self::from_mnemonic_for(phrase, "valise")
    }

    pub fn from_mnemonic_for(phrase: &str, domain: impl Into<String>) -> Result<Self> {
        let bytes = mnemonic_to_secret(phrase)?;
        Ok(Self {
            bytes,
            domain: domain.into(),
        })
    }

    pub fn load_or_generate(path: &Path) -> Result<Self> {
        Self::load_or_generate_for(path, "valise")
    }

    pub fn load_or_generate_for(path: &Path, domain: impl Into<String>) -> Result<Self> {
        let domain = domain.into();
        if let Ok(raw) = fs::read_to_string(path) {
            if let Ok(vk) = Self::from_base64_for(&raw, domain.clone()) {
                tighten_mode_0600(path);
                return Ok(vk);
            }
        }
        let vk = Self::generate_for(domain)?;
        vk.save_to(path)?;
        Ok(vk)
    }

    pub fn load_if_exists(path: &Path) -> Result<Option<Self>> {
        Self::load_if_exists_for(path, "valise")
    }

    pub fn load_if_exists_for(path: &Path, domain: impl Into<String>) -> Result<Option<Self>> {
        if !path.is_file() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)
            .with_context(|| format!("failed reading vault key at {}", path.display()))?;
        tighten_mode_0600(path);
        Ok(Some(Self::from_base64_for(&raw, domain)?))
    }

    pub fn save_to(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("key.tmp");
        let content = format!("{}\n", self.to_base64());
        #[cfg(unix)]
        {
            use std::io::Write;
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut f = fs::OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(content.as_bytes())?;
            f.sync_all()?;
            let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
        }
        #[cfg(not(unix))]
        {
            fs::write(&tmp, content)?;
        }
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Short human-verifiable fingerprint (`XXXX-XXXX-XXXX-XXXX`) of this vault key.
    pub fn fingerprint(&self) -> String {
        let mut ctx = digest::Context::new(&SHA256);
        ctx.update(format!("{}-vk-fp-v1:", self.domain).as_bytes());
        ctx.update(&self.bytes);
        let h = hex::encode(&ctx.finish().as_ref()[..8]).to_uppercase();
        format!("{}-{}-{}-{}", &h[0..4], &h[4..8], &h[8..12], &h[12..16])
    }

    fn hmac_sha256(&self, label: &[u8]) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.bytes);
        let tag = hmac::sign(&key, label);
        let mut out = [0u8; 32];
        out.copy_from_slice(tag.as_ref());
        out
    }

    /// Deterministic opaque entry identifier for `(folder_id, rel_path)` so a Blind Anchor
    /// tracks updates and tombstones without ever learning filenames or folder hierarchy.
    pub fn blind_entry_id(&self, folder_id: &str, rel_path: &str) -> String {
        let msg = format!("{}-blind-path-v1:{folder_id}:{rel_path}", self.domain);
        hex::encode(self.hmac_sha256(msg.as_bytes()))
    }

    fn meta_aead_key(&self) -> Result<LessSafeKey> {
        let label = format!("{}-blind-meta-key-v1", self.domain);
        let raw = self.hmac_sha256(label.as_bytes());
        let ub = UnboundKey::new(&CHACHA20_POLY1305, &raw)
            .map_err(|_| anyhow!("failed constructing meta AEAD key"))?;
        Ok(LessSafeKey::new(ub))
    }

    pub fn seal_envelope(&self, aad_str: &str, plaintext: &[u8]) -> Result<String> {
        let key = self.meta_aead_key()?;
        let rng = SystemRandom::new();
        let mut nonce_bytes = [0u8; 12];
        rng.fill(&mut nonce_bytes)
            .map_err(|_| anyhow!("CSPRNG failure generating envelope nonce"))?;
        let mut buf = plaintext.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(aad_str.as_bytes()),
            &mut buf,
        )
        .map_err(|_| anyhow!("AEAD seal failed"))?;
        let mut out = Vec::with_capacity(12 + buf.len());
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&buf);
        Ok(B64.encode(out))
    }

    pub fn open_envelope(&self, aad_str: &str, b64: &str) -> Result<Vec<u8>> {
        let raw = B64.decode(b64).context("invalid base64 blind envelope")?;
        if raw.len() < 12 + 16 {
            bail!("truncated blind envelope");
        }
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&raw[..12]);
        let mut ct = raw[12..].to_vec();
        let key = self.meta_aead_key()?;
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(aad_str.as_bytes()),
                &mut ct,
            )
            .map_err(|_| {
                anyhow!("blind envelope decryption failed (wrong vault key or tampered data)")
            })?;
        Ok(plain.to_vec())
    }

    pub fn seal_meta(&self, blind_id: &str, meta: &BlindFileMeta) -> Result<String> {
        let json = serde_json::to_vec(meta)?;
        let aad = format!("meta:{blind_id}");
        self.seal_envelope(&aad, &json)
    }

    pub fn open_meta(&self, blind_id: &str, enc_meta_b64: &str) -> Result<BlindFileMeta> {
        let aad = format!("meta:{blind_id}");
        let plain = self.open_envelope(&aad, enc_meta_b64)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    pub fn seal_chunks_list(&self, blind_id: &str, chunks: &[BlindChunkMap]) -> Result<String> {
        let json = serde_json::to_vec(chunks)?;
        let aad = format!("chunks:{blind_id}");
        self.seal_envelope(&aad, &json)
    }

    pub fn open_chunks_list(
        &self,
        blind_id: &str,
        enc_chunks_b64: &str,
    ) -> Result<Vec<BlindChunkMap>> {
        if enc_chunks_b64.is_empty() {
            return Ok(Vec::new());
        }
        let aad = format!("chunks:{blind_id}");
        let plain = self.open_envelope(&aad, enc_chunks_b64)?;
        Ok(serde_json::from_slice(&plain)?)
    }

    /// Keyed-convergent AEAD chunk encryption:
    /// - Deterministic under `(VaultKey, plain_hash)` so identical chunks still deduplicate across
    ///   files and edits on the Blind Anchor.
    /// - Keyed by the secret 256-bit `VaultKey`, preventing offline dictionary/confirmation attacks.
    /// - Returns `(enc_hash = SHA-256(ciphertext), ciphertext)`.
    pub fn seal_chunk(&self, plain_hash: &str, plain_bytes: &[u8]) -> Result<(String, Vec<u8>)> {
        let ck = self
            .hmac_sha256(format!("{}-blind-chunk-key-v1:{plain_hash}", self.domain).as_bytes());
        let cn_full = self
            .hmac_sha256(format!("{}-blind-chunk-nonce-v1:{plain_hash}", self.domain).as_bytes());
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&cn_full[..12]);

        let ub = UnboundKey::new(&CHACHA20_POLY1305, &ck)
            .map_err(|_| anyhow!("failed constructing chunk AEAD key"))?;
        let key = LessSafeKey::new(ub);

        let mut buf = plain_bytes.to_vec();
        key.seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce_bytes),
            Aad::from(plain_hash.as_bytes()),
            &mut buf,
        )
        .map_err(|_| anyhow!("blind chunk encryption failed"))?;
        let enc_hash = hex::encode(digest::digest(&SHA256, &buf).as_ref());
        Ok((enc_hash, buf))
    }

    /// Verifies ciphertext hash, decrypts chunk with `VaultKey`, and verifies plaintext SHA-256.
    pub fn open_chunk(
        &self,
        plain_hash: &str,
        enc_hash: &str,
        ciphertext: &[u8],
    ) -> Result<Vec<u8>> {
        let actual_enc = hex::encode(digest::digest(&SHA256, ciphertext).as_ref());
        if actual_enc != enc_hash {
            bail!("blind chunk hash mismatch: expected {enc_hash}, got {actual_enc}");
        }
        let ck = self
            .hmac_sha256(format!("{}-blind-chunk-key-v1:{plain_hash}", self.domain).as_bytes());
        let cn_full = self
            .hmac_sha256(format!("{}-blind-chunk-nonce-v1:{plain_hash}", self.domain).as_bytes());
        let mut nonce_bytes = [0u8; 12];
        nonce_bytes.copy_from_slice(&cn_full[..12]);

        let ub = UnboundKey::new(&CHACHA20_POLY1305, &ck)
            .map_err(|_| anyhow!("failed constructing chunk AEAD key"))?;
        let key = LessSafeKey::new(ub);

        let mut buf = ciphertext.to_vec();
        let plain = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce_bytes),
                Aad::from(plain_hash.as_bytes()),
                &mut buf,
            )
            .map_err(|_| anyhow!("blind chunk decryption failed"))?;
        let actual_plain = hex::encode(digest::digest(&SHA256, plain).as_ref());
        if actual_plain != plain_hash {
            bail!("decrypted chunk plaintext hash mismatch");
        }
        Ok(plain.to_vec())
    }
}

fn tighten_mode_0600(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
}

pub fn blind_chunk_path_in(root: &Path, blind_dir_name: &str, enc_hash: &str) -> Result<PathBuf> {
    if enc_hash.len() < 4 || !enc_hash.chars().all(|c| c.is_ascii_hexdigit()) {
        bail!("invalid blind chunk hash: {enc_hash}");
    }
    let shard = &enc_hash[..2];
    Ok(root
        .join(blind_dir_name)
        .join("chunks")
        .join(shard)
        .join(format!("{enc_hash}.vls")))
}

pub fn blind_chunk_path(root: &Path, enc_hash: &str) -> Result<PathBuf> {
    blind_chunk_path_in(root, &MeshProfile::valise().blind_dir_name, enc_hash)
}

pub fn has_blind_chunk_in(
    root: &Path,
    blind_dir_name: &str,
    enc_hash: &str,
    expected_len: Option<u32>,
) -> bool {
    let Ok(p) = blind_chunk_path_in(root, blind_dir_name, enc_hash) else {
        return false;
    };
    fs::metadata(&p)
        .map(|m| m.is_file() && expected_len.map(|l| m.len() == l as u64).unwrap_or(true))
        .unwrap_or(false)
}

pub fn has_blind_chunk(root: &Path, enc_hash: &str, expected_len: Option<u32>) -> bool {
    has_blind_chunk_in(
        root,
        &MeshProfile::valise().blind_dir_name,
        enc_hash,
        expected_len,
    )
}

pub fn write_blind_chunk_in(
    root: &Path,
    blind_dir_name: &str,
    tmp_prefix: &str,
    enc_hash: &str,
    ciphertext: &[u8],
) -> Result<()> {
    let actual = hex::encode(digest::digest(&SHA256, ciphertext).as_ref());
    if actual != enc_hash {
        bail!("refusing corrupt blind chunk: expected {enc_hash}, got {actual}");
    }
    let dst = blind_chunk_path_in(root, blind_dir_name, enc_hash)?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    if dst.is_file()
        && fs::metadata(&dst)
            .map(|m| m.len() == ciphertext.len() as u64)
            .unwrap_or(false)
    {
        return Ok(());
    }
    let tmp = dst
        .parent()
        .unwrap_or(root)
        .join(format!("{tmp_prefix}{}", uuid::Uuid::new_v4().simple()));
    fs::write(&tmp, ciphertext)?;
    fs::rename(&tmp, &dst)?;
    Ok(())
}

pub fn write_blind_chunk(root: &Path, enc_hash: &str, ciphertext: &[u8]) -> Result<()> {
    let p = MeshProfile::valise();
    write_blind_chunk_in(root, &p.blind_dir_name, &p.tmp_prefix, enc_hash, ciphertext)
}

pub fn read_blind_chunk_in(root: &Path, blind_dir_name: &str, enc_hash: &str) -> Result<Vec<u8>> {
    let p = blind_chunk_path_in(root, blind_dir_name, enc_hash)?;
    fs::read(&p).with_context(|| format!("missing blind chunk {enc_hash}"))
}

pub fn read_blind_chunk(root: &Path, enc_hash: &str) -> Result<Vec<u8>> {
    read_blind_chunk_in(root, &MeshProfile::valise().blind_dir_name, enc_hash)
}

pub fn gc_unreferenced_blind_chunks_in(
    root: &Path,
    blind_dir_name: &str,
    tmp_prefix: &str,
    referenced_hashes: &HashSet<String>,
) -> usize {
    let chunks_dir = root.join(blind_dir_name).join("chunks");
    if !chunks_dir.is_dir() {
        return 0;
    }
    let mut removed = 0usize;
    if let Ok(shards) = fs::read_dir(&chunks_dir) {
        for shard in shards.flatten() {
            if !shard.path().is_dir() {
                continue;
            }
            if let Ok(files) = fs::read_dir(shard.path()) {
                for entry in files.flatten() {
                    let p = entry.path();
                    if !p.is_file() {
                        continue;
                    }
                    let Some(name) = p.file_name().and_then(|s| s.to_str()) else {
                        continue;
                    };
                    if name.starts_with(tmp_prefix) {
                        continue;
                    }
                    if let Some(hash) = name.strip_suffix(".vls") {
                        if !referenced_hashes.contains(hash) && fs::remove_file(&p).is_ok() {
                            removed += 1;
                        }
                    }
                }
            }
        }
    }
    removed
}

pub fn gc_unreferenced_blind_chunks(root: &Path, referenced_hashes: &HashSet<String>) -> usize {
    let p = MeshProfile::valise();
    gc_unreferenced_blind_chunks_in(root, &p.blind_dir_name, &p.tmp_prefix, referenced_hashes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_blind_meta_and_chunk_roundtrip_and_isolation() {
        let vk1 = VaultKey::generate().unwrap();
        let vk2 = VaultKey::generate().unwrap();
        assert_ne!(vk1.fingerprint(), vk2.fingerprint());

        let bid = vk1.blind_entry_id("vault", "Finance/Tax2026.pdf");
        assert_eq!(bid.len(), 64);
        assert!(!bid.contains("Finance"));
        assert!(!bid.contains("Tax"));
        assert_ne!(bid, vk2.blind_entry_id("vault", "Finance/Tax2026.pdf"));

        let meta = BlindFileMeta {
            rel_path: "Finance/Tax2026.pdf".into(),
            size: 12345,
            mtime_ms: 1700000000000,
            mode: 0o644,
            deleted: false,
            file_hash: "a".repeat(64),
        };
        let enc_meta = vk1.seal_meta(&bid, &meta).unwrap();
        assert!(!enc_meta.contains("Tax2026"));
        let dec_meta = vk1.open_meta(&bid, &enc_meta).unwrap();
        assert_eq!(dec_meta.rel_path, meta.rel_path);
        assert_eq!(dec_meta.size, meta.size);
        assert!(vk2.open_meta(&bid, &enc_meta).is_err());
        assert!(vk1.open_meta("0000", &enc_meta).is_err());

        let plain = b"secret document chunk payload";
        let plain_hash = hex::encode(digest::digest(&SHA256, plain).as_ref());
        let (eh1, ct1) = vk1.seal_chunk(&plain_hash, plain).unwrap();
        let (eh2, ct2) = vk1.seal_chunk(&plain_hash, plain).unwrap();
        assert_eq!(eh1, eh2);
        assert_eq!(ct1, ct2);
        assert_ne!(eh1, plain_hash);

        let opened = vk1.open_chunk(&plain_hash, &eh1, &ct1).unwrap();
        assert_eq!(opened, plain);
        assert!(vk2.open_chunk(&plain_hash, &eh1, &ct1).is_err());

        let tmp = TempDir::new().unwrap();
        write_blind_chunk(tmp.path(), &eh1, &ct1).unwrap();
        assert!(has_blind_chunk(tmp.path(), &eh1, Some(ct1.len() as u32)));
        assert_eq!(read_blind_chunk(tmp.path(), &eh1).unwrap(), ct1);
        let mut keep = HashSet::new();
        keep.insert(eh1.clone());
        assert_eq!(gc_unreferenced_blind_chunks(tmp.path(), &keep), 0);
        keep.clear();
        assert_eq!(gc_unreferenced_blind_chunks(tmp.path(), &keep), 1);
        assert!(!has_blind_chunk(tmp.path(), &eh1, None));
    }
}
