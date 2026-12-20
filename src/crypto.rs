use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::agreement::{self, EphemeralPrivateKey, UnparsedPublicKey, ECDH_P256};
use ring::digest::{self, SHA256};
use ring::hkdf::{self, HKDF_SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{
    EcdsaKeyPair, KeyPair, UnparsedPublicKey as SigUnparsedPublicKey, ECDSA_P256_SHA256_FIXED,
    ECDSA_P256_SHA256_FIXED_SIGNING,
};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::MeshProfile;

/// Maximum plaintext or ciphertext frame size (8 MiB).
pub const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const FRAME_TYPE_CONTROL: u8 = 0x01;
pub const FRAME_TYPE_BLOCK: u8 = 0x02;

/// Callback trait allowing non-extractable hardware-backed P-256 keys (e.g. Android StrongBox/TEE
/// or macOS Secure Enclave) to sign handshake transcripts without exporting private key material.
pub trait ExternalP256Signer: Send + Sync {
    fn sign_p1363(&self, message: &[u8]) -> Result<Vec<u8>>;
}

enum IdentitySigner {
    LocalPkcs8(Vec<u8>),
    External(Arc<dyn ExternalP256Signer>),
}

pub struct DeviceIdentity {
    signer: IdentitySigner,
    pub public_key: Vec<u8>, // 65-byte uncompressed SEC1 P-256 point (0x04 || X || Y)
    pub device_id: String,   // 32 lowercase hex chars = first 16 bytes of SHA-256(public_key)
}

impl DeviceIdentity {
    pub fn load_or_generate(path: &Path) -> Result<Self> {
        if path.exists() {
            let bytes = fs::read(path)
                .with_context(|| format!("failed reading identity key at {}", path.display()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            Self::from_pkcs8(bytes)
        } else {
            let rng = SystemRandom::new();
            let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
                .map_err(|_| anyhow!("failed to generate ECDSA P-256 identity keypair"))?;
            let pkcs8_bytes = doc.as_ref().to_vec();
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, &pkcs8_bytes)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            Self::from_pkcs8(pkcs8_bytes)
        }
    }

    pub fn generate_ephemeral_for_test() -> Result<Self> {
        let rng = SystemRandom::new();
        let doc = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng)
            .map_err(|_| anyhow!("failed to generate test identity"))?;
        Self::from_pkcs8(doc.as_ref().to_vec())
    }

    pub fn from_pkcs8(pkcs8_bytes: Vec<u8>) -> Result<Self> {
        let rng = SystemRandom::new();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &pkcs8_bytes, &rng)
            .map_err(|_| anyhow!("invalid PKCS#8 ECDSA P-256 identity key"))?;
        let public_key = kp.public_key().as_ref().to_vec();
        if public_key.len() != 65 || public_key[0] != 0x04 {
            bail!(
                "unexpected P-256 public key format (len={})",
                public_key.len()
            );
        }
        let device_id = derive_device_id(&public_key);
        Ok(Self {
            signer: IdentitySigner::LocalPkcs8(pkcs8_bytes),
            public_key,
            device_id,
        })
    }

    /// Construct an identity backed by an external hardware signer (e.g. AndroidKeyStore TEE/StrongBox).
    pub fn from_external_signer(
        public_key: Vec<u8>,
        signer: Arc<dyn ExternalP256Signer>,
    ) -> Result<Self> {
        if public_key.len() != 65 || public_key[0] != 0x04 {
            bail!(
                "unexpected uncompressed P-256 public key (len={})",
                public_key.len()
            );
        }
        let device_id = derive_device_id(&public_key);
        Ok(Self {
            signer: IdentitySigner::External(signer),
            public_key,
            device_id,
        })
    }

    pub fn public_key_b64(&self) -> String {
        B64.encode(&self.public_key)
    }

    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>> {
        match &self.signer {
            IdentitySigner::LocalPkcs8(pkcs8_bytes) => {
                let rng = SystemRandom::new();
                let kp = EcdsaKeyPair::from_pkcs8(
                    &ECDSA_P256_SHA256_FIXED_SIGNING,
                    pkcs8_bytes,
                    &rng,
                )
                .map_err(|_| anyhow!("failed loading keypair for signing"))?;
                let sig = kp
                    .sign(&rng, message)
                    .map_err(|_| anyhow!("ECDSA signing failed"))?;
                Ok(sig.as_ref().to_vec())
            }
            IdentitySigner::External(ext) => {
                let sig = ext.sign_p1363(message)?;
                if sig.len() != 64 {
                    bail!(
                        "external hardware signer returned invalid P1363 signature length: {}",
                        sig.len()
                    );
                }
                Ok(sig)
            }
        }
    }
}

pub fn derive_device_id(uncompressed_pub: &[u8]) -> String {
    let digest = digest::digest(&SHA256, uncompressed_pub);
    hex::encode(&digest.as_ref()[..16])
}

pub fn format_device_id(device_id: &str) -> String {
    let upper = device_id.to_uppercase();
    upper
        .as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or(""))
        .collect::<Vec<_>>()
        .join("-")
}

pub fn verify_p256_signature(uncompressed_pub: &[u8], message: &[u8], sig: &[u8]) -> Result<()> {
    if uncompressed_pub.len() != 65 || uncompressed_pub[0] != 0x04 {
        bail!("invalid peer public key length");
    }
    if sig.len() != 64 {
        bail!("invalid P1363 ECDSA signature length: {}", sig.len());
    }
    let pk = SigUnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, uncompressed_pub);
    pk.verify(message, sig)
        .map_err(|_| anyhow!("peer ECDSA signature verification failed"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EphHelloPacket {
    protocol_version: u32,
    ephemeral_pub: String,
    nonce: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct IdentityAuthPacket {
    device_id: String,
    device_name: String,
    identity_pub: String,
    signature: String,
}

#[derive(Debug, Clone)]
pub struct PeerHandshakeInfo {
    pub device_id: String,
    pub device_name: String,
    pub identity_pub: Vec<u8>,
    pub sas_code: String, // 6-digit string e.g. "482917"
}

pub struct EncryptedStream {
    stream: TcpStream,
    tx_key: LessSafeKey,
    rx_key: LessSafeKey,
    tx_seq: u64,
    rx_seq: u64,
}

impl EncryptedStream {
    pub async fn write_frame(&mut self, frame_type: u8, payload: &[u8]) -> Result<()> {
        if payload.len() + 1 > MAX_FRAME_BYTES {
            bail!("outgoing frame exceeds maximum size");
        }
        let mut buf = Vec::with_capacity(1 + payload.len() + 16);
        buf.push(frame_type);
        buf.extend_from_slice(payload);

        let nonce = make_nonce(self.tx_seq);
        self.tx_seq = self
            .tx_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("tx nonce overflow"))?;

        self.tx_key
            .seal_in_place_append_tag(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("AES-GCM seal failed"))?;

        let len = buf.len() as u32;
        self.stream.write_all(&len.to_be_bytes()).await?;
        self.stream.write_all(&buf).await?;
        self.stream.flush().await?;
        Ok(())
    }

    pub async fn read_frame(&mut self) -> Result<(u8, Vec<u8>)> {
        let mut len_buf = [0u8; 4];
        self.stream.read_exact(&mut len_buf).await?;
        let len = u32::from_be_bytes(len_buf) as usize;
        if len < 17 || len > MAX_FRAME_BYTES + 16 {
            bail!("invalid encrypted frame length: {len}");
        }

        let mut buf = vec![0u8; len];
        self.stream.read_exact(&mut buf).await?;

        let nonce = make_nonce(self.rx_seq);
        self.rx_seq = self
            .rx_seq
            .checked_add(1)
            .ok_or_else(|| anyhow!("rx nonce overflow"))?;

        let plaintext = self
            .rx_key
            .open_in_place(nonce, Aad::empty(), &mut buf)
            .map_err(|_| anyhow!("AES-GCM authentication failed"))?;

        if plaintext.is_empty() {
            bail!("empty decrypted frame");
        }
        let frame_type = plaintext[0];
        let body = plaintext[1..].to_vec();
        Ok((frame_type, body))
    }

    pub fn peer_addr(&self) -> Result<std::net::SocketAddr> {
        Ok(self.stream.peer_addr()?)
    }
}

fn make_nonce(seq: u64) -> Nonce {
    let mut n = [0u8; 12];
    n[4..12].copy_from_slice(&seq.to_be_bytes());
    Nonce::assume_unique_for_key(n)
}

async fn write_plain_json<T: Serialize>(stream: &mut TcpStream, msg: &T) -> Result<()> {
    let data = serde_json::to_vec(msg)?;
    if data.len() > 64 * 1024 {
        bail!("handshake message too large");
    }
    stream
        .write_all(&(data.len() as u32).to_be_bytes())
        .await?;
    stream.write_all(&data).await?;
    stream.flush().await?;
    Ok(())
}

async fn read_plain_json<T: for<'de> Deserialize<'de>>(stream: &mut TcpStream) -> Result<T> {
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > 64 * 1024 {
        bail!("invalid handshake length: {len}");
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    Ok(serde_json::from_slice(&buf)?)
}

fn compute_ephemeral_transcript(
    protocol_tag: &str,
    c_eph_pub: &[u8],
    c_nonce: &[u8],
    s_eph_pub: &[u8],
    s_nonce: &[u8],
) -> [u8; 32] {
    let mut ctx = digest::Context::new(&SHA256);
    ctx.update(protocol_tag.as_bytes());
    for part in [c_eph_pub, c_nonce, s_eph_pub, s_nonce] {
        ctx.update(&(part.len() as u32).to_be_bytes());
        ctx.update(part);
    }
    let d = ctx.finish();
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

fn compute_sas_code(
    protocol_tag: &str,
    eph_transcript: &[u8; 32],
    c_id_pub: &[u8],
    s_id_pub: &[u8],
) -> String {
    let mut ctx = digest::Context::new(&SHA256);
    let label = format!("{protocol_tag}-sas");
    ctx.update(label.as_bytes());
    ctx.update(eph_transcript);
    ctx.update(&(c_id_pub.len() as u32).to_be_bytes());
    ctx.update(c_id_pub);
    ctx.update(&(s_id_pub.len() as u32).to_be_bytes());
    ctx.update(s_id_pub);
    let d = ctx.finish();
    let b = d.as_ref();
    let num = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{num:06}")
}

struct KeyLen(usize);
impl hkdf::KeyType for KeyLen {
    fn len(&self) -> usize {
        self.0
    }
}

fn derive_session_keys(
    protocol_tag: &str,
    shared_secret: &[u8],
    eph_transcript: &[u8; 32],
) -> Result<([u8; 32], [u8; 32])> {
    let salt = hkdf::Salt::new(HKDF_SHA256, eph_transcript);
    let prk = salt.extract(shared_secret);

    let mut c2s = [0u8; 32];
    let mut s2c = [0u8; 32];
    let c2s_label = format!("{protocol_tag}-c2s-key");
    let s2c_label = format!("{protocol_tag}-s2c-key");

    prk.expand(&[c2s_label.as_bytes()], KeyLen(32))
        .map_err(|_| anyhow!("hkdf expand c2s failed"))?
        .fill(&mut c2s)
        .map_err(|_| anyhow!("hkdf fill c2s failed"))?;

    prk.expand(&[s2c_label.as_bytes()], KeyLen(32))
        .map_err(|_| anyhow!("hkdf expand s2c failed"))?
        .fill(&mut s2c)
        .map_err(|_| anyhow!("hkdf fill s2c failed"))?;

    Ok((c2s, s2c))
}

fn build_auth_payload(role_tag: &[u8], eph_transcript: &[u8; 32]) -> Vec<u8> {
    let mut out = Vec::with_capacity(role_tag.len() + 32);
    out.extend_from_slice(role_tag);
    out.extend_from_slice(eph_transcript);
    out
}

/// Client-side Noise-style authenticated ECDH+ECDSA handshake parameterized by [`MeshProfile`].
pub async fn handshake_client_with_profile(
    mut stream: TcpStream,
    identity: &DeviceIdentity,
    device_name: &str,
    profile: &MeshProfile,
) -> Result<(EncryptedStream, PeerHandshakeInfo)> {
    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| anyhow!("ephemeral ECDH keygen failed"))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| anyhow!("ephemeral ECDH pubkey failed"))?
        .as_ref()
        .to_vec();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).map_err(|_| anyhow!("CSPRNG failed"))?;

    write_plain_json(
        &mut stream,
        &EphHelloPacket {
            protocol_version: profile.protocol_version,
            ephemeral_pub: B64.encode(&eph_pub),
            nonce: B64.encode(nonce),
        },
    )
    .await?;

    let server_eph: EphHelloPacket = read_plain_json(&mut stream).await?;
    if server_eph.protocol_version != profile.protocol_version {
        bail!(
            "unsupported peer protocol version: {}",
            server_eph.protocol_version
        );
    }
    let s_eph_pub = B64.decode(&server_eph.ephemeral_pub)?;
    let s_nonce = B64.decode(&server_eph.nonce)?;

    let eph_transcript = compute_ephemeral_transcript(
        &profile.protocol_tag,
        &eph_pub,
        &nonce,
        &s_eph_pub,
        &s_nonce,
    );
    let shared_secret = agreement::agree_ephemeral(
        eph_priv,
        &UnparsedPublicKey::new(&ECDH_P256, &s_eph_pub),
        |key_material| Ok::<Vec<u8>, anyhow::Error>(key_material.to_vec()),
    )
    .map_err(|_| anyhow!("ECDH key agreement failed"))??;

    let (c2s_bytes, s2c_bytes) =
        derive_session_keys(&profile.protocol_tag, &shared_secret, &eph_transcript)?;
    let tx_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &c2s_bytes).map_err(|_| anyhow!("invalid c2s key"))?,
    );
    let rx_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &s2c_bytes).map_err(|_| anyhow!("invalid s2c key"))?,
    );

    let mut enc = EncryptedStream {
        stream,
        tx_key,
        rx_key,
        tx_seq: 0,
        rx_seq: 0,
    };

    let c_auth_tag = format!("{}-client-auth", profile.protocol_tag);
    let s_auth_tag = format!("{}-server-auth", profile.protocol_tag);

    let c_sig = identity.sign(&build_auth_payload(c_auth_tag.as_bytes(), &eph_transcript))?;
    let c_auth_bytes = serde_json::to_vec(&IdentityAuthPacket {
        device_id: identity.device_id.clone(),
        device_name: device_name.to_string(),
        identity_pub: B64.encode(&identity.public_key),
        signature: B64.encode(&c_sig),
    })?;
    enc.write_frame(FRAME_TYPE_CONTROL, &c_auth_bytes).await?;

    let (ft, body) = enc.read_frame().await?;
    if ft != FRAME_TYPE_CONTROL {
        bail!("expected control frame for ServerAuth");
    }
    let s_auth: IdentityAuthPacket = serde_json::from_slice(&body)?;
    let s_id_pub = B64.decode(&s_auth.identity_pub)?;
    if derive_device_id(&s_id_pub) != s_auth.device_id {
        bail!("server device_id does not match identity public key");
    }
    let s_sig = B64.decode(&s_auth.signature)?;
    verify_p256_signature(
        &s_id_pub,
        &build_auth_payload(s_auth_tag.as_bytes(), &eph_transcript),
        &s_sig,
    )?;

    let sas_code = compute_sas_code(
        &profile.protocol_tag,
        &eph_transcript,
        &identity.public_key,
        &s_id_pub,
    );
    Ok((
        enc,
        PeerHandshakeInfo {
            device_id: s_auth.device_id,
            device_name: s_auth.device_name,
            identity_pub: s_id_pub,
            sas_code,
        },
    ))
}

/// Server-side Noise-style authenticated ECDH+ECDSA handshake parameterized by [`MeshProfile`].
pub async fn handshake_server_with_profile(
    mut stream: TcpStream,
    identity: &DeviceIdentity,
    device_name: &str,
    profile: &MeshProfile,
) -> Result<(EncryptedStream, PeerHandshakeInfo)> {
    let client_eph: EphHelloPacket = read_plain_json(&mut stream).await?;
    if client_eph.protocol_version != profile.protocol_version {
        bail!(
            "unsupported client protocol version: {}",
            client_eph.protocol_version
        );
    }
    let c_eph_pub = B64.decode(&client_eph.ephemeral_pub)?;
    let c_nonce = B64.decode(&client_eph.nonce)?;

    let rng = SystemRandom::new();
    let eph_priv = EphemeralPrivateKey::generate(&ECDH_P256, &rng)
        .map_err(|_| anyhow!("ephemeral ECDH keygen failed"))?;
    let eph_pub = eph_priv
        .compute_public_key()
        .map_err(|_| anyhow!("ephemeral ECDH pubkey failed"))?
        .as_ref()
        .to_vec();
    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).map_err(|_| anyhow!("CSPRNG failed"))?;

    write_plain_json(
        &mut stream,
        &EphHelloPacket {
            protocol_version: profile.protocol_version,
            ephemeral_pub: B64.encode(&eph_pub),
            nonce: B64.encode(nonce),
        },
    )
    .await?;

    let eph_transcript = compute_ephemeral_transcript(
        &profile.protocol_tag,
        &c_eph_pub,
        &c_nonce,
        &eph_pub,
        &nonce,
    );
    let shared_secret = agreement::agree_ephemeral(
        eph_priv,
        &UnparsedPublicKey::new(&ECDH_P256, &c_eph_pub),
        |key_material| Ok::<Vec<u8>, anyhow::Error>(key_material.to_vec()),
    )
    .map_err(|_| anyhow!("ECDH key agreement failed"))??;

    let (c2s_bytes, s2c_bytes) =
        derive_session_keys(&profile.protocol_tag, &shared_secret, &eph_transcript)?;
    let tx_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &s2c_bytes).map_err(|_| anyhow!("invalid s2c key"))?,
    );
    let rx_key = LessSafeKey::new(
        UnboundKey::new(&AES_256_GCM, &c2s_bytes).map_err(|_| anyhow!("invalid c2s key"))?,
    );

    let mut enc = EncryptedStream {
        stream,
        tx_key,
        rx_key,
        tx_seq: 0,
        rx_seq: 0,
    };

    let c_auth_tag = format!("{}-client-auth", profile.protocol_tag);
    let s_auth_tag = format!("{}-server-auth", profile.protocol_tag);

    let (ft, body) = enc.read_frame().await?;
    if ft != FRAME_TYPE_CONTROL {
        bail!("expected control frame for ClientAuth");
    }
    let c_auth: IdentityAuthPacket = serde_json::from_slice(&body)?;
    let c_id_pub = B64.decode(&c_auth.identity_pub)?;
    if derive_device_id(&c_id_pub) != c_auth.device_id {
        bail!("client device_id does not match identity public key");
    }
    let c_sig = B64.decode(&c_auth.signature)?;
    verify_p256_signature(
        &c_id_pub,
        &build_auth_payload(c_auth_tag.as_bytes(), &eph_transcript),
        &c_sig,
    )?;

    let s_sig = identity.sign(&build_auth_payload(s_auth_tag.as_bytes(), &eph_transcript))?;
    let s_auth_bytes = serde_json::to_vec(&IdentityAuthPacket {
        device_id: identity.device_id.clone(),
        device_name: device_name.to_string(),
        identity_pub: B64.encode(&identity.public_key),
        signature: B64.encode(&s_sig),
    })?;
    enc.write_frame(FRAME_TYPE_CONTROL, &s_auth_bytes).await?;

    let sas_code = compute_sas_code(
        &profile.protocol_tag,
        &eph_transcript,
        &c_id_pub,
        &identity.public_key,
    );
    Ok((
        enc,
        PeerHandshakeInfo {
            device_id: c_auth.device_id,
            device_name: c_auth.device_name,
            identity_pub: c_id_pub,
            sas_code,
        },
    ))
}

/// Convenience wrapper using the Valise profile.
pub async fn handshake_client(
    stream: TcpStream,
    identity: &DeviceIdentity,
    device_name: &str,
) -> Result<(EncryptedStream, PeerHandshakeInfo)> {
    handshake_client_with_profile(stream, identity, device_name, &MeshProfile::valise()).await
}

/// Convenience wrapper using the Valise profile.
pub async fn handshake_server(
    stream: TcpStream,
    identity: &DeviceIdentity,
    device_name: &str,
) -> Result<(EncryptedStream, PeerHandshakeInfo)> {
    handshake_server_with_profile(stream, identity, device_name, &MeshProfile::valise()).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_handshake_and_encrypted_frames_and_domain_separation() {
        let server_id = DeviceIdentity::generate_ephemeral_for_test().unwrap();
        let client_id = DeviceIdentity::generate_ephemeral_for_test().unwrap();
        let signet_profile = MeshProfile::new("signet", "Signet", "signet-v1", 47757);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let p_srv = signet_profile.clone();
        let server_task = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            let (mut enc, peer) = handshake_server_with_profile(sock, &server_id, "server", &p_srv)
                .await
                .unwrap();
            let (ft, msg) = enc.read_frame().await.unwrap();
            assert_eq!(ft, FRAME_TYPE_CONTROL);
            assert_eq!(msg, b"hello signet world");
            enc.write_frame(FRAME_TYPE_BLOCK, b"secret-delta")
                .await
                .unwrap();
            peer
        });

        let sock = TcpStream::connect(addr).await.unwrap();
        let (mut c_enc, c_peer) =
            handshake_client_with_profile(sock, &client_id, "client", &signet_profile)
                .await
                .unwrap();
        c_enc
            .write_frame(FRAME_TYPE_CONTROL, b"hello signet world")
            .await
            .unwrap();
        let (ft, reply) = c_enc.read_frame().await.unwrap();
        assert_eq!(ft, FRAME_TYPE_BLOCK);
        assert_eq!(reply, b"secret-delta");

        let s_peer = server_task.await.unwrap();
        assert_eq!(c_peer.sas_code, s_peer.sas_code);
        assert_eq!(s_peer.device_id, client_id.device_id);
    }

    #[tokio::test]
    async fn test_external_hardware_signer_identity() {
        struct MockHwSigner(DeviceIdentity);
        impl ExternalP256Signer for MockHwSigner {
            fn sign_p1363(&self, message: &[u8]) -> Result<Vec<u8>> {
                self.0.sign(message)
            }
        }
        let inner = DeviceIdentity::generate_ephemeral_for_test().unwrap();
        let pub_bytes = inner.public_key.clone();
        let expected_id = inner.device_id.clone();
        let hw_id =
            DeviceIdentity::from_external_signer(pub_bytes, Arc::new(MockHwSigner(inner))).unwrap();
        assert_eq!(hw_id.device_id, expected_id);

        let server_id = DeviceIdentity::generate_ephemeral_for_test().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (sock, _) = listener.accept().await.unwrap();
            handshake_server(sock, &server_id, "srv").await.unwrap().1
        });
        let sock = TcpStream::connect(addr).await.unwrap();
        let (_, c_peer) = handshake_client(sock, &hw_id, "hw-phone").await.unwrap();
        let s_peer = srv.await.unwrap();
        assert_eq!(c_peer.sas_code, s_peer.sas_code);
        assert_eq!(s_peer.device_id, expected_id);
    }
}
