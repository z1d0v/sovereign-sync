//! Deterministic fixed-bucket payload padding for metadata resistance.
//!
//! Before encrypting sensitive records destined for a Zero-Knowledge Blind Anchor (such as
//! password entries, TOTP secrets, or SSH private keys), padding plaintexts into coarse
//! power-of-4 buckets (`1 KiB`, `4 KiB`, `16 KiB`, `64 KiB`, …) prevents a compromised server
//! from distinguishing a 4-digit PIN from a 24-word recovery note by ciphertext size.
//!
//! Wire layout (inside AEAD ciphertext):
//! `[4-byte big-endian plaintext_len][plaintext bytes][CSPRNG random padding bytes]`

use anyhow::{anyhow, bail, Result};
use ring::rand::{SecureRandom, SystemRandom};

pub const DEFAULT_MIN_BUCKET: usize = 1024; // 1 KiB
const HEADER_LEN: usize = 4;

/// Computes the target padded bucket size for `plaintext_len` bytes, starting at `min_bucket`
/// (clamped to >= 64 bytes) and stepping by 4x (`1 KiB -> 4 KiB -> 16 KiB -> 64 KiB -> ...`).
pub fn bucket_size_for(plaintext_len: usize, min_bucket: usize) -> usize {
    let min_b = min_bucket.max(64);
    let needed = plaintext_len.saturating_add(HEADER_LEN);
    let mut bucket = min_b;
    while bucket < needed {
        bucket = bucket.saturating_mul(4);
    }
    bucket
}

/// Pads `plaintext` to a coarse bucket boundary with random trailing bytes.
pub fn pad_to_bucket(plaintext: &[u8], min_bucket: usize) -> Result<Vec<u8>> {
    if plaintext.len() > u32::MAX as usize {
        bail!("plaintext too large to pad: {} bytes", plaintext.len());
    }
    let bucket = bucket_size_for(plaintext.len(), min_bucket);
    let mut out = vec![0u8; bucket];
    let len_be = (plaintext.len() as u32).to_be_bytes();
    out[..HEADER_LEN].copy_from_slice(&len_be);
    out[HEADER_LEN..HEADER_LEN + plaintext.len()].copy_from_slice(plaintext);

    let pad_start = HEADER_LEN + plaintext.len();
    if pad_start < bucket {
        let rng = SystemRandom::new();
        rng.fill(&mut out[pad_start..])
            .map_err(|_| anyhow!("CSPRNG failure generating padding bytes"))?;
    }
    Ok(out)
}

/// Convenience wrapper using [`DEFAULT_MIN_BUCKET`] (1 KiB).
pub fn pad_default(plaintext: &[u8]) -> Result<Vec<u8>> {
    pad_to_bucket(plaintext, DEFAULT_MIN_BUCKET)
}

/// Removes fixed-bucket padding and returns the exact original plaintext bytes.
pub fn unpad_from_bucket(padded: &[u8]) -> Result<Vec<u8>> {
    if padded.len() < HEADER_LEN {
        bail!("truncated padded payload (len={})", padded.len());
    }
    let len = u32::from_be_bytes([padded[0], padded[1], padded[2], padded[3]]) as usize;
    let end = HEADER_LEN
        .checked_add(len)
        .ok_or_else(|| anyhow!("padded length overflow"))?;
    if end > padded.len() {
        bail!(
            "corrupt padded length: header claims {} bytes, buffer only has {}",
            len,
            padded.len() - HEADER_LEN
        );
    }
    Ok(padded[HEADER_LEN..end].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bucket_padding_hides_size_and_roundtrips() {
        let pin = b"1234";
        let login = br#"{"title":"Example","user":"alice","pass":"correct-horse-battery-staple"}"#;
        let big_note = vec![b'A'; 2500];

        let p_pin = pad_default(pin).unwrap();
        let p_login = pad_default(login).unwrap();
        let p_big = pad_default(&big_note).unwrap();

        // Both a 4-byte PIN and a full login JSON produce identical 1 KiB ciphertexts!
        assert_eq!(p_pin.len(), 1024);
        assert_eq!(p_login.len(), 1024);
        // 2500-byte note steps cleanly to 4 KiB
        assert_eq!(p_big.len(), 4096);

        // Two pads of the same plaintext have distinct random trailing bytes
        let p_pin_2 = pad_default(pin).unwrap();
        assert_ne!(p_pin, p_pin_2);

        assert_eq!(unpad_from_bucket(&p_pin).unwrap(), pin);
        assert_eq!(unpad_from_bucket(&p_login).unwrap(), login);
        assert_eq!(unpad_from_bucket(&p_big).unwrap(), big_note);
        assert_eq!(unpad_from_bucket(&pad_default(b"").unwrap()).unwrap(), b"");

        // Corrupt length rejected cleanly
        let mut bad = p_pin.clone();
        bad[0] = 0x7f;
        assert!(unpad_from_bucket(&bad).is_err());
    }
}
