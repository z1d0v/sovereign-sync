//! Human-verifiable disaster recovery primitives:
//! - Standard **BIP-39 24-word recovery phrases** (256-bit entropy + 8-bit SHA-256 checksum).
//! - Standard **GF(256) Shamir Secret Sharing** (`k-of-n`, e.g. `2-of-3`) with checksummed
//!   portable share strings (`ss1-<index>-<k>of<n>-<b64url>-<crc16hex>`) so a root recovery
//!   key can be split across independent physical locations with zero single point of failure.

use anyhow::{anyhow, bail, Context, Result};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64URL, Engine};
use bip39::{Language, Mnemonic};
use ring::digest::{self, SHA256};
use ring::rand::{SecureRandom, SystemRandom};
use std::collections::HashSet;

/// Encodes any 32-byte (256-bit) secret key into a standard BIP-39 24-word English phrase.
pub fn secret_to_mnemonic(secret: &[u8; 32]) -> Result<String> {
    let m = Mnemonic::from_entropy_in(Language::English, secret)
        .map_err(|e| anyhow!("BIP-39 encoding failed: {e}"))?;
    Ok(m.to_string())
}

/// Decodes and checksum-verifies a standard BIP-39 24-word English recovery phrase back into 32 bytes.
pub fn mnemonic_to_secret(phrase: &str) -> Result<[u8; 32]> {
    let normalized = phrase
        .split_whitespace()
        .map(|w| w.to_lowercase())
        .collect::<Vec<_>>()
        .join(" ");
    let m = Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|e| anyhow!("Invalid BIP-39 recovery phrase: {e}"))?;
    let entropy = m.to_entropy();
    if entropy.len() != 32 {
        bail!(
            "Recovery phrase must encode a 256-bit (24-word) key, got {} bytes",
            entropy.len()
        );
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&entropy);
    Ok(out)
}

/// Generates a fresh 32-byte random secret along with its 24-word BIP-39 recovery phrase.
pub fn generate_recovery_secret() -> Result<([u8; 32], String)> {
    let rng = SystemRandom::new();
    let mut secret = [0u8; 32];
    rng.fill(&mut secret)
        .map_err(|_| anyhow!("CSPRNG failure generating recovery secret"))?;
    let phrase = secret_to_mnemonic(&secret)?;
    Ok((secret, phrase))
}

// ============================================================================
// GF(256) Shamir Secret Sharing (Rijndael irreducible polynomial x^8+x^4+x^3+x+1 = 0x11b)
// ============================================================================

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut p: u8 = 0;
    for _ in 0..8 {
        if (b & 1) != 0 {
            p ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1b;
        }
        b >>= 1;
    }
    p
}

#[inline]
fn gf_pow(mut base: u8, mut exp: u8) -> u8 {
    let mut acc: u8 = 1;
    while exp > 0 {
        if (exp & 1) != 0 {
            acc = gf_mul(acc, base);
        }
        base = gf_mul(base, base);
        exp >>= 1;
    }
    acc
}

#[inline]
fn gf_inv(a: u8) -> Result<u8> {
    if a == 0 {
        bail!("division by zero in GF(256)");
    }
    // By Fermat's little theorem in GF(2^8), a^-1 = a^254
    Ok(gf_pow(a, 254))
}

#[inline]
fn eval_poly(coeffs: &[u8], x: u8) -> u8 {
    // Horner's method: coeffs[0] is constant term (secret byte)
    let mut acc = 0u8;
    for &c in coeffs.iter().rev() {
        acc = gf_mul(acc, x) ^ c;
    }
    acc
}

fn share_checksum(index: u8, threshold: u8, total: u8, data: &[u8]) -> String {
    let mut ctx = digest::Context::new(&SHA256);
    ctx.update(b"sovereign-sync-sss-v1:");
    ctx.update(&[index, threshold, total]);
    ctx.update(data);
    hex::encode(&ctx.finish().as_ref()[..2])
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShamirShare {
    pub index: u8,     // 1..=total (x-coordinate, non-zero)
    pub threshold: u8, // k (2..=total)
    pub total: u8,     // n (threshold..=255)
    pub data: Vec<u8>, // y-values for each secret byte
}

impl ShamirShare {
    /// Formats a share as a compact, checksummed string: `ss1.<idx>.<k>of<n>.<b64url>.<chk4>`.
    pub fn to_portable_string(&self) -> String {
        let b64 = B64URL.encode(&self.data);
        let chk = share_checksum(self.index, self.threshold, self.total, &self.data);
        format!(
            "ss1.{}.{}of{}.{}.{}",
            self.index, self.threshold, self.total, b64, chk
        )
    }

    /// Parses and verifies the integrity checksum of a portable share string.
    pub fn parse_portable_string(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.trim().split('.').collect();
        if parts.len() != 5 || parts[0] != "ss1" {
            bail!("invalid Shamir share format (expected ss1.<idx>.<k>of<n>.<data>.<chk>)");
        }
        let index: u8 = parts[1].parse().context("invalid share index")?;
        let (k_str, n_str) = parts[2]
            .split_once("of")
            .ok_or_else(|| anyhow!("invalid k-of-n segment"))?;
        let threshold: u8 = k_str.parse().context("invalid share threshold")?;
        let total: u8 = n_str.parse().context("invalid share total")?;
        if index == 0 || threshold < 2 || total < threshold || index > total {
            bail!("invalid Shamir parameters: idx={index}, k={threshold}, n={total}");
        }
        let data = B64URL
            .decode(parts[3])
            .context("invalid base64url share payload")?;
        if data.is_empty() {
            bail!("empty Shamir share payload");
        }
        let expected_chk = share_checksum(index, threshold, total, &data);
        if parts[4].to_lowercase() != expected_chk {
            bail!("Shamir share checksum mismatch (typo or corrupted share)");
        }
        Ok(Self {
            index,
            threshold,
            total,
            data,
        })
    }
}

/// Splits `secret` into `total` shares such that any `threshold` shares reconstruct `secret`,
/// while any `threshold - 1` shares reveal information-theoretically zero bits.
pub fn split_secret_shamir(secret: &[u8], threshold: u8, total: u8) -> Result<Vec<ShamirShare>> {
    if secret.is_empty() {
        bail!("cannot split empty secret");
    }
    if threshold < 2 {
        bail!("Shamir threshold must be >= 2");
    }
    if total < threshold {
        bail!("Shamir total shares ({total}) must be >= threshold ({threshold})");
    }
    let rng = SystemRandom::new();
    let degree = (threshold - 1) as usize;
    let mut shares: Vec<ShamirShare> = (1..=total)
        .map(|idx| ShamirShare {
            index: idx,
            threshold,
            total,
            data: Vec::with_capacity(secret.len()),
        })
        .collect();

    let mut coeffs = vec![0u8; threshold as usize];
    for &secret_byte in secret {
        coeffs[0] = secret_byte;
        rng.fill(&mut coeffs[1..=degree])
            .map_err(|_| anyhow!("CSPRNG failure generating Shamir polynomial"))?;
        for s in &mut shares {
            s.data.push(eval_poly(&coeffs, s.index));
        }
    }
    Ok(shares)
}

/// Reconstructs the original secret from at least `threshold` distinct Shamir shares using
/// Lagrange interpolation at `x = 0` over GF(256).
pub fn combine_secret_shamir(shares: &[ShamirShare]) -> Result<Vec<u8>> {
    if shares.is_empty() {
        bail!("no Shamir shares provided");
    }
    let k = shares[0].threshold as usize;
    let n = shares[0].total;
    let secret_len = shares[0].data.len();
    if shares.len() < k {
        bail!(
            "insufficient Shamir shares: need at least {k}, got {}",
            shares.len()
        );
    }

    let mut seen_idx = HashSet::new();
    let mut usable: Vec<&ShamirShare> = Vec::with_capacity(k);
    for s in shares {
        if s.threshold as usize != k || s.total != n || s.data.len() != secret_len {
            bail!("mismatched Shamir share parameters or length");
        }
        if s.index == 0 || !seen_idx.insert(s.index) {
            bail!("duplicate or zero Shamir share index: {}", s.index);
        }
        if usable.len() < k {
            usable.push(s);
        }
    }

    // Precompute Lagrange basis coefficients l_i(0) = prod_{j != i} x_j / (x_j ^ x_i)
    let mut lagrange = vec![0u8; k];
    for i in 0..k {
        let xi = usable[i].index;
        let mut num = 1u8;
        let mut den = 1u8;
        for j in 0..k {
            if i == j {
                continue;
            }
            let xj = usable[j].index;
            num = gf_mul(num, xj);
            den = gf_mul(den, xj ^ xi);
        }
        lagrange[i] = gf_mul(num, gf_inv(den)?);
    }

    let mut out = vec![0u8; secret_len];
    for byte_pos in 0..secret_len {
        let mut val = 0u8;
        for i in 0..k {
            val ^= gf_mul(usable[i].data[byte_pos], lagrange[i]);
        }
        out[byte_pos] = val;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bip39_24_word_roundtrip_and_checksum() {
        let (secret, phrase) = generate_recovery_secret().unwrap();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24);

        // Case/whitespace normalization works
        let messy = format!("  {}  ", phrase.to_uppercase().replace(' ', "   "));
        let decoded = mnemonic_to_secret(&messy).unwrap();
        assert_eq!(decoded, secret);

        // Tampering with one word fails checksum!
        let mut bad_words = words.clone();
        bad_words[0] = if bad_words[0] == "abandon" {
            "ability"
        } else {
            "abandon"
        };
        assert!(mnemonic_to_secret(&bad_words.join(" ")).is_err());
    }

    #[test]
    fn test_shamir_2_of_3_and_3_of_5_roundtrip_and_integrity() {
        let (secret, _) = generate_recovery_secret().unwrap();
        let shares = split_secret_shamir(&secret, 2, 3).unwrap();
        assert_eq!(shares.len(), 3);

        // Any 2-of-3 pair recovers the exact 32-byte secret
        let encoded: Vec<String> = shares.iter().map(|s| s.to_portable_string()).collect();
        let parsed: Vec<ShamirShare> = encoded
            .iter()
            .map(|s| ShamirShare::parse_portable_string(s).unwrap())
            .collect();

        assert_eq!(
            combine_secret_shamir(&[parsed[0].clone(), parsed[1].clone()]).unwrap(),
            secret
        );
        assert_eq!(
            combine_secret_shamir(&[parsed[0].clone(), parsed[2].clone()]).unwrap(),
            secret
        );
        assert_eq!(
            combine_secret_shamir(&[parsed[1].clone(), parsed[2].clone()]).unwrap(),
            secret
        );

        // 1 share alone fails
        assert!(combine_secret_shamir(&[parsed[0].clone()]).is_err());

        // Typo in portable string is rejected by checksum
        let mut tampered = encoded[0].clone();
        let last = tampered.pop().unwrap();
        tampered.push(if last == 'a' { 'b' } else { 'a' });
        assert!(ShamirShare::parse_portable_string(&tampered).is_err());

        // 3-of-5 also reconstructs across non-contiguous subsets
        let s5 = split_secret_shamir(&secret, 3, 5).unwrap();
        assert_eq!(
            combine_secret_shamir(&[s5[0].clone(), s5[2].clone(), s5[4].clone()]).unwrap(),
            secret
        );
    }
}
