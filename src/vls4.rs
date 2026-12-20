use anyhow::{anyhow, bail, Context, Result};
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::rand::{SecureRandom, SystemRandom};
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::Path;

pub const MAGIC_VLS4: &[u8; 4] = b"VLS4";
pub const VLS4_PLAIN_BLOCK_SIZE: usize = 64 * 1024;

/// 32-byte AES-256-GCM data encryption key for mobile opaque blob storage (`blobs/<sha256>.vls`),
/// wire-format compatible with Android's hardware-Keystore-wrapped `EncryptedFileStore` (`VLS4`).
#[derive(Clone)]
pub struct Vls4Key {
    raw: [u8; 32],
}

impl Vls4Key {
    pub fn from_bytes(raw: [u8; 32]) -> Self {
        Self { raw }
    }

    pub fn from_slice(slice: &[u8]) -> Result<Self> {
        if slice.len() != 32 {
            bail!("VLS4 key must be 32 bytes, got {}", slice.len());
        }
        let mut raw = [0u8; 32];
        raw.copy_from_slice(slice);
        Ok(Self { raw })
    }

    fn aead_key(&self) -> Result<LessSafeKey> {
        let ub = UnboundKey::new(&AES_256_GCM, &self.raw)
            .map_err(|_| anyhow!("failed constructing AES-256-GCM key"))?;
        Ok(LessSafeKey::new(ub))
    }

    pub fn encrypt_bytes(&self, plain: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(4 + plain.len() + 64);
        self.write_encrypted(&mut out, plain)?;
        Ok(out)
    }

    pub fn decrypt_bytes(&self, encoded: &[u8]) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        self.decrypt_reader(&mut &encoded[..], &mut out)?;
        Ok(out)
    }

    pub fn write_encrypted<W: Write>(&self, mut out: W, mut plain: &[u8]) -> Result<()> {
        let key = self.aead_key()?;
        let rng = SystemRandom::new();
        out.write_all(MAGIC_VLS4)?;
        while !plain.is_empty() {
            let take = plain.len().min(VLS4_PLAIN_BLOCK_SIZE);
            let mut iv = [0u8; 12];
            rng.fill(&mut iv)
                .map_err(|_| anyhow!("CSPRNG failure generating VLS4 IV"))?;
            let mut block = plain[..take].to_vec();
            key.seal_in_place_append_tag(
                Nonce::assume_unique_for_key(iv),
                Aad::empty(),
                &mut block,
            )
            .map_err(|_| anyhow!("VLS4 block encryption failed"))?;
            out.write_all(&(block.len() as u32).to_be_bytes())?;
            out.write_all(&iv)?;
            out.write_all(&block)?;
            plain = &plain[take..];
        }
        out.write_all(&0u32.to_be_bytes())?;
        out.flush()?;
        Ok(())
    }

    pub fn decrypt_reader<R: Read, W: Write>(&self, mut reader: R, mut out: W) -> Result<u64> {
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC_VLS4 {
            bail!("unsupported VLS4 header magic");
        }
        let key = self.aead_key()?;
        let mut total = 0u64;
        loop {
            let mut len_buf = [0u8; 4];
            reader.read_exact(&mut len_buf)?;
            let ct_len = u32::from_be_bytes(len_buf) as usize;
            if ct_len == 0 {
                break;
            }
            if ct_len < 16 || ct_len > VLS4_PLAIN_BLOCK_SIZE + 64 {
                bail!("corrupt VLS4 block length: {ct_len}");
            }
            let mut iv = [0u8; 12];
            reader.read_exact(&mut iv)?;
            let mut ct = vec![0u8; ct_len];
            reader.read_exact(&mut ct)?;
            let plain = key
                .open_in_place(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut ct)
                .map_err(|_| anyhow!("VLS4 block decryption failed"))?;
            out.write_all(plain)?;
            total += plain.len() as u64;
        }
        out.flush()?;
        Ok(total)
    }

    pub fn read_decrypted_slice(&self, path: &Path, offset: u64, len: u32) -> Result<Vec<u8>> {
        let f = File::open(path)
            .with_context(|| format!("failed opening VLS4 file {}", path.display()))?;
        let mut reader = BufReader::new(f);
        let mut magic = [0u8; 4];
        reader.read_exact(&mut magic)?;
        if &magic != MAGIC_VLS4 {
            bail!("unsupported VLS4 header magic in {}", path.display());
        }
        let key = self.aead_key()?;
        let target_end = offset + len as u64;
        let mut cursor = 0u64;
        let mut result = Vec::with_capacity(len as usize);

        while cursor < target_end {
            let mut len_buf = [0u8; 4];
            reader.read_exact(&mut len_buf)?;
            let ct_len = u32::from_be_bytes(len_buf) as usize;
            if ct_len == 0 {
                break;
            }
            if ct_len < 16 || ct_len > VLS4_PLAIN_BLOCK_SIZE + 64 {
                bail!("corrupt VLS4 block length: {ct_len}");
            }
            let plain_len = (ct_len - 16) as u64;
            let block_end = cursor + plain_len;

            if block_end <= offset {
                let mut skip_buf = vec![0u8; 12 + ct_len];
                reader.read_exact(&mut skip_buf)?;
                cursor = block_end;
                continue;
            }

            let mut iv = [0u8; 12];
            reader.read_exact(&mut iv)?;
            let mut ct = vec![0u8; ct_len];
            reader.read_exact(&mut ct)?;
            let plain = key
                .open_in_place(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut ct)
                .map_err(|_| anyhow!("VLS4 slice decryption failed"))?;

            let start_in_block = offset.saturating_sub(cursor) as usize;
            let end_in_block = (target_end.min(block_end) - cursor) as usize;
            result.extend_from_slice(&plain[start_in_block..end_in_block]);
            cursor = block_end;
        }

        if result.len() != len as usize {
            bail!(
                "short VLS4 slice read: expected {} bytes, got {}",
                len,
                result.len()
            );
        }
        Ok(result)
    }

    pub fn read_decrypted_file(&self, path: &Path) -> Result<Vec<u8>> {
        let f = File::open(path)?;
        let mut out = Vec::new();
        self.decrypt_reader(BufReader::new(f), &mut out)?;
        Ok(out)
    }

    pub fn decrypt_file_to(&self, src: &Path, dst: &Path) -> Result<u64> {
        if let Some(parent) = dst.parent() {
            fs::create_dir_all(parent)?;
        }
        let f = File::open(src)?;
        let out = BufWriter::new(File::create(dst)?);
        self.decrypt_reader(BufReader::new(f), out)
    }
}

pub struct Vls4FileWriter {
    key: LessSafeKey,
    rng: SystemRandom,
    out: BufWriter<File>,
    buf: Vec<u8>,
}

impl Vls4FileWriter {
    pub fn create(path: &Path, vls_key: &Vls4Key) -> Result<Self> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out = BufWriter::new(File::create(path)?);
        out.write_all(MAGIC_VLS4)?;
        Ok(Self {
            key: vls_key.aead_key()?,
            rng: SystemRandom::new(),
            out,
            buf: Vec::with_capacity(VLS4_PLAIN_BLOCK_SIZE),
        })
    }

    fn flush_block(&mut self) -> Result<()> {
        if self.buf.is_empty() {
            return Ok(());
        }
        let mut iv = [0u8; 12];
        self.rng
            .fill(&mut iv)
            .map_err(|_| anyhow!("CSPRNG failure generating VLS4 IV"))?;
        let mut ct = std::mem::replace(&mut self.buf, Vec::with_capacity(VLS4_PLAIN_BLOCK_SIZE));
        self.key
            .seal_in_place_append_tag(Nonce::assume_unique_for_key(iv), Aad::empty(), &mut ct)
            .map_err(|_| anyhow!("VLS4 stream encryption failed"))?;
        self.out.write_all(&(ct.len() as u32).to_be_bytes())?;
        self.out.write_all(&iv)?;
        self.out.write_all(&ct)?;
        Ok(())
    }

    pub fn write_all_plain(&mut self, mut data: &[u8]) -> Result<()> {
        while !data.is_empty() {
            let space = VLS4_PLAIN_BLOCK_SIZE - self.buf.len();
            let take = space.min(data.len());
            self.buf.extend_from_slice(&data[..take]);
            data = &data[take..];
            if self.buf.len() == VLS4_PLAIN_BLOCK_SIZE {
                self.flush_block()?;
            }
        }
        Ok(())
    }

    pub fn finish(mut self) -> Result<()> {
        self.flush_block()?;
        self.out.write_all(&0u32.to_be_bytes())?;
        self.out.flush()?;
        self.out.get_ref().sync_all()?;
        Ok(())
    }
}

pub fn is_vls4_file(path: &Path) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut hdr = [0u8; 4];
    f.read_exact(&mut hdr).is_ok() && &hdr == MAGIC_VLS4
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_vls4_stream_write_and_random_slice_read() {
        let key = Vls4Key::from_bytes([0x42u8; 32]);
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("blob.vls");

        let mut plain = vec![0u8; 190 * 1024 + 77];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i * 31 + 17) & 0xff) as u8;
        }

        let mut w = Vls4FileWriter::create(&path, &key).unwrap();
        for chunk in plain.chunks(10_000) {
            w.write_all_plain(chunk).unwrap();
        }
        w.finish().unwrap();

        assert!(is_vls4_file(&path));
        assert_eq!(key.read_decrypted_file(&path).unwrap(), plain);

        let offset = 60_000u64;
        let len = 80_000u32;
        let slice = key.read_decrypted_slice(&path, offset, len).unwrap();
        assert_eq!(slice, &plain[offset as usize..(offset as usize + len as usize)]);
    }
}
