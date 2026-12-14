//! Go: closed package `internal/pehash` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Authenticode-style hash of a Windows program: SHA-256 over the file minus the
//! optional header's CheckSum field, the certificate-table data directory entry and
//! the certificate table itself, so re-signing or stripping the signature does not
//! change it. Unlike real Authenticode, sections are not re-ordered or padded.

use anyhow::{Result, bail};
use sha2::{Digest as _, Sha256};

fn u16_at(data: &[u8], off: usize) -> usize {
    u16::from_le_bytes([data[off], data[off + 1]]) as usize
}

fn u32_at(data: &[u8], off: usize) -> usize {
    u32::from_le_bytes(data[off..off + 4].try_into().unwrap()) as usize
}

/// Returns the lowercase hex SHA-256 of `data` (a PE file), skipping the CheckSum
/// field, the certificate-table directory entry and the certificate table.
pub fn digest(data: &[u8]) -> Result<String> {
    let n = data.len();
    if n < 0x40 || data[0] != b'M' || data[1] != b'Z' {
        bail!("not a Windows program (no MZ header)");
    }
    let pe = u32_at(data, 0x3c);
    if pe < 0x40 || n < pe + 0x18 || u32_at(data, pe) != 0x4550 {
        bail!("not a Windows program (no PE header)");
    }
    let opt = pe + 0x18;
    if n < pe + 0x1a {
        bail!("truncated optional header");
    }
    // Offsets of NumberOfRvaAndSizes and of the data directories.
    let (num_dirs, dirs) = match u16_at(data, opt) {
        0x10b => (pe + 0x74, pe + 0x78),
        0x20b => (pe + 0x84, pe + 0x88),
        _ => bail!("unknown optional header"),
    };
    // Directory 4 (IMAGE_DIRECTORY_ENTRY_SECURITY) is 8 bytes at dirs+0x20.
    let cert_dir = dirs + 0x20;
    let cert_dir_end = dirs + 0x28;
    if n < cert_dir_end || u32_at(data, num_dirs) < 5 {
        bail!("truncated data directories");
    }
    let mut cert_off = u32_at(data, cert_dir);
    let cert_size = u32_at(data, cert_dir + 4);
    if cert_size == 0 {
        cert_off = n;
    } else {
        let end = sections_end(data, pe, opt)?;
        if end > cert_off || n != cert_off + cert_size {
            bail!("the certificate table isn't at the end of the program, after its sections");
        }
    }
    if cert_off < cert_dir_end || n < cert_off || n < cert_off + cert_size {
        bail!("certificate table out of bounds");
    }
    let checksum = pe + 0x58;
    let mut h = Sha256::new();
    h.update(&data[..checksum]);
    h.update(&data[checksum + 4..cert_dir]);
    h.update(&data[cert_dir_end..cert_off]);
    h.update(&data[cert_off + cert_size..]);
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// The file offset where the headers and the raw data of every section end.
fn sections_end(data: &[u8], pe: usize, opt: usize) -> Result<usize> {
    let count = u16_at(data, pe + 6);
    let table = opt + u16_at(data, pe + 0x14);
    let mut end = table + 40 * count;
    if count == 0 || data.len() < end {
        bail!("truncated section table");
    }
    for i in 0..count {
        let s = table + 40 * i;
        let size = u32_at(data, s + 0x10);
        if size == 0 {
            continue;
        }
        let e = u32_at(data, s + 0x14) + size;
        if data.len() < e {
            bail!("a section runs past the end of the file");
        }
        end = end.max(e);
    }
    Ok(end)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A minimal PE32+ with one section of `sec` raw bytes at 0x200.
    fn tiny_pe(sec: usize) -> Vec<u8> {
        let mut d = vec![0u8; 0x200 + sec];
        d[0] = b'M';
        d[1] = b'Z';
        d[0x3c] = 0x40;
        d[0x40..0x44].copy_from_slice(b"PE\0\0");
        d[0x46] = 1; // NumberOfSections
        d[0x54] = 0xf0; // SizeOfOptionalHeader
        d[0x58..0x5a].copy_from_slice(&0x20bu16.to_le_bytes());
        d[0x40 + 0x84] = 16; // NumberOfRvaAndSizes
        let s = 0x58 + 0xf0;
        d[s + 0x10..s + 0x14].copy_from_slice(&(sec as u32).to_le_bytes());
        d[s + 0x14..s + 0x18].copy_from_slice(&0x200u32.to_le_bytes());
        for (i, b) in d[0x200..].iter_mut().enumerate() {
            *b = i as u8;
        }
        d
    }

    #[test]
    fn ignores_checksum_and_signature() {
        let plain = tiny_pe(0x100);
        let want = digest(&plain).unwrap();
        // Same bytes with a checksum and an appended certificate table.
        let mut signed = plain.clone();
        signed[0x98] = 0x55;
        let off = signed.len() as u32;
        signed.extend_from_slice(&[7u8; 0x10]);
        let dir = 0x40 + 0x88 + 0x20;
        signed[dir..dir + 4].copy_from_slice(&off.to_le_bytes());
        signed[dir + 4..dir + 8].copy_from_slice(&0x10u32.to_le_bytes());
        assert_eq!(digest(&signed).unwrap(), want);
        // A changed section byte changes the hash.
        let mut other = plain;
        other[0x250] ^= 1;
        assert_ne!(digest(&other).unwrap(), want);
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(
            digest(b"hello").unwrap_err().to_string(),
            "not a Windows program (no MZ header)"
        );
        let mut d = tiny_pe(0x10);
        d[0x41] = b'X';
        assert_eq!(
            digest(&d).unwrap_err().to_string(),
            "not a Windows program (no PE header)"
        );
        let mut d = tiny_pe(0x10);
        let dir = 0x40 + 0x88 + 0x20;
        d[dir..dir + 4].copy_from_slice(&0x100u32.to_le_bytes());
        d[dir + 4..dir + 8].copy_from_slice(&0x110u32.to_le_bytes());
        assert_eq!(
            digest(&d).unwrap_err().to_string(),
            "the certificate table isn't at the end of the program, after its sections"
        );
    }

    #[test]
    fn hashes_own_test_binary() {
        let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let a = digest(&data).unwrap();
        assert_eq!(a.len(), 64);
        assert_eq!(digest(&data).unwrap(), a);
    }
}
