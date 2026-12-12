//! Real wallet addresses for baits, whose keys ABA holds (Go: `wallet.go`).
//!
//! A bait with a wrong checksum is caught out by a clipper that checks: so
//! baits are real addresses, as valid as anyone's. Each comes from its own
//! private key, derived from a seed ABA keeps with its other secrets, so that
//! if anything were ever sent to one (nobody should: a bait is only on the
//! clipboard for seconds, while nobody is at the PC), it isn't lost:
//! `aba clipboard key <address>` gives its key.
//!
//! The cryptography is the standard one (secp256k1 keys, SHA-256 and
//! RIPEMD-160 for Bitcoin, Keccak-256 for Ethereum and Tron), written out here
//! rather than taken from a library (Go's `math/big` is `num_bigint` here), and
//! checked against published test vectors in `wallet_test.rs`. These keys hold
//! no money, so nothing here has to be constant-time.

use std::sync::LazyLock;

use num_bigint::BigUint;
use sha2::{Digest, Sha256};

use super::keccak::keccak256;
use super::ripemd160::ripemd160;
use super::{Coin, base58_encode, checksum, eip55, hex_encode, rand_bytes};

/// A callback told about every address handed out (Go: `func(c Coin, index
/// uint64, address string)`).
pub type RecordFn = Box<dyn Fn(&Coin, u64, &str) + Send + Sync>;

/// Keys makes bait addresses from a seed.
#[derive(Default)]
pub struct Keys {
    pub seed: Vec<u8>,
    /// Record (if set) is told about every address handed out, with the index
    /// it was made from: what `aba clipboard key` needs to find its key again.
    pub record: Option<RecordFn>,
}

/// A fresh random seed for Keys.
pub fn new_seed() -> Vec<u8> {
    let mut b = vec![0u8; 32];
    rand_bytes(&mut b);
    b
}

/// HMAC-SHA256 (Go: `crypto/hmac` with `sha256.New`).
pub(super) fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |x: u8| k.map(|b| b ^ x);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(msg)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

impl Keys {
    /// A fresh, valid address of coin, recorded.
    pub fn bait(&self, c: &Coin) -> String {
        let mut b = [0u8; 8];
        rand_bytes(&mut b);
        let i = u64::from_be_bytes(b) >> 1;
        let addr = self.address(c, i);
        if !addr.is_empty()
            && let Some(record) = &self.record
        {
            record(c, i, &addr);
        }
        addr
    }

    /// The private key behind address index i of coin.
    pub fn private(&self, c: &Coin, i: u64) -> BigUint {
        let mut r#try = 0u32;
        loop {
            let msg = format!("aba clipboard bait|{c}|{i}|{try}", try = r#try);
            let d = BigUint::from_bytes_be(&hmac_sha256(&self.seed, msg.as_bytes()));
            if d.bits() > 0 && d < *CURVE_N {
                return d;
            }
            r#try += 1;
        }
    }

    /// Address index i of coin.
    pub fn address(&self, c: &Coin, i: u64) -> String {
        address_for(c, &self.private(c, i))
    }

    /// The private key behind address index i of coin, the way wallets
    /// import it: WIF for Bitcoin, hex for Ethereum and Tron.
    pub fn private_text(&self, c: &Coin, i: u64) -> String {
        let d = self.private(c, i);
        match c.as_str() {
            "bitcoin" | "bitcoin-segwit" => {
                let mut b = vec![0x80];
                b.extend_from_slice(&pad32(&d));
                b.push(0x01); // compressed public key
                let sum = checksum(&b);
                b.extend_from_slice(&sum);
                base58_encode(&b)
            }
            _ => hex_encode(&pad32(&d)),
        }
    }
}

pub(super) fn address_for(c: &Coin, d: &BigUint) -> String {
    let (x, y) = scalar_base_mult(d).unwrap_or_default();
    match c.as_str() {
        "bitcoin" => base58_check(0x00, &hash160(&compressed(&x, &y))),
        "bitcoin-segwit" => bech32_segwit("bc", 0, &hash160(&compressed(&x, &y))),
        "ethereum" => format!("0x{}", eip55(&hex_encode(&eth_hash(&x, &y)))),
        "tron" => base58_check(0x41, &eth_hash(&x, &y)),
        _ => String::new(),
    }
}

pub(super) fn compressed(x: &BigUint, y: &BigUint) -> Vec<u8> {
    let prefix = if y.bit(0) { 0x03 } else { 0x02 };
    let mut out = vec![prefix];
    out.extend_from_slice(&pad32(x));
    out
}

/// The 20 bytes Ethereum and Tron addresses are made of.
fn eth_hash(x: &BigUint, y: &BigUint) -> Vec<u8> {
    let mut b = pad32(x);
    b.extend_from_slice(&pad32(y));
    keccak256(&b)[12..].to_vec()
}

pub(super) fn hash160(b: &[u8]) -> [u8; 20] {
    ripemd160(&Sha256::digest(b))
}

fn base58_check(version: u8, payload: &[u8]) -> String {
    let mut b = vec![version];
    b.extend_from_slice(payload);
    let sum = checksum(&b);
    b.extend_from_slice(&sum);
    base58_encode(&b)
}

pub(super) fn pad32(n: &BigUint) -> Vec<u8> {
    let b = if n.bits() == 0 {
        Vec::new()
    } else {
        n.to_bytes_be()
    };
    let mut out = vec![0u8; 32 - b.len()];
    out.extend_from_slice(&b);
    out
}

// ---------- secp256k1 ----------

pub(super) static CURVE_P: LazyLock<BigUint> =
    LazyLock::new(|| hex_int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F"));
pub(super) static CURVE_N: LazyLock<BigUint> =
    LazyLock::new(|| hex_int("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141"));
pub(super) static CURVE_GX: LazyLock<BigUint> =
    LazyLock::new(|| hex_int("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798"));
pub(super) static CURVE_GY: LazyLock<BigUint> =
    LazyLock::new(|| hex_int("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8"));

pub(super) fn hex_int(s: &str) -> BigUint {
    BigUint::parse_bytes(s.as_bytes(), 16).unwrap()
}

/// An affine point on the curve; None is the point at infinity.
type Point = Option<(BigUint, BigUint)>;

/// (a - b) mod p, for a and b already below p.
fn sub_mod(a: &BigUint, b: &BigUint) -> BigUint {
    let p = &*CURVE_P;
    (a + p - b) % p
}

fn add(p: &Point, q: &Point) -> Point {
    let (Some((px, py)), Some((qx, qy))) = (p, q) else {
        return p.clone().or_else(|| q.clone());
    };
    let m = &*CURVE_P;
    let l = if px == qx {
        if (py + qy) % m == BigUint::default() {
            return None;
        }
        // doubling: l = 3x² / 2y
        let num = px * px * 3u32;
        let den: BigUint = (py << 1u32) % m;
        num * den.modinv(m).unwrap()
    } else {
        let num = sub_mod(qy, py);
        let den = sub_mod(qx, px);
        num * den.modinv(m).unwrap()
    } % m;
    let x = sub_mod(&sub_mod(&(&l * &l % m), px), qx);
    let y = sub_mod(&(sub_mod(px, &x) * &l % m), py);
    Some((x, y))
}

pub(super) fn scalar_base_mult(d: &BigUint) -> Point {
    let g = Some((CURVE_GX.clone(), CURVE_GY.clone()));
    let mut r: Point = None;
    for i in (0..d.bits()).rev() {
        r = add(&r, &r);
        if d.bit(i) {
            r = add(&r, &g);
        }
    }
    r
}

// ---------- bech32 (BIP 173) ----------

pub(super) const BECH32_CHARSET: &str = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

fn bech32_polymod(values: &[u8]) -> u32 {
    const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
    let mut chk = 1u32;
    for &v in values {
        let top = chk >> 25;
        chk = ((chk & 0x1ffffff) << 5) ^ v as u32;
        for (i, g) in GEN.iter().enumerate() {
            if (top >> i) & 1 == 1 {
                chk ^= g;
            }
        }
    }
    chk
}

fn bech32_hrp_expand(hrp: &str) -> Vec<u8> {
    let mut out: Vec<u8> = hrp.chars().map(|c| (c as u32 >> 5) as u8).collect();
    out.push(0);
    out.extend(hrp.chars().map(|c| (c as u32 & 31) as u8));
    out
}

pub(super) fn bech32_segwit(hrp: &str, version: u8, program: &[u8]) -> String {
    let mut data = vec![version];
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in program {
        acc = (acc << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            data.push(((acc >> bits) & 31) as u8);
        }
    }
    if bits > 0 {
        data.push(((acc << (5 - bits)) & 31) as u8);
    }
    let mut values = bech32_hrp_expand(hrp);
    values.extend_from_slice(&data);
    values.extend_from_slice(&[0; 6]);
    let m = bech32_polymod(&values) ^ 1;
    let cs = BECH32_CHARSET.as_bytes();
    let mut s = format!("{hrp}1");
    s.extend(data.iter().map(|&d| cs[d as usize] as char));
    s.extend((0..6).map(|i| cs[((m >> (5 * (5 - i))) & 31) as usize] as char));
    s
}

/// Reports whether s is a bech32 string with a correct checksum.
#[cfg(test)]
pub(super) fn bech32_valid(s: &str) -> bool {
    let s = s.to_lowercase();
    let Some(i) = s.rfind('1') else {
        return false;
    };
    if i < 1 || s.len() - i < 7 {
        return false;
    }
    let mut values = bech32_hrp_expand(&s[..i]);
    for c in s[i + 1..].chars() {
        match BECH32_CHARSET.find(c) {
            Some(v) => values.push(v as u8),
            None => return false,
        }
    }
    bech32_polymod(&values) == 1
}
