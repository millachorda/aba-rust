//! Catches clippers: malware that watches the clipboard for a crypto wallet
//! address and swaps in the attacker's own, so that whatever you paste into
//! your wallet sends the money to them.
//!
//! While nobody is using the PC, a fake wallet address is put on the clipboard
//! for a few seconds and watched. Nothing legitimate replaces a wallet address
//! with another wallet address, so if that happens, a clipper did it; then
//! which program it is gets worked out (see `Guard`).
//!
//! This file and `wallet.rs` are the part that doesn't depend on the operating
//! system: making bait addresses, and recognising addresses. The clipboard
//! work is in `guard_windows.rs` (Go: `address.go` and the rest of the package).

use std::borrow::Cow;
use std::sync::LazyLock;

use num_bigint::BigUint;
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

mod fake_windows;
mod guard_windows;
mod keccak;
mod keeper_windows;
mod memory_windows;
mod record;
mod release_windows;
mod ripemd160;
mod suspects_windows;
mod wallet;

#[cfg(test)]
mod address_test;
#[cfg(test)]
mod guard_windows_test;
#[cfg(test)]
mod keeper_windows_test;
#[cfg(test)]
mod wallet_test;

pub use fake_windows::run_fake_clipper;
pub use guard_windows::{
    AsUserFn, CandidatesFn, Finding, Guard, LastInputFn, LogFn, NewBaitFn, Skipped, TestResult,
};
pub use keeper_windows::run_keeper;
pub use record::{keys_from_seed, lookup, record_file};
pub use release_windows::free_from_frozen;
pub use suspects_windows::{idle_time, suspects};
pub use wallet::{Keys, RecordFn, new_seed};

use keccak::keccak256;
#[cfg(test)]
use wallet::bech32_valid;
use wallet::{BECH32_CHARSET, bech32_segwit};

/// Coin is a kind of address a bait can be. A string in Go (`type Coin
/// string`), so whatever the record file holds survives.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct Coin(pub Cow<'static, str>);

/// 1...   (pay-to-public-key-hash)
pub const BITCOIN: Coin = Coin(Cow::Borrowed("bitcoin"));
/// bc1q... (pay-to-witness-public-key-hash)
pub const BITCOIN_SEGWIT: Coin = Coin(Cow::Borrowed("bitcoin-segwit"));
/// 3...   (pay-to-script-hash): recognised, not baited
pub const BITCOIN_SCRIPT: Coin = Coin(Cow::Borrowed("bitcoin-script"));
/// 0x...  (also BNB Chain, Polygon and the like)
pub const ETHEREUM: Coin = Coin(Cow::Borrowed("ethereum"));
/// T...   (where most USDT moves)
pub const TRON: Coin = Coin(Cow::Borrowed("tron"));

/// The order baits go through: clippers often only look for some.
pub const COINS: [Coin; 4] = [BITCOIN, ETHEREUM, TRON, BITCOIN_SEGWIT];

impl Coin {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for Coin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The patterns clippers use, roughly: they go by shape.
static PATTERNS: LazyLock<Vec<(Coin, Regex)>> = LazyLock::new(|| {
    [
        (BITCOIN, r"^1[1-9A-HJ-NP-Za-km-z]{25,34}$"),
        (BITCOIN_SEGWIT, r"^bc1q[02-9ac-hj-np-z]{38}$"),
        (BITCOIN_SCRIPT, r"^3[1-9A-HJ-NP-Za-km-z]{25,34}$"),
        (ETHEREUM, r"^0x[0-9a-fA-F]{40}$"),
        (TRON, r"^T[1-9A-HJ-NP-Za-km-z]{33}$"),
    ]
    .into_iter()
    .map(|(c, re)| (c, Regex::new(re).unwrap()))
    .collect()
});

/// The pattern of coin c (Go: `patterns[c]`).
fn pattern(c: &Coin) -> Option<&'static Regex> {
    PATTERNS.iter().find(|(k, _)| k == c).map(|(_, re)| re)
}

/// Whether s has the shape of coin c (Go: `patterns[c].MatchString(s)`).
fn matches(c: &Coin, s: &str) -> bool {
    pattern(c).is_some_and(|re| re.is_match(s))
}

/// Other bech32 Bitcoin addresses (taproot, scripts): only recognised.
static BECH32: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(bc1|BC1)[02-9ac-hj-np-zAC-HJ-NP-Z]{25,87}$").unwrap());

/// Reports whether s, as a whole, is shaped like a wallet address. A clipper
/// swaps an address for one of its own; anything else replacing a bait is
/// somebody copying something.
pub fn looks(s: &str) -> bool {
    let s = s.trim();
    BECH32.is_match(s) || PATTERNS.iter().any(|(_, re)| re.is_match(s))
}

/// Makes an address that has the shape of a real one, so a clipper's pattern
/// matches it, but a wrong checksum, so every wallet refuses it. Real baits
/// come from `Keys` (valid, and ABA holds their keys); lookalikes are what's
/// used without them, and what the fake clippers in tests swap in.
pub fn lookalike(c: &Coin) -> String {
    loop {
        let s = match c.as_str() {
            "bitcoin" => base58_bad(0x00),
            "bitcoin-script" => base58_bad(0x05),
            "tron" => base58_bad(0x41),
            "ethereum" => eth_bad(),
            "bitcoin-segwit" => {
                let mut raw = [0u8; 20];
                rand_bytes(&mut raw);
                let good = bech32_segwit("bc", 0, &raw);
                let b = good.as_bytes();
                let last = BECH32_CHARSET
                    .bytes()
                    .position(|x| x == b[b.len() - 1])
                    .unwrap();
                let next = BECH32_CHARSET.as_bytes()[(last + 1) % 32] as char;
                format!("{}{next}", &good[..good.len() - 1])
            }
            _ => return String::new(),
        };
        if !s.is_empty() && matches(c, &s) {
            return s;
        }
    }
}

/// Fills b with random bytes (Go: `crypto/rand.Read`).
pub(crate) fn rand_bytes(b: &mut [u8]) {
    use windows::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    // SAFETY: b is a valid buffer; the system RNG needs no algorithm handle.
    let st = unsafe { BCryptGenRandom(None, b, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
    assert!(st.is_ok(), "BCryptGenRandom: {st:?}"); // Go's rand.Read can't fail either
}

/// A Base58Check address with the given version byte and a random body,
/// whose checksum is deliberately off by one bit.
fn base58_bad(version: u8) -> String {
    let mut payload = [0u8; 25];
    payload[0] = version;
    rand_bytes(&mut payload[1..21]);
    let sum = checksum(&payload[..21]);
    payload[21..].copy_from_slice(&sum);
    payload[24] ^= 0x01;
    base58_encode(&payload)
}

fn checksum(b: &[u8]) -> [u8; 4] {
    let h2 = Sha256::digest(Sha256::digest(b));
    [h2[0], h2[1], h2[2], h2[3]]
}

const BASE58_ALPHABET: &str = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

fn base58_encode(b: &[u8]) -> String {
    let mut n = BigUint::from_bytes_be(b);
    let base = BigUint::from(58u32);
    let alpha = BASE58_ALPHABET.as_bytes();
    let mut out = Vec::new();
    while n.bits() > 0 {
        let m = &n % &base;
        n /= &base;
        out.push(alpha[m.to_u32_digits().first().copied().unwrap_or(0) as usize]);
    }
    for &c in b {
        if c != 0 {
            break;
        }
        out.push(b'1');
    }
    out.reverse();
    String::from_utf8(out).unwrap()
}

#[cfg(test)]
fn base58_decode(s: &str) -> Option<Vec<u8>> {
    let mut n = BigUint::default();
    for r in s.chars() {
        let i = BASE58_ALPHABET.find(r)?;
        n = n * 58u32 + i as u32;
    }
    let mut b = if n.bits() == 0 {
        Vec::new()
    } else {
        n.to_bytes_be()
    };
    let ones = s.chars().take_while(|&r| r == '1').count();
    b.splice(0..0, std::iter::repeat_n(0, ones));
    Some(b)
}

/// Reports whether s is a Base58Check string with a correct checksum.
#[cfg(test)]
fn base58_valid(s: &str) -> bool {
    match base58_decode(s) {
        Some(b) if b.len() >= 5 => checksum(&b[..b.len() - 4]) == b[b.len() - 4..],
        _ => false,
    }
}

fn is_hex_letter(c: u8) -> bool {
    c.is_ascii_hexdigit() && c.is_ascii_alphabetic()
}

fn hex_encode(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// An Ethereum address in mixed case whose case pattern (the EIP-55
/// checksum) is wrong in one letter. Wallets check the case of a mixed-case
/// address, so they refuse it. (An all-lowercase address has no checksum at
/// all, which is why a bait is never one.)
fn eth_bad() -> String {
    let mut raw = [0u8; 20];
    rand_bytes(&mut raw);
    let good = eip55(&hex_encode(&raw));
    let letters = good.bytes().filter(|&c| is_hex_letter(c)).count();
    if letters < 2 {
        return String::new(); // too few letters to carry a checksum: try another
    }
    let mut r = [0u8; 8];
    rand_bytes(&mut r);
    let k = (u64::from_le_bytes(r) % letters as u64) as usize;
    let mut b = good.into_bytes();
    if let Some(i) = (0..b.len()).filter(|&i| is_hex_letter(b[i])).nth(k) {
        b[i] ^= 0x20; // flip the case of this one letter
    }
    let upper = b.iter().any(|c| (b'A'..=b'F').contains(c));
    let lower = b.iter().any(|c| (b'a'..=b'f').contains(c));
    if !upper || !lower {
        return String::new(); // flipping that letter left it all one case, which has no checksum: try another
    }
    format!("0x{}", String::from_utf8(b).unwrap())
}

/// Puts a lowercase hex address (no 0x) in its checksummed case.
fn eip55(lower: &str) -> String {
    let h = keccak256(lower.as_bytes());
    let mut b = lower.as_bytes().to_vec();
    for (i, c) in b.iter_mut().enumerate() {
        let nibble = if i % 2 == 1 {
            h[i / 2] & 0x0f
        } else {
            h[i / 2] >> 4
        };
        if (b'a'..=b'f').contains(c) && nibble >= 8 {
            *c -= 0x20;
        }
    }
    String::from_utf8(b).unwrap()
}

/// Reports whether a mixed-case Ethereum address has a correct checksum.
#[cfg(test)]
fn eth_valid(s: &str) -> bool {
    if !matches(&ETHEREUM, s) {
        return false;
    }
    eip55(&s[2..].to_lowercase()) == s[2..]
}
