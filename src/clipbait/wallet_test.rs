//! Go: `wallet_test.go`.

use std::collections::HashSet;
use std::sync::{Arc, Mutex};

use num_bigint::BigUint;

use super::wallet::{
    CURVE_GX, CURVE_GY, CURVE_N, CURVE_P, address_for, compressed, hash160, hex_int, pad32,
    scalar_base_mult,
};
use super::*;

#[test]
fn ripemd160_vectors() {
    // The test vectors from the RIPEMD-160 paper.
    for (input, want) in [
        ("", "9c1185a5c5e9fc54612808977ee8f548b2258d31"),
        ("a", "0bdc9d2d256b3ee9daae347be6f4dc835a467ffe"),
        ("abc", "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc"),
        ("message digest", "5d0689ef49d2fae572b881b123a85ffa21595f36"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "f71c27109c692c1b56bbdceb5b9d2865b3708dbc",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "9b752e45573d4b39f4dbd3323cab82bf63326bfb",
        ),
    ] {
        let got = hex_encode(&ripemd160::ripemd160(input.as_bytes()));
        assert_eq!(got, want, "ripemd160({input:?})");
    }
}

/// Known answers, from Python's `hmac` module.
#[test]
fn hmac_and_key_derivation() {
    use super::wallet::hmac_sha256;
    let h = |k: &[u8], m: &[u8]| hex_encode(&hmac_sha256(k, m));
    assert_eq!(
        h(b"key", b"The quick brown fox jumps over the lazy dog"),
        "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
    );
    // A key longer than a block is hashed first.
    assert_eq!(
        h(&[b'k'; 100], b"hello"),
        "3fd578d761a4f6703009e92d2e8a0aea22ab9ab50d4ad250dc95d8c369dec3f5"
    );
    // The key behind a bait: what the Go ABA derives for the same seed.
    let k = Keys {
        seed: (0..32).collect(),
        record: None,
    };
    assert_eq!(
        hex_encode(&pad32(&k.private(&BITCOIN, 7))),
        "440e2f49c45f59482853cbfb5782a0838435e38173c974a31353d904d7acd952"
    );
}

/// The key 1, whose public key is the curve's generator: its addresses are
/// published everywhere (BIP 173 has the segwit one).
#[test]
fn addresses_of_key_one() {
    let one = BigUint::from(1u32);
    for (c, want) in [
        (BITCOIN, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH"),
        (BITCOIN_SEGWIT, "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"),
        (ETHEREUM, "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"),
    ] {
        assert_eq!(address_for(&c, &one), want, "{c} address of key 1");
    }
    let (x, y) = scalar_base_mult(&one).unwrap();
    assert_eq!(
        hex_encode(&hash160(&compressed(&x, &y))),
        "751e76e8199196d454941c45d1b3a323f1433bd6",
        "hash160 of the generator"
    );
    // Tron is the Ethereum address's 20 bytes, version 0x41, Base58Check.
    let tr = address_for(&TRON, &one);
    assert!(
        base58_valid(&tr) && tr.starts_with('T'),
        "tron address of key 1: {tr}"
    );
}

/// Bigger keys exercise the curve arithmetic properly.
#[test]
fn curve_math() {
    // 2G and 3G (from the SEC 2 / well-known secp256k1 tables).
    for (k, want_x) in [
        (
            2u32,
            "c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5",
        ),
        (
            3,
            "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9",
        ),
    ] {
        let (x, _) = scalar_base_mult(&BigUint::from(k)).unwrap();
        assert_eq!(hex_encode(&pad32(&x)), want_x, "{k}G: x");
    }
    // n-1 times G is -G: same x as G.
    let nm1 = &*CURVE_N - 1u32;
    let (x, y) = scalar_base_mult(&nm1).unwrap();
    assert!(
        x == *CURVE_GX && y + &*CURVE_GY == *CURVE_P,
        "(n-1)G should be -G"
    );
    // A point found by adding must be on the curve: y² = x³ + 7.
    let (x, y) = scalar_base_mult(&hex_int(
        "2f5e8a3b9c0d1e7f6a5b4c3d2e1f0a9b8c7d6e5f4a3b2c1d0e9f8a7b6c5d4e3f",
    ))
    .unwrap();
    let lhs = &y * &y % &*CURVE_P;
    let rhs = (x.pow(3) + 7u32) % &*CURVE_P;
    assert_eq!(lhs, rhs, "a multiple of G isn't on the curve");
}

#[test]
fn wif() {
    // The compressed-key WIF of private key 1.
    let mut b = vec![0x80];
    b.extend_from_slice(&pad32(&BigUint::from(1u32)));
    b.push(0x01);
    let sum = checksum(&b);
    b.extend_from_slice(&sum);
    assert_eq!(
        base58_encode(&b),
        "KwDiBf89QgGbjEhKnhXJuH7LrciVrZi3qYjgd9M7rFU73sVHnoWn",
        "WIF of key 1"
    );
}

/// Real baits: valid addresses, the shape clippers look for, each different,
/// and the same key again from the same seed and index.
#[test]
fn keyed_baits() {
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let r = recorded.clone();
    let k = Keys {
        seed: new_seed(),
        record: Some(Box::new(move |_, _, a| {
            r.lock().unwrap().push(a.to_string())
        })),
    };
    let mut seen = HashSet::new();
    for c in &COINS {
        for _ in 0..20 {
            let b = k.bait(c);
            assert!(
                matches(c, &b) && looks(&b),
                "{c} bait {b:?} doesn't have the shape clippers look for"
            );
            assert!(seen.insert(b.clone()), "{c} bait {b:?} came up twice");
            let valid = match c.as_str() {
                "ethereum" => eth_valid(&b) || b.to_lowercase() == b,
                "bitcoin-segwit" => bech32_valid(&b),
                _ => base58_valid(&b),
            };
            assert!(valid, "{c} bait {b:?} isn't a valid address");
        }
    }
    let n = recorded.lock().unwrap().len();
    assert_eq!(n, 20 * COINS.len(), "recorded baits");
    let again = Keys {
        seed: k.seed.clone(),
        record: None,
    };
    assert!(
        k.address(&ETHEREUM, 42) == again.address(&ETHEREUM, 42)
            && k.address(&ETHEREUM, 42) != k.address(&ETHEREUM, 43),
        "addresses must follow from seed and index"
    );
    let other = Keys {
        seed: new_seed(),
        record: None,
    };
    assert_ne!(
        k.address(&BITCOIN, 7),
        other.address(&BITCOIN, 7),
        "different seeds, same address"
    );
    // The key printed for an address is the one it's made from.
    let d = k.private(&BITCOIN, 7);
    let wif = k.private_text(&BITCOIN, 7);
    assert!(
        address_for(&BITCOIN, &d) == k.address(&BITCOIN, 7)
            && (wif.starts_with('K') || wif.starts_with('L')),
        "bitcoin key: {wif}"
    );
    let eth = k.private_text(&ETHEREUM, 7);
    assert_eq!(eth.len(), 64, "ethereum key: {eth}");
}

/// A temporary folder (under %TEMP%) removed when dropped (Go: `t.TempDir()`).
struct TempDir(std::path::PathBuf);

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[test]
fn record_and_lookup() {
    let dir =
        TempDir(std::env::temp_dir().join(format!("aba-clipbait-record-{}", std::process::id())));
    std::fs::create_dir_all(&dir.0).unwrap();
    let d = dir.0.to_string_lossy().into_owned();
    let log = |a: std::fmt::Arguments<'_>| eprintln!("{a}");
    let k = keys_from_seed(&hex_encode(&new_seed()), &d, log).unwrap();
    let a = k.bait(&TRON);
    let b = k.bait(&BITCOIN_SEGWIT);
    for addr in [&a, &b] {
        let Some((c, i, at)) = lookup(&d, addr) else {
            panic!("{addr}: not found");
        };
        assert_eq!(k.address(&c, i), *addr, "{addr}: lookup gave {c}/{i}");
        assert!(at.is_some(), "{addr}: no time recorded");
    }
    assert!(
        lookup(&d, "1BgGZ9tcN4rm9KBzDn7KprQz87SZ26SAMH").is_none(),
        "found an address that was never handed out"
    );
    assert!(
        keys_from_seed("nonsense", &d, log).is_none(),
        "a bad seed should give no keys"
    );
}
