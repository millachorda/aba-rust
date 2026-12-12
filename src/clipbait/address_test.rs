//! Go: `address_test.go`.

use std::collections::HashSet;

use super::*;

#[test]
fn keccak256_vectors() {
    let long = "a".repeat(200); // longer than one block (136 bytes)
    for (input, want) in [
        (
            "",
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        ),
        (
            "abc",
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        ),
        (long.as_str(), ""),
    ] {
        let got = hex_encode(&keccak256(input.as_bytes()));
        if !want.is_empty() {
            assert_eq!(got, want, "keccak256({input:?})");
        }
    }
}

#[test]
fn eip55_examples() {
    // The examples from EIP-55 itself.
    for addr in [
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
        "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
        "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
    ] {
        assert!(eth_valid(addr), "{addr}: a correct checksum was refused");
    }
}

#[test]
fn base58_check() {
    // The very first Bitcoin address, and a well-known script address.
    for addr in [
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        "3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy",
    ] {
        assert!(base58_valid(addr), "{addr}: a correct checksum was refused");
        let b = base58_decode(addr).unwrap();
        assert_eq!(
            base58_encode(&b),
            addr,
            "{addr}: decode/encode doesn't round-trip"
        );
    }
}

/// A lookalike must look real to a clipper and be refused by any wallet.
#[test]
fn lookalikes_look_real_but_are_invalid() {
    for c in COINS.iter().chain([&BITCOIN_SCRIPT]) {
        let mut seen = HashSet::new();
        for _ in 0..3000 {
            let b = lookalike(c);
            assert!(
                matches(c, &b) && looks(&b),
                "{c} lookalike {b:?} doesn't have the shape clippers look for"
            );
            assert!(seen.insert(b.clone()), "{c} lookalike {b:?} came up twice");
            match c.as_str() {
                "ethereum" => {
                    assert!(
                        !eth_valid(&b),
                        "ethereum lookalike {b:?} has a valid checksum"
                    );
                    assert!(
                        b.to_lowercase() != b && b[2..].to_uppercase() != b[2..],
                        "ethereum lookalike {b:?} isn't mixed case, so wallets wouldn't check it"
                    );
                }
                "bitcoin-segwit" => {
                    assert!(
                        !bech32_valid(&b),
                        "segwit lookalike {b:?} has a valid checksum"
                    );
                }
                _ => assert!(
                    !base58_valid(&b),
                    "{c} lookalike {b:?} has a valid checksum"
                ),
            }
        }
    }
    assert!(
        lookalike(&TRON).starts_with('T')
            && lookalike(&BITCOIN_SCRIPT).starts_with('3')
            && lookalike(&BITCOIN).starts_with('1')
            && lookalike(&BITCOIN_SEGWIT).starts_with("bc1q"),
        "wrong leading characters"
    );
}

#[test]
fn looks_like_an_address() {
    for s in [
        "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
        " 3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy\n",
        "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
        "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
        "TQn9Y2khEsLJW1ChVWFMSMeRDow5KcbLSE",
    ] {
        assert!(looks(s), "{s:?} should look like an address");
    }
    for s in [
        "",
        "hello",
        "https://example.com",
        "0x123",
        "pay 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa now",
    ] {
        assert!(!looks(s), "{s:?} shouldn't look like an address");
    }
}
