use std::sync::atomic::AtomicBool;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use ring::signature::{Ed25519KeyPair, KeyPair};

use super::*;

/// A fresh ed25519 key (Go: `ed25519.GenerateKey(rand.Reader)`).
pub(super) fn keypair() -> Ed25519KeyPair {
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
    Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap()
}

pub(super) fn public_b64(k: &Ed25519KeyPair) -> String {
    B64.encode(k.public_key().as_ref())
}

#[test]
fn test_newer() {
    let cases = [
        ("v0.1.0", "v0.2.0", true),
        ("v0.2.0", "v0.2.0", false),
        ("v0.2.0", "v0.1.9", false), // never downgrade
        ("v0.9.0", "v0.10.0", true), // numeric, not lexical
        ("v1.0.0", "v0.99.99", false),
        ("dev", "v9.9.9", false),        // dev builds never update
        ("ci-abc123", "v9.9.9", false),  // CI builds never update
        ("v0.1.0", "v0.2.0-rc1", false), // pre-releases are ignored
        ("v0.1.0", "garbage", false),
    ];
    for (cur, tag, want) in cases {
        assert_eq!(newer(cur, tag), want, "newer({cur:?}, {tag:?})");
    }
}

#[test]
fn test_lookup() {
    let sums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF  aba_v1.0.0_windows_amd64.exe\n\
                fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210  aba_v1.0.0_windows_arm64.exe\n";
    let h = lookup(sums.as_bytes(), "aba_v1.0.0_windows_amd64.exe").unwrap();
    assert_eq!(
        h,
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789ABCDEF".to_lowercase()
    );
    assert!(
        lookup(sums.as_bytes(), "aba_v1.0.0_windows_386.exe").is_err(),
        "expected a missing asset to be an error"
    );
    // a name that's only a suffix of a listed file must not match
    assert!(
        lookup(sums.as_bytes(), "windows_amd64.exe").is_err(),
        "suffix matched"
    );
}

#[test]
fn test_verify_signature() {
    let k = keypair();
    let key = public_b64(&k);

    let msg = b"abc  aba_v1.0.0_windows_amd64.exe\n".to_vec();
    let sig = B64.encode(k.sign(&msg)) + "\n";
    verify_with(&key, &msg, sig.as_bytes()).expect("valid signature rejected");
    let mut tampered = msg.clone();
    tampered[0] = b'x';
    assert!(
        verify_with(&key, &tampered, sig.as_bytes()).is_err(),
        "tampered checksum list accepted"
    );
    let other = keypair();
    assert!(
        verify_with(&key, &msg, B64.encode(other.sign(&msg)).as_bytes()).is_err(),
        "signature from another key accepted"
    );
    assert!(
        verify_with(&key, &msg, b"not base64!").is_err(),
        "garbage signature accepted"
    );
}

#[test]
fn test_built_in_key_is_valid() {
    let b = B64
        .decode(PUBLIC_KEY)
        .expect("built-in release key is not base64");
    assert_eq!(
        b.len(),
        32,
        "built-in release key is not a valid ed25519 public key"
    );
}

/// Not in Go: the URL constants are the Go ones, built from `REPO`.
#[test]
fn urls_match_repo() {
    assert_eq!(
        RELEASES_API,
        format!("https://api.github.com/repos/{REPO}/releases")
    );
    assert_eq!(API, format!("{RELEASES_API}/latest"));
}

#[test]
fn test_untrusted_hosts_refused() {
    let src = Source::from_channel("me/aba-rust", "a2V5").unwrap();
    let cancel = AtomicBool::new(false);
    for u in [
        "http://github.com/x",
        "https://evil.example/x",
        "https://github.com.evil.example/x",
        "file:///C:/x.exe",
    ] {
        match get(&src, &cancel, u, 10) {
            Err(e) if e.to_string().contains("refusing") => {}
            r => panic!("get({u:?}) not refused: {r:?}"),
        }
    }
}

#[test]
fn test_download_refuses_unsigned() {
    let cancel = AtomicBool::new(false);
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_string_lossy().to_string();
    let mut r = Release {
        tag: "v9.9.9".into(),
        assets: vec![
            Asset {
                name: asset_name("v9.9.9"),
                url: "https://github.com/x".into(),
                ..Default::default()
            },
            Asset {
                name: "SHA256SUMS.txt".into(),
                url: "https://github.com/y".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let src = Source::from_channel("me/aba-rust", "a2V5").unwrap();
    match download_from(&src, &cancel, &r, &dir) {
        Err(e) if e.to_string().contains("not signed") => {}
        res => panic!("unsigned release not refused: {res:?}"),
    }
    r.prerelease = true;
    assert!(
        download_from(&src, &cancel, &r, &dir).is_err(),
        "pre-release not refused"
    );
}

/// Port-only: no channel, an empty one, or upstream's repo or key means no
/// updates, so the Rust build can't be swapped for upstream's Go binary.
#[test]
fn channel_refuses_upstream_and_half_set() {
    assert_eq!(channel_from(None, None), None);
    assert_eq!(channel_from(Some("me/aba-rust"), None), None);
    assert_eq!(channel_from(None, Some("a2V5")), None);
    assert_eq!(channel_from(Some(" "), Some("a2V5")), None);
    assert_eq!(
        channel_from(Some("Vulnix0x4/A-Better-Antivirus"), Some("a2V5")),
        None
    );
    assert_eq!(channel_from(Some("me/aba-rust"), Some(PUBLIC_KEY)), None);
    assert_eq!(
        channel_from(Some("me/aba-rust"), Some("a2V5")),
        Some(("me/aba-rust", "a2V5"))
    );
    // This build sets neither: nothing updates, and nothing is fetched.
    assert!(!updatable("v9.9.9"));
    assert!(latest(&std::sync::atomic::AtomicBool::new(false)).is_err());
}
