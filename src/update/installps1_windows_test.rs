use std::fs;
use std::process::Command;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use num_bigint::BigUint;
use ring::rand::SecureRandom;
use ring::signature::KeyPair;
use serde::Serialize;

use super::update_test::keypair;
use super::*;

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Tc {
    name: String,
    key: String,
    msg: String,
    sig: String,
    #[serde(skip)]
    want: bool,
}

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn flip(b: &[u8], i: usize, bit: u8) -> Vec<u8> {
    let mut c = b.to_vec();
    c[i] ^= bit;
    c
}

/// The signatures of Go's TestInstallScriptChecksSignaturesLikeGo. `want` is
/// what Go's crypto/ed25519 answers: only the RFC 8032 vectors and the "good
/// signature" cases verify (every other key signed nothing here).
fn cases() -> Vec<Tc> {
    let mut cases = Vec::new();
    let mut add = |name: String, key: &[u8], msg: &[u8], sig: &[u8], want: bool| {
        cases.push(Tc {
            name,
            key: B64.encode(key),
            msg: B64.encode(msg),
            sig: B64.encode(sig),
            want,
        })
    };

    // RFC 8032, section 7.1: tests 1 to 3.
    for (i, v) in [
        (
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
        (
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        ),
        (
            "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        ),
    ]
    .iter()
    .enumerate()
    {
        add(
            format!("RFC 8032 test {}", i + 1),
            &hex(v.0),
            &hex(v.1),
            &hex(v.2),
            true,
        );
    }

    let order: BigUint =
        "7237005577332262213973186563042994240857116359379907606001950938285454250989"
            .parse()
            .unwrap();
    let rng = ring::rand::SystemRandom::new();
    for (i, n) in [0usize, 1, 64, 380, 5000].into_iter().enumerate() {
        let k = keypair();
        let public = k.public_key().as_ref().to_vec();
        let other = keypair().public_key().as_ref().to_vec();
        let mut msg = vec![0u8; n];
        rng.fill(&mut msg).unwrap();
        let sig = k.sign(&msg).as_ref().to_vec();
        let name = |s: &str| format!("key {}: {s}", (b'a' + i as u8) as char);
        add(name("a good signature"), &public, &msg, &sig, true);
        add(name("another key"), &other, &msg, &sig, false);
        add(
            name("a bit of R flipped"),
            &public,
            &msg,
            &flip(&sig, i * 5, 1 << i),
            false,
        );
        add(
            name("a bit of s flipped"),
            &public,
            &msg,
            &flip(&sig, 32 + i * 6, 0x10),
            false,
        );
        add(
            name("the key's sign bit flipped"),
            &flip(&public, 31, 0x80),
            &msg,
            &sig,
            false,
        );
        if n > 0 {
            add(
                name("a bit of the message flipped"),
                &public,
                &flip(&msg, n / 2, 2),
                &sig,
                false,
            );
            add(
                name("the message cut short"),
                &public,
                &msg[..n - 1],
                &sig,
                false,
            );
        }
        let mut longer = msg.clone();
        longer.push(0);
        add(
            name("one byte added to the message"),
            &public,
            &longer,
            &sig,
            false,
        );
        // s + L signs the same thing in a sloppy verifier; it must be refused.
        let s = BigUint::from_bytes_le(&sig[32..]) + &order;
        if s.bits() <= 256 {
            let mut le = s.to_bytes_le();
            le.resize(32, 0);
            let mut bad = sig[..32].to_vec();
            bad.extend_from_slice(&le);
            add(name("s plus the group order"), &public, &msg, &bad, false);
        }
        add(
            name("a signature one byte short"),
            &public,
            &msg,
            &sig[..63],
            false,
        );
        add(
            name("an all-zero signature"),
            &public,
            &msg,
            &[0; 64],
            false,
        );
    }
    // Keys that aren't points, or aren't written the one right way.
    let k = keypair();
    let public = k.public_key().as_ref().to_vec();
    let msg = b"SHA256SUMS";
    let sig = k.sign(msg).as_ref().to_vec();
    add("a key of all ones".into(), &[0xff; 32], msg, &sig, false);
    let mut yp = vec![0xed];
    yp.extend_from_slice(&[0xff; 30]);
    yp.push(0x7f);
    add("a key that is y = p".into(), &yp, msg, &sig, false);
    add("an all-zero key".into(), &[0; 32], msg, &sig, false);
    add(
        "a key one byte short".into(),
        &public[..31],
        msg,
        &sig,
        false,
    );
    let mut two = [0u8; 32];
    two[0] = 2; // y = 2 is on no point of the curve
    add("a key that is no point".into(), &two, msg, &sig, false);
    cases
}

/// Not in Go: the updater's own check (ring) gives Go's answer for every
/// signature of the install.ps1 test, including the RFC 8032 vectors and s + L.
#[test]
fn verify_answers_like_go() {
    let cases = cases();
    assert!(cases.iter().filter(|c| c.want).count() >= 8);
    for c in &cases {
        let msg = B64.decode(&c.msg).unwrap();
        let got = verify_with(&c.key, &msg, c.sig.as_bytes()).is_ok();
        assert_eq!(got, c.want, "{}", c.name);
    }
}

/// install.ps1 checks the release's signature with its own ed25519 (Windows
/// PowerShell has none). This runs that code, taken out of the script, on
/// signatures made here, and expects the answer Go's crypto/ed25519 gives for
/// every one of them: good ones, and ones that must be refused.
#[test]
#[ignore = "VM only"]
fn test_install_script_checks_signatures_like_go() {
    let src = fs::read_to_string(gofs::j(&[env!("CARGO_MANIFEST_DIR"), "install.ps1"])).unwrap();
    let script = src.replace("\r\n", "\n");

    // The script carries the same release key as the updater.
    assert!(
        script.contains(&format!("$releaseKey = '{PUBLIC_KEY}'")),
        "install.ps1 doesn't carry the release key of update"
    );
    let f = script
        .split_once("# >>> ed25519\n")
        .and_then(|(_, after)| after.split_once("# <<< ed25519"))
        .map(|(f, _)| f)
        .filter(|f| f.contains("function Test-Ed25519"))
        .expect("install.ps1: no Test-Ed25519 between the ed25519 markers");

    let cases = cases();
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path().to_string_lossy().to_string();
    fs::write(
        gofs::j(&[&dir, "cases.json"]),
        serde_json::to_vec(&cases).unwrap(),
    )
    .unwrap();
    let harness = format!(
        "$ErrorActionPreference = 'Stop'\n{f}
foreach ($c in (Get-Content -Raw (Join-Path $PSScriptRoot 'cases.json') | ConvertFrom-Json)) {{
    $r = Test-Ed25519 ([Convert]::FromBase64String($c.Key)) ([Convert]::FromBase64String($c.Msg)) ([Convert]::FromBase64String($c.Sig))
    if ($r -isnot [bool]) {{ $r = \"not a bool: $r\" }}
    Write-Output (\"{{0}}|{{1}}\" -f $r, $c.Name)
}}
"
    );
    let ps1 = gofs::j(&[&dir, "check.ps1"]);
    fs::write(&ps1, harness).unwrap();

    // Windows PowerShell 5.1 is what `irm | iex` runs in for most people;
    // PowerShell 7 where it's installed.
    let mut ran = 0;
    for shell in ["powershell.exe", "pwsh.exe"] {
        let Ok(out) = Command::new(shell)
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-File",
                &ps1,
            ])
            .output()
        else {
            continue;
        };
        ran += 1;
        let text = String::from_utf8_lossy(&out.stdout).replace("\r\n", "\n");
        assert!(
            out.status.success(),
            "{shell}: {}\n{text}",
            String::from_utf8_lossy(&out.stderr)
        );
        let lines: Vec<&str> = text.trim().split('\n').collect();
        assert_eq!(lines.len(), cases.len(), "{shell}: answers:\n{text}");
        for (line, c) in lines.iter().zip(&cases) {
            let want = format!("{}|{}", if c.want { "True" } else { "False" }, c.name);
            assert_eq!(*line, want, "{shell}");
        }
    }
    if ran == 0 {
        eprintln!("no PowerShell here");
    }
}
