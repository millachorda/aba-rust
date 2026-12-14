use chrono::{TimeZone, Utc};

use super::ioc::{Ioc, IocAddr, IocFile, marshal_ioc, redact_home};

/// The shareable file names no account: not through the home folder's short
/// name on Windows, and not when the program ran from someone else's folder.
#[test]
fn redact_home_under_any_name() {
    for (path, home, want) in [
        (
            r"C:\Users\RUNNER~1\AppData\Local\Temp\stealer1.exe",
            r"C:\Users\runneradmin",
            r"~\AppData\Local\Temp\stealer1.exe",
        ),
        (
            r"c:\users\Other Person\Downloads\x.exe",
            r"C:\Users\bob",
            r"~\Downloads\x.exe",
        ),
        ("/Users/someone/Downloads/x", "/Users/bob", "~/Downloads/x"),
        ("/home/someone/.cache/x", "/home/bob", "~/.cache/x"),
        (
            r"C:\ProgramData\x\y.exe",
            r"C:\Users\bob",
            r"C:\ProgramData\x\y.exe",
        ),
        ("/tmp/x", "/home/bob", "/tmp/x"),
        // Not in Go's table: the home folder itself, and a shorter path that
        // only matches it once cleaned, must not panic.
        (r"C:\Users\bob\x.exe", r"C:\Users\bob", r"~\x.exe"),
        (r"C:\Users\bob", r"C:\Users\bob\", r"~\"),
    ] {
        assert_eq!(
            redact_home(path, home),
            want,
            "redact_home({path:?}, {home:?})"
        );
    }
}

/// The file's bytes, as Go's json.MarshalIndent writes them: field order,
/// omitempty, UTC times with "Z", Go's escaping of <>&, a final newline.
#[test]
fn marshal_ioc_matches_go() {
    let t = Utc.with_ymd_and_hms(2026, 11, 23, 13, 0, 0).unwrap();
    let full = Ioc {
        format: "aba-ioc/1".into(),
        generated: Some(t),
        detected: Some(t + chrono::TimeDelta::milliseconds(250)),
        kind: "clipper".into(),
        file: Some(IocFile {
            sha256: "ab".into(),
            name: "x<y>.exe".into(),
            path: r"~\Downloads\x.exe".into(),
            signed: false,
            signer: String::new(),
            virustotal: "https://www.virustotal.com/gui/file/ab".into(),
        }),
        payload: None,
        sending: vec![IocAddr {
            kind: "url".into(),
            value: "http://a.example.org/?a=1&b=2".into(),
            r#where: "file".into(),
        }],
        attacker_wallet: "bc1q".into(),
        pool: String::new(),
        note: "n".into(),
    };
    let want = r#"{
  "format": "aba-ioc/1",
  "generated": "2026-11-23T13:00:00Z",
  "detected": "2026-11-23T13:00:00.25Z",
  "kind": "clipper",
  "file": {
    "sha256": "ab",
    "name": "x\u003cy\u003e.exe",
    "path": "~\\Downloads\\x.exe",
    "signed": false,
    "virustotal": "https://www.virustotal.com/gui/file/ab"
  },
  "sendingTo": [
    {
      "kind": "url",
      "value": "http://a.example.org/?a=1\u0026b=2",
      "seenIn": "file"
    }
  ],
  "attackerWallet": "bc1q",
  "note": "n"
}
"#;
    assert_eq!(
        String::from_utf8(marshal_ioc(&full).unwrap()).unwrap(),
        want
    );

    let empty = Ioc::default();
    let want = r#"{
  "format": "",
  "generated": "0001-01-01T00:00:00Z",
  "detected": "0001-01-01T00:00:00Z",
  "kind": "",
  "note": ""
}
"#;
    assert_eq!(
        String::from_utf8(marshal_ioc(&empty).unwrap()).unwrap(),
        want
    );
}
