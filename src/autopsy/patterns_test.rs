use std::collections::BTreeMap;
use std::hint::black_box;

use super::patterns::{
    KIND_CONN, KIND_DISCORD, KIND_TELEGRAM, KIND_URL, Scanner, addresses, parse_url, shareable,
    utf16le,
};

// Bot tokens and exfiltration addresses are put together at run time:
// spelled out whole, they get the test binary quarantined by Windows Defender
// as a stealer (Trojan:MSIL/Stealga).
pub(super) fn tok() -> String {
    [
        black_box("7134567890"),
        ":",
        black_box("AAHk3n2Lq9xZr8Yv6Tt5Ww4Uu3Ss2Rr1Qq0"),
    ]
    .concat()
}

/// The Telegram bot API, up to the token.
pub(super) fn bot_api() -> String {
    ["https://api.", black_box("tele"), "gram.org/bot"].concat()
}

/// A Discord webhook with the given id/secret.
pub(super) fn webhook(rest: &str) -> String {
    [
        "https://",
        black_box("dis"),
        "cord.com/api/web",
        black_box("hooks/"),
        rest,
    ]
    .concat()
}

fn scan_all(chunks: &[&[u8]]) -> BTreeMap<String, String> {
    let mut s = Scanner::new();
    for c in chunks {
        s.feed(c);
    }
    s.found()
}

#[test]
fn finds_bot_tokens_webhooks_and_urls() {
    let mem = format!(
        "\x00\x01junk {}{}/send{}?chat_id=1 more \
         POST {} tail \
         gate=http://185.199.1.7:8080/upload.php\x00 and http://www.w3.org/2001/XMLSchema and http://notahost/x",
        bot_api(),
        tok(),
        black_box("Document"),
        webhook("123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789_-")
    );
    let got = scan_all(&[mem.as_bytes()]);
    for (v, k) in [
        (tok(), KIND_TELEGRAM),
        (
            webhook("123456789012345678/abcdefghijklmnopqrstuvwxyzABCDEF0123456789_-"),
            KIND_DISCORD,
        ),
        ("http://185.199.1.7:8080/upload.php".into(), KIND_URL),
    ] {
        assert_eq!(
            got.get(&v).map(String::as_str),
            Some(k),
            "missing {k} {v}; got {got:?}"
        );
    }
    for v in got.keys() {
        assert!(!v.contains("w3.org") && !v.contains("notahost"), "kept {v}");
    }
}

#[test]
fn bare_token_and_utf16() {
    let wide = utf16le(&format!("token={};url=https://evil.example.net/p", tok()));
    let got = scan_all(&[&wide]);
    assert_eq!(
        got.get(&tok()).map(String::as_str),
        Some(KIND_TELEGRAM),
        "UTF-16 token not found: {got:?}"
    );
    assert_eq!(
        got.get("https://evil.example.net/p").map(String::as_str),
        Some(KIND_URL),
        "UTF-16 URL not found: {got:?}"
    );
    let got = scan_all(&[format!("x{}x", tok()).as_bytes()]);
    assert!(
        !got.contains_key(&tok()),
        "a token run into other text was kept: {got:?}"
    );
    let got = scan_all(&[b" 12:AAxyz "]);
    assert!(got.is_empty(), "not a token: {got:?}");
}

#[test]
fn match_across_chunks() {
    let s = "....https://exfil.example.org/collect?id=42 ....";
    let mid = s.find("exfil").unwrap();
    let got = scan_all(&[&s.as_bytes()[..mid], &s.as_bytes()[mid..]]);
    assert_eq!(
        got.get("https://exfil.example.org/collect?id=42")
            .map(String::as_str),
        Some(KIND_URL),
        "split URL not found: {got:?}"
    );
}

#[test]
fn shareable_kinds() {
    let t = tok();
    for (kind, v, r#where, want) in [
        (KIND_TELEGRAM, t.as_str(), "memory", true),
        (KIND_URL, "https://mail.example.com/inbox", "memory", false), // could be the person's own
        (KIND_URL, "https://panel.example.com/gate", "file", true),
        (KIND_URL, "http://185.199.1.7/upload", "memory", true),
        (KIND_CONN, "185.199.1.7:443", "connection", true),
    ] {
        assert_eq!(
            shareable(kind, v, r#where),
            want,
            "shareable({kind}, {v}, {where})"
        );
    }
}

#[test]
fn addresses_order() {
    let mem = BTreeMap::from([
        ("https://a.example.com/".to_string(), KIND_URL.to_string()),
        (tok(), KIND_TELEGRAM.to_string()),
    ]);
    let file = BTreeMap::from([
        ("https://b.example.com/".to_string(), KIND_URL.to_string()),
        ("https://a.example.com/".to_string(), KIND_URL.to_string()),
    ]);
    let out = addresses(&mem, &file);
    assert!(
        out.len() == 3
            && out[0].kind == KIND_TELEGRAM
            && out[1].r#where == "memory+file"
            && out[2].r#where == "file",
        "addresses = {out:?}"
    );
}

/// Not a Go test: the hand-written url.Parse accepts and rejects what Go's does.
#[test]
fn parse_url_like_go() {
    let ok = |raw: &str, host: &str, hostname: &str, path: &str| {
        let u = parse_url(raw).unwrap_or_else(|| panic!("{raw} rejected"));
        assert_eq!(
            (u.host.as_str(), u.hostname().as_str(), u.path.as_str()),
            (host, hostname, path),
            "{raw}"
        );
    };
    ok(
        "http://a.example.org:8080/x%2Fy?q#f",
        "a.example.org:8080",
        "a.example.org",
        "/x/y",
    );
    ok("https://user:pw@[::1]:443/p", "[::1]:443", "::1", "/p");
    ok("http://a.example.org", "a.example.org", "a.example.org", "");
    ok("http://0x7f.1/", "0x7f.1", "0x7f.1", "/"); // no IPv4 shorthand, unlike WHATWG
    for bad in [
        "http://a.example.org:80x/",
        "http://a.example.org/%zz",
        "http://a.example.org/#%z",
        "http://a%41.org/",
        "http://[::1/",
        "http://u[x@a.org/",
        ":foo",
    ] {
        assert!(parse_url(bad).is_none(), "{bad} accepted");
    }
}
