//! Site names: what counts as one, and reading one off a list's line.

/// valid_name reports whether s is a lower-case host name with at least two
/// labels: 3 to 253 bytes, labels of 1 to 63 [a-z0-9_-] not starting or ending
/// with '-', and a last label that isn't all digits (Go: `ValidName`).
pub fn valid_name(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 3 || b.len() > 253 {
        return false;
    }
    let mut labels = 0;
    for label in b.split(|&c| c == b'.') {
        if label.is_empty()
            || label.len() > 63
            || label[0] == b'-'
            || label[label.len() - 1] == b'-'
        {
            return false;
        }
        if !label
            .iter()
            .all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'_')
        {
            return false;
        }
        labels += 1;
    }
    if labels < 2 {
        return false;
    }
    let tld = s.rsplit('.').next().unwrap_or("");
    !tld.trim_matches(|c: char| c.is_ascii_digit()).is_empty()
}

/// line_name reads the name off one line of a list, in any of the formats
/// lists come in: plain names, "*.name", adblock "||name^" and hosts files
/// ("0.0.0.0 name"). ok is false for a line that isn't a name; a hosts file's
/// own entries (localhost and friends) give ("", true) (Go: `lineName`).
pub fn line_name(line: &[u8]) -> (String, bool) {
    let line = match line.iter().position(|&c| c == b'#') {
        Some(i) => &line[..i],
        None => line,
    };
    let s = String::from_utf8_lossy(line.trim_ascii()).to_lowercase();
    let mut n: &str = &s;
    if let Some(r) = n.strip_prefix("||") {
        n = r.strip_suffix('^').unwrap_or(r);
    } else if ["0.0.0.0 ", "127.0.0.1 ", ":: ", "0.0.0.0\t", "127.0.0.1\t"]
        .iter()
        .any(|p| n.starts_with(p))
    {
        let f: Vec<&str> = n.split_whitespace().collect();
        if f.len() < 2 {
            return (String::new(), false);
        }
        n = f[1];
        if matches!(
            n,
            "local"
                | "0.0.0.0"
                | "localhost"
                | "ip6-loopback"
                | "broadcasthost"
                | "ip6-localhost"
                | "localhost.localdomain"
        ) {
            return (String::new(), true);
        }
    } else if let Some(r) = n.strip_prefix("*.") {
        n = r;
    }
    let n = n.strip_suffix('.').unwrap_or(n);
    if valid_name(n) {
        (n.to_string(), true)
    } else {
        (String::new(), false)
    }
}

/// public_suffix is the part of name that the public can register under
/// (Go: golang.org/x/net/publicsuffix.PublicSuffix), used only to refuse a list
/// entry that would block a whole suffix.
// guess: Go embeds the full Public Suffix List; the port has no PSL crate (it
// would need a new dependency), so this knows the multi-label suffixes most
// likely to turn up in a block list and otherwise falls back to the last label,
// like the PSL's "*" rule. Upgrade to a real PSL when a dependency is allowed.
pub fn public_suffix(name: &str) -> &str {
    const MULTI: &[&str] = &[
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "me.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "co.jp",
        "ne.jp",
        "or.jp",
        "com.br",
        "com.cn",
        "com.tw",
        "com.hk",
        "co.in",
        "co.kr",
        "com.mx",
        "com.ar",
        "com.tr",
        "com.ru",
        "co.za",
        "com.sg",
        "com.my",
        "co.id",
        "com.ua",
        "github.io",
        "githubusercontent.com",
        "blogspot.com",
        "herokuapp.com",
        "netlify.app",
        "vercel.app",
        "pages.dev",
        "workers.dev",
        "web.app",
        "firebaseapp.com",
        "appspot.com",
        "azurewebsites.net",
        "cloudfront.net",
        "s3.amazonaws.com",
        "duckdns.org",
        "ddns.net",
        "no-ip.org",
        "gitlab.io",
        "glitch.me",
        "repl.co",
        "ngrok.io",
        "ngrok-free.app",
        "translate.goog",
        "r2.dev",
        "fly.dev",
        "onrender.com",
        "wixsite.com",
        "weebly.com",
        "000webhostapp.com",
        "myshopify.com",
        "sharepoint.com",
    ];
    let mut best = name.rsplit('.').next().unwrap_or(name);
    for m in MULTI {
        if (name == *m || name.ends_with(&format!(".{m}"))) && m.len() > best.len() {
            best = &name[name.len() - m.len()..];
        }
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_names() {
        assert!(valid_name("a.b"));
        assert!(valid_name("x_y.example.com"));
        assert!(!valid_name("ab"));
        assert!(!valid_name("example"));
        assert!(!valid_name("-a.example.com"));
        assert!(!valid_name("a-.example.com"));
        assert!(!valid_name("1.2.3.4"));
        assert!(!valid_name("Example.com"));
        assert!(!valid_name("a..com"));
        let long = format!("{}.com", vec!["a".repeat(63); 4].join("."));
        assert!(long.len() > 253 && !valid_name(&long));
        let ok = format!("{}.com", vec!["a".repeat(62); 3].join("."));
        assert!(ok.len() <= 253 && valid_name(&ok));
        assert!(!valid_name(&format!("{}.com", "a".repeat(64))));
    }

    #[test]
    fn line_names() {
        let n = |s: &str| line_name(s.as_bytes());
        assert_eq!(n("||Ads.Example.com^"), ("ads.example.com".into(), true));
        assert_eq!(
            n("0.0.0.0 bad.example.com # tracker"),
            ("bad.example.com".into(), true)
        );
        assert_eq!(
            n("127.0.0.1\tbad.example.com"),
            ("bad.example.com".into(), true)
        );
        assert_eq!(n("0.0.0.0 localhost"), (String::new(), true));
        assert_eq!(n("0.0.0.0 "), (String::new(), false));
        assert_eq!(n("*.example.org"), ("example.org".into(), true));
        assert_eq!(n("example.net."), ("example.net".into(), true));
        assert!(!n("not a name").1);
    }
}
