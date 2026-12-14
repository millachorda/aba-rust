//! Go: closed package `internal/clientfix` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Discord's `discord_desktop_core\index.js` is one line:
//! `module.exports = require('./core.asar');`. Token stealers append their own code
//! to it so it runs every time Discord starts. This module judges that file.
//!
//! Ported so far: `sum`, `judge_for` (and its statement scanner), `roots`,
//! `mod_files`. Not yet: `Find`, `Look`, `Fix`, `Restore`, `Line`, `Steps`,
//! `Apply` and `Watch`.

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

use crate::config::UserInfo;

/// The stock `index.js`.
pub const STOCK: &str = "module.exports = require('./core.asar');";

/// The BetterDiscord mod name `judge_for` reports.
const BETTER_DISCORD: &str = "BetterDiscord";

// Go's RE2 `\s` is `[\t\n\f\r ]` and its `\b` is ASCII; spelled out here.
static EXPORT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^module[\t\n\f\r ]*\.[\t\n\f\r ]*exports[\t\n\f\r ]*=[\t\n\f\r ]*require[\t\n\f\r ]*\([\t\n\f\r ]*(['"])\./core\.asar['"][\t\n\f\r ]*\)$"#)
        .unwrap()
});
static REQUIRE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^require[\t\n\f\r ]*\([\t\n\f\r ]*("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')[\t\n\f\r ]*\)$"#,
    )
    .unwrap()
});
static URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)(?-u:\b)(?:https?|wss?)://[a-z0-9.\-]+(?::[0-9]+)?(?:/[^\t\n\f\r "'`<>)\]}]*)?"#,
    )
    .unwrap()
});

/// Discord client folders: name, Windows folder (under LocalAppData), and the
/// macOS/Linux folder.
const CLIENTS: [(&str, &str, &str); 4] = [
    ("Discord", "Discord", "discord"),
    ("Discord PTB", "DiscordPTB", "discordptb"),
    ("Discord Canary", "DiscordCanary", "discordcanary"),
    (
        "Discord Development",
        "DiscordDevelopment",
        "discorddevelopment",
    ),
];

/// What an `index.js` holds (Go: `clientfix.Judge`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Judge {
    /// "empty", "stock", "injected", "loader" or "mod" (Go: `clientfix.Kind`).
    pub kind: String,
    /// The mod a "mod" file loads ("BetterDiscord").
    pub mod_name: String,
    /// The absolute files a "loader"/"mod" file requires.
    pub loads: Vec<String>,
    /// Up to 5 non-Discord URLs in an "injected" file.
    pub links: Vec<String>,
    /// Lines in the file.
    // guess: name; Go stores Count(TrimRight(s, "\n"), "\n")+1 next to `size`.
    pub lines: usize,
    /// The file's size in bytes.
    pub size: usize,
}

impl Judge {
    fn kind(kind: &str) -> Judge {
        Judge {
            kind: kind.to_string(),
            ..Judge::default()
        }
    }
}

/// Lower-case hex SHA-256 (Go: `Sum`).
pub fn sum(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Each Discord client's data folder for `goos` (Go: `Roots`).
pub fn roots(goos: &str, u: &UserInfo) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (name, win, unix) in CLIENTS {
        let p = match goos {
            "darwin" if !u.profile.is_empty() => {
                crate::gofs::j(&[&u.profile, "Library", "Application Support", unix])
            }
            "windows" if !u.local_app_data.is_empty() => crate::gofs::j(&[&u.local_app_data, win]),
            "darwin" | "windows" => continue,
            _ if !u.profile.is_empty() => crate::gofs::j(&[&u.profile, ".config", unix]),
            _ => continue,
        };
        out.insert(name.to_string(), p);
    }
    out
}

/// Where BetterDiscord keeps its asar for `goos` (Go: `ModFiles`).
pub fn mod_files(goos: &str, u: &UserInfo) -> Vec<String> {
    const ASAR: &str = "betterdiscord.asar";
    match goos {
        "darwin" if !u.profile.is_empty() => vec![format!(
            "{}/Library/Application Support/BetterDiscord/data/{ASAR}",
            u.profile.trim_end_matches('/')
        )],
        "windows" => {
            let roaming = if u.roaming_app_data.is_empty() && !u.profile.is_empty() {
                format!(r"{}\AppData\Roaming", u.profile)
            } else {
                u.roaming_app_data.clone()
            };
            if roaming.is_empty() {
                return Vec::new();
            }
            vec![format!(
                r"{}\BetterDiscord\data\{ASAR}",
                roaming.trim_end_matches('\\')
            )]
        }
        "darwin" => Vec::new(),
        _ if !u.profile.is_empty() => vec![format!(
            "{}/.config/BetterDiscord/data/{ASAR}",
            u.profile.trim_end_matches('/')
        )],
        _ => Vec::new(),
    }
}

/// Judges an `index.js` (Go: `JudgeFor`). `mods` are the mod files a loader may
/// require (from `mod_files`).
pub fn judge_for(data: &[u8], mods: &[String]) -> Judge {
    let size = data.len();
    let data = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    let s = String::from_utf8_lossy(data).replace("\r\n", "\n");
    if s.trim().is_empty() {
        return Judge {
            size,
            ..Judge::kind("empty")
        };
    }
    let lines = s.trim_end_matches('\n').matches('\n').count() + 1;
    let j = judge_lines(&s, data, mods);
    Judge { lines, size, ..j }
}

fn judge_lines(s: &str, data: &[u8], mods: &[String]) -> Judge {
    let valid = std::str::from_utf8(data).is_ok();
    let Some(stmts) = statements(s).filter(|_| valid) else {
        return injected(s);
    };
    let mut exports = 0;
    let mut last_export = None;
    let mut loads = Vec::new();
    for (i, st) in stmts.iter().enumerate() {
        if EXPORT.is_match(st) {
            exports += 1;
            last_export = Some(i);
            continue;
        }
        let Some(p) = REQUIRE
            .captures(st)
            .and_then(|m| unquote(m.get(1)?.as_str()))
            .filter(|p| absolute(p))
        else {
            return injected(s);
        };
        loads.push(p);
    }
    if exports != 1 || last_export != Some(stmts.len() - 1) {
        return injected(s);
    }
    if loads.is_empty() {
        return Judge::kind("stock");
    }
    let kind = if loads.iter().all(|l| bd_asar(l, mods)) {
        Judge {
            kind: "mod".into(),
            mod_name: BETTER_DISCORD.into(),
            ..Judge::default()
        }
    } else {
        Judge::kind("loader")
    };
    Judge { loads, ..kind }
}

/// A drive path or a rooted Unix path (not `//`).
fn absolute(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() >= 3 && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || (p.starts_with('/') && !p.starts_with("//"))
}

/// Anything that isn't the stock file or a plain loader: the URLs it talks to.
fn injected(s: &str) -> Judge {
    let t = s.trim();
    if t.len() < STOCK.len() && STOCK.starts_with(t) {
        // A stock line cut short: Discord is still writing it.
        return Judge::kind("empty");
    }
    let mut seen = HashSet::new();
    let mut links = Vec::new();
    for m in URL.find_iter(s) {
        if links.len() == 5 {
            break;
        }
        let u = m.as_str();
        if !discord_own(u) && seen.insert(u) {
            links.push(u.to_string());
        }
    }
    Judge {
        links,
        ..Judge::kind("injected")
    }
}

/// A Discord URL that isn't a webhook.
fn discord_own(u: &str) -> bool {
    let lu = u.to_lowercase();
    for host in [
        "discord.com",
        "discordapp.com",
        "discord.gg",
        "discordapp.net",
        "discord.media",
    ] {
        for scheme in ["https://", "http://", "wss://", "ws://"] {
            for sub in ["", "www.", "ptb.", "canary.", "cdn.", "media.", "gateway."] {
                let Some(rest) = lu.strip_prefix(&format!("{scheme}{sub}{host}")) else {
                    continue;
                };
                if rest.is_empty() || rest.starts_with(['/', ':']) {
                    return !rest.contains("/webhooks/");
                }
            }
        }
    }
    false
}

/// `p` is one of `mods` (slashes and case folded, no `.`/`..`/`//` tricks).
fn bd_asar(p: &str, mods: &[String]) -> bool {
    let lp = p.replace('\\', "/").to_lowercase();
    if lp.contains("/../") || lp.contains("/./") || lp.contains("//") {
        return false;
    }
    mods.iter()
        .filter(|m| !m.is_empty())
        .any(|m| m.replace('\\', "/").to_lowercase() == lp)
}

/// A JS string literal's text; only `\"`, `\'`, `\/` and `\\` escapes.
fn unquote(q: &str) -> Option<String> {
    let s = q.get(1..q.len().checked_sub(1)?)?.as_bytes();
    let mut out = Vec::with_capacity(s.len());
    let mut i = 0;
    while i < s.len() {
        if s[i] == b'\\' {
            match s.get(i + 1) {
                Some(&c @ (b'"' | b'\'' | b'/' | b'\\')) => {
                    out.push(c);
                    i += 2;
                    continue;
                }
                _ => return None,
            }
        }
        out.push(s[i]);
        i += 1;
    }
    String::from_utf8(out).ok()
}

/// Splits simple JS into statements at `;` and newlines, dropping comments.
/// None for anything a plain `index.js` never holds: template strings, blocks,
/// assignments other than `module.exports`, unclosed strings or comments.
fn statements(s: &str) -> Option<Vec<String>> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut cur: Vec<u8> = Vec::new();
    let flush = |cur: &mut Vec<u8>, out: &mut Vec<String>| {
        let t = String::from_utf8_lossy(cur).trim().to_string();
        if !t.is_empty() {
            out.push(t);
        }
        cur.clear();
    };
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        match c {
            b'"' | b'\'' => {
                let mut j = i + 1;
                loop {
                    match b.get(j) {
                        None | Some(b'\n') => return None,
                        Some(&q) if q == c => break,
                        Some(b'\\') => j += 2,
                        Some(_) => j += 1,
                    }
                }
                cur.extend_from_slice(&b[i..=j]);
                i = j;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
                flush(&mut cur, &mut out);
            }
            b'/' if b.get(i + 1) == Some(&b'*') => {
                let k = s[i + 2..].find("*/")?;
                i += k + 3;
            }
            b';' | b'\n' => flush(&mut cur, &mut out),
            b'`' | b'{' | b'}' => return None,
            b'=' if !String::from_utf8_lossy(&cur).trim().starts_with("module") => return None,
            _ => cur.push(c),
        }
        i += 1;
    }
    flush(&mut cur, &mut out);
    (!out.is_empty()).then_some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const BD: &str = r"C:\Users\u\AppData\Roaming\BetterDiscord\data\betterdiscord.asar";

    fn judge(s: &str) -> Judge {
        judge_for(s.as_bytes(), &[BD.to_string()])
    }

    #[test]
    fn stock_and_empty() {
        assert_eq!(judge(STOCK).kind, "stock");
        assert_eq!(
            judge("\u{FEFF}module.exports=require(\"./core.asar\")\r\n").kind,
            "stock"
        );
        assert_eq!(
            judge("// hi\nmodule.exports = require('./core.asar') /* x */;").kind,
            "stock"
        );
        assert_eq!(judge("  \n").kind, "empty");
        assert_eq!(judge("module.exports = req").kind, "empty");
        // Go's `\s` has no NBSP.
        assert_eq!(
            judge("module.exports =\u{a0}require('./core.asar')").kind,
            "injected"
        );
        let j = judge("\u{FEFF}\n// a\nmodule.exports = require('./core.asar');\n\n");
        assert_eq!((j.kind.as_str(), j.lines, j.size), ("stock", 3, 51));
    }

    #[test]
    fn loader_and_mod() {
        let j = judge(
            "require(\"C:\\\\Users\\\\u\\\\AppData\\\\Roaming\\\\BetterDiscord\\\\data\\\\betterdiscord.asar\");\nmodule.exports = require(\"./core.asar\");",
        );
        assert_eq!(
            (j.kind.as_str(), j.mod_name.as_str()),
            ("mod", "BetterDiscord")
        );
        assert_eq!(j.loads, vec![BD.to_string()]);

        let j = judge("require('C:/x/y.js');module.exports = require('./core.asar');");
        assert_eq!(j.kind, "loader");
        assert_eq!(j.loads, vec!["C:/x/y.js".to_string()]);
        // A relative require or an export that isn't last is not a plain loader.
        assert_eq!(
            judge("require('./y');module.exports = require('./core.asar');").kind,
            "injected"
        );
        assert_eq!(
            judge("module.exports = require('./core.asar');require('C:/y')").kind,
            "injected"
        );
    }

    #[test]
    fn injected_links() {
        let hook = format!("https://discord.com/api/{}/1/abc", "webhooks");
        let s = format!(
            "{STOCK}\nfetch('https://evil.test/a?x=1');fetch('{hook}');fetch('https://cdn.discordapp.com/x');fetch('https://evil.test/a?x=1')"
        );
        let j = judge(&s);
        assert_eq!(j.kind, "injected");
        assert_eq!(j.links, vec!["https://evil.test/a?x=1".to_string(), hook]);
        assert_eq!(
            judge("const a = 1; module.exports = require('./core.asar');").kind,
            "injected"
        );
        assert_eq!(judge("x({})").kind, "injected");
    }

    #[test]
    fn helpers() {
        assert_eq!(unquote(r#""a\\b\"c""#).as_deref(), Some(r#"a\b"c"#));
        assert_eq!(unquote(r#""a\nb""#), None);
        assert!(!bd_asar(
            r"C:\x\..\BetterDiscord\data\betterdiscord.asar",
            &[BD.into()]
        ));
        assert!(bd_asar(&BD.to_uppercase(), &[BD.into()]));
        assert!(discord_own("https://discord.com/api/v9"));
        assert!(!discord_own("https://discord.com.evil.test/"));
        assert_eq!(
            sum(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn folders() {
        let u = UserInfo {
            profile: r"C:\Users\u".into(),
            local_app_data: r"C:\Users\u\AppData\Local".into(),
            ..UserInfo::default()
        };
        assert_eq!(mod_files("windows", &u), vec![BD.to_string()]);
        let r = roots("windows", &u);
        assert_eq!(r["Discord PTB"], r"C:\Users\u\AppData\Local\DiscordPTB");
        assert_eq!(r.len(), 4);
        let mac = UserInfo {
            profile: "/Users/u".into(),
            ..UserInfo::default()
        };
        assert_eq!(
            mod_files("darwin", &mac),
            vec!["/Users/u/Library/Application Support/BetterDiscord/data/betterdiscord.asar"]
        );
        assert!(roots("windows", &mac).is_empty());
    }
}
