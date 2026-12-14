//! What the window may ask ABA to do with paths and trust rules is checked
//! here first (Go: appapi.RuleExists, IgnorePattern, CustomBaitPath, and the
//! closed config.IgnoreRule.ID, config.plain and paths.WinName they use).

use std::sync::LazyLock;

use anyhow::{Result, bail};
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::{config, paths};

static RULE_ID_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new("^[0-9a-f]{12}$").expect("regex"));
static DRIVE_RE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z]:\\").expect("regex"));

/// Windows' and programs' folders a bait can't go in (the drive letter is
/// ignored on both sides).
const SYSTEM_DIRS: &[&str] = &[
    r"c:\windows",
    r"c:\program files",
    r"c:\program files (x86)",
    r"c:\programdata",
    r"c:\$recycle.bin",
    r"c:\system volume information",
    r"c:\recovery",
    r"c:\boot",
];

/// What a rule ID looks like (Go matches the regex inline in RuleExists).
pub fn valid_rule_id(id: &str) -> bool {
    RULE_ID_RE.is_match(id)
}

/// Go: config.IgnoreRule.ID: the first 6 bytes, in hex, of the SHA-256 of
/// the rule's fields (lowercased, baits sorted), NUL-separated.
pub fn rule_id(r: &config::IgnoreRule) -> String {
    let mut baits: Vec<String> = r.baits.iter().map(|b| b.to_lowercase()).collect();
    baits.sort();
    let head = format!("{}\0{}\0{}\0{}", r.path, r.signer, r.sha256, r.command_line).to_lowercase();
    let all = format!("{head}\0{}\0{}\0{}", r.dir, baits.join(","), r.tricks);
    let sum = Sha256::digest(all.as_bytes());
    sum[..6].iter().map(|b| format!("{b:02x}")).collect()
}

/// Go: appapi.RuleExists.
pub fn rule_exists(id: &str) -> bool {
    if !valid_rule_id(id) {
        return false;
    }
    let Ok(cfg) = config::load_config() else {
        return false;
    };
    cfg.ignore.iter().any(|r| rule_id(r) == id)
}

/// Go: config.plain: not longer than max bytes, no control or line-separator characters.
fn config_plain(what: &str, s: &str, max: usize) -> Result<()> {
    if s.len() > max {
        bail!("{what} is too long");
    }
    for r in s.chars() {
        let c = r as u32;
        if c < 0x20 || c == 0x7f || (0x80..0xa0).contains(&c) || (c | 1) == 0x2029 {
            bail!("{what} has a character that can't be in it");
        }
    }
    Ok(())
}

/// Go: appapi.plainText. (A Rust &str is always UTF-8, so Go's "isn't text"
/// check can't fail here.)
fn plain_text(what: &str, s: &str, max: usize) -> Result<()> {
    config_plain(what, s, max)?;
    let hidden = |c: u32| {
        (0x200B..=0x200F).contains(&c)
            || (0x202A..=0x202E).contains(&c)
            || (0x2066..=0x2069).contains(&c)
            || c == 0xFEFF
    };
    if s.chars().any(|r| hidden(r as u32)) {
        bail!("{what} has a hidden character");
    }
    Ok(())
}

/// Go: appapi.localPath: a full path on a drive of this PC.
fn local_path(what: &str, p: &str, wild: bool) -> Result<()> {
    plain_text(what, p, 400)?;
    if !DRIVE_RE.is_match(p) {
        bail!("{what} has to be a full path on a drive of this PC (C:\\…)");
    }
    if p.contains(['/', '"', '<', '>', '|']) || p[2..].contains(':') {
        bail!("{what} has a character a path can't have");
    }
    if !wild && p.contains(['*', '?']) {
        bail!("{what} can't have * or ?");
    }
    let parts: Vec<&str> = p[3..].split('\\').collect();
    for (i, part) in parts.iter().enumerate() {
        if part.is_empty() && i == parts.len() - 1 {
            bail!("{what} has to end in a file name");
        }
        if part.is_empty()
            || *part == "."
            || *part == ".."
            || part.trim_end_matches(['.', ' ']) != *part
        {
            bail!("{what} has an odd part ({part:?})");
        }
    }
    Ok(())
}

/// Go: paths.WinName: name can be a file name on Windows.
fn win_name(name: &str) -> Result<()> {
    if name.is_empty() || name == "." || name == ".." {
        bail!("the path has an empty or odd part ({name:?})");
    }
    if name.len() > 255 {
        bail!("{name:?} is too long for a file name");
    }
    if name
        .chars()
        .any(|r| (r as u32) < 0x20 || "<>:\"/\\|?*".contains(r))
    {
        bail!("{name:?} has a character a file name can't have");
    }
    if name.trim_end_matches(['.', ' ']) != name {
        bail!("{name:?} ends in a dot or a space");
    }
    let stem = name
        .split('.')
        .next()
        .unwrap_or("")
        .trim_end_matches(' ')
        .to_uppercase();
    let device = match stem.as_str() {
        "AUX" | "CON" | "NUL" | "PRN" | "CLOCK$" | "CONIN$" | "CONOUT$" => true,
        _ if stem.len() >= 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) => {
            let rest = &stem[3..];
            matches!(rest, "¹" | "²" | "³")
                || (rest.len() == 1 && rest.as_bytes()[0].is_ascii_digit())
        }
        _ => false,
    };
    if device {
        bail!("{name:?} is the name of a device on Windows");
    }
    Ok(())
}

/// The folders of Windows, programs and ABA (Go: appapi.init.0 from sysenv.Machine).
// guess: sysenv.Machine reads the machine's values from the registry; the
// environment of an elevated window has the same ones.
fn own_dirs() -> Vec<String> {
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    vec![
        env("SystemRoot"),
        env("ProgramData"),
        env("ProgramFiles"),
        env("ProgramFiles(x86)"),
        paths::install_dir(),
        paths::data_dir(),
    ]
}

/// Go: appapi.CustomBaitPath: p can be made a bait.
pub fn custom_bait_path(p: &str) -> Result<()> {
    local_path("the file", p, false)?;
    if p.len() > 260 {
        bail!("the path is too long");
    }
    for part in p[3..].split('\\') {
        win_name(part)?;
    }
    let lower = p.to_lowercase();
    if lower.matches('\\').count() < 2 {
        bail!("a bait goes in a folder, not at the top of a drive");
    }
    if SYSTEM_DIRS
        .iter()
        .any(|d| lower[2..].starts_with(&format!("{}\\", &d[2..])))
    {
        bail!("a bait can't go in Windows' or programs' own folders");
    }
    for d in own_dirs() {
        let t = d.to_lowercase();
        let t = t.trim_end_matches('\\');
        if t.len() > 3 && lower.starts_with(&format!("{t}\\")) {
            bail!("a bait can't go in Windows', programs' or ABA's own folders");
        }
    }
    Ok(())
}

/// Go: appapi.IgnorePattern: p can be a trusted program's path (`**\` and
/// wildcards allowed, but it has to name the program).
pub fn ignore_pattern(p: &str) -> Result<()> {
    const WHAT: &str = "the program's path";
    if p.starts_with(r"**\") {
        plain_text(WHAT, p, 400)?;
        if p.contains(['/', '"', '<', '>', '|', ':']) {
            bail!("{WHAT} has a character a path can't have");
        }
    } else {
        local_path(WHAT, p, true)?;
    }
    let name = &p[p.rfind('\\').map_or(0, |i| i + 1)..];
    let stem = name.replace(['*', '?'], "");
    if name.starts_with('*') || stem.len() < 3 || stem.trim_start_matches('.') != stem {
        bail!(r"the pattern has to name the program (…\backup.exe, not …\*.exe)");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_12_hex_and_case_blind() {
        let mut r = config::IgnoreRule {
            path: r"C:\Tools\Backup.exe".into(),
            baits: vec!["B".into(), "a".into()],
            ..Default::default()
        };
        let id = rule_id(&r);
        assert!(valid_rule_id(&id), "{id}");
        r.path = r.path.to_lowercase();
        r.baits = vec!["a".into(), "b".into()];
        assert_eq!(rule_id(&r), id);
        r.tricks = true;
        assert_ne!(rule_id(&r), id);
    }

    #[test]
    fn custom_bait_paths() {
        assert!(custom_bait_path(r"D:\Notes\passwords.txt").is_ok());
        let e = |p: &str| custom_bait_path(p).unwrap_err().to_string();
        assert_eq!(
            e(r"C:\x.txt"),
            "a bait goes in a folder, not at the top of a drive"
        );
        assert_eq!(
            e(r"D:\Windows\x\y.txt"),
            "a bait can't go in Windows' or programs' own folders"
        );
        assert_eq!(
            e(r"D:\a\CON.txt"),
            "\"CON.txt\" is the name of a device on Windows"
        );
        assert_eq!(
            e(r"D:\a\COM1"),
            "\"COM1\" is the name of a device on Windows"
        );
        assert_eq!(
            e("relative.txt"),
            "the file has to be a full path on a drive of this PC (C:\\…)"
        );
        assert_eq!(e(r"D:\a\b\"), "the file has to end in a file name");
        assert_eq!(e(r"D:\a\*.txt"), "the file can't have * or ?");
    }

    #[test]
    fn ignore_patterns() {
        assert!(ignore_pattern(r"**\backup.exe").is_ok());
        assert!(ignore_pattern(r"C:\Tools\*\backup*.exe").is_ok());
        assert!(ignore_pattern(r"C:\Tools\*.exe").is_err());
        assert!(ignore_pattern(r"**\a:b.exe").is_err());
        assert!(ignore_pattern("C:\\Tools\\x\u{202E}.exe").is_err());
    }
}
