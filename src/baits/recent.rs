//! Recent-files shortcuts that point at baits.

use std::collections::HashMap;
use std::fs;

use crate::gofs::{ext, j, read_dir};
use crate::paths;

/// CleanRecent deletes Recent-files shortcuts (.lnk) that point at baits.
/// Windows adds a shortcut when you open a file, and apps like Copilot read
/// "recent files": that's exactly how the Copilot false alarm happened.
/// bait_paths is what `index` returns (path -> bait ID).
pub fn clean_recent(roaming_app_data: &str, bait_paths: &HashMap<String, String>) -> Vec<String> {
    let want: std::collections::HashSet<String> =
        bait_paths.keys().map(|p| paths::key(p)).collect();
    let d = j(&[roaming_app_data, r"Microsoft\Windows\Recent"]);
    let mut removed = Vec::new();
    let Some(entries) = read_dir(&d) else {
        return removed;
    };
    for (name, is_dir) in entries {
        if is_dir || !ext(&name).eq_ignore_ascii_case(".lnk") {
            continue;
        }
        let p = j(&[&d, &name]);
        let Ok(b) = fs::read(&p) else { continue };
        let t = lnk_target(&b);
        if !t.is_empty() && want.contains(&paths::key(&t)) && fs::remove_file(&p).is_ok() {
            removed.push(p);
        }
    }
    removed
}

fn u16_at(b: &[u8], off: usize) -> Option<usize> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?) as usize)
}

fn u32_at(b: &[u8], off: usize) -> Option<usize> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?) as usize)
}

/// LnkTarget extracts the local target path from a Shell Link (.lnk) file.
/// See [MS-SHLLINK]. Returns "" if it can't be determined. (Where the Go
/// version would read past a too-short LinkInfo and panic, this returns "".)
pub fn lnk_target(b: &[u8]) -> String {
    lnk(b).unwrap_or_default()
}

fn lnk(b: &[u8]) -> Option<String> {
    if b.len() < 0x4C || u32_at(b, 0)? != 0x4C {
        return None;
    }
    let flags = u32_at(b, 20)?;
    const HAS_ID_LIST: usize = 1;
    const HAS_LINK_INFO: usize = 2;
    let mut off = 0x4C;
    if flags & HAS_ID_LIST != 0 {
        off += 2 + u16_at(b, off)?;
    }
    if flags & HAS_LINK_INFO == 0 || b.len() < off + 28 {
        return None;
    }
    let li = &b[off..];
    let size = u32_at(li, 0)?;
    let hdr = u32_at(li, 4)?;
    let li_flags = u32_at(li, 8)?;
    if size > li.len() || li_flags & 1 == 0 {
        // VolumeIDAndLocalBasePath
        return None;
    }
    let li = &li[..size];
    let (base_off, suffix_off) = (u32_at(li, 16)?, u32_at(li, 24)?);
    if hdr >= 0x24 && li.len() >= 36 {
        let u_base = u32_at(li, 28)?;
        if u_base > 0 && u_base < li.len() {
            let mut s = utf16z(&li[u_base..]);
            let u_suf = u32_at(li, 32)?;
            if u_suf > 0 && u_suf < li.len() {
                s = join_suffix(&s, &utf16z(&li[u_suf..]));
            }
            return Some(s);
        }
    }
    if base_off == 0 || base_off >= li.len() {
        return None;
    }
    let mut s = cstr(&li[base_off..]);
    if suffix_off > 0 && suffix_off < li.len() {
        s = join_suffix(&s, &cstr(&li[suffix_off..]));
    }
    Some(s)
}

fn join_suffix(base: &str, suffix: &str) -> String {
    if suffix.is_empty() {
        return base.to_string();
    }
    if base.ends_with('\\') {
        return format!("{base}{suffix}");
    }
    format!("{base}\\{suffix}")
}

/// A NUL-terminated byte string. (Go: `string(b)`, the bytes as they are;
/// they're the system code page, read as UTF-8 here like Go does.)
fn cstr(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).into_owned()
}

fn utf16z(b: &[u8]) -> String {
    let u: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .take_while(|&c| c != 0)
        .collect();
    String::from_utf16_lossy(&u)
}
