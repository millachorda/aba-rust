//! The bits of Go's `path/filepath` (Windows flavour) and `os` the package
//! leans on that `paths` doesn't have: `Dir`, `Base`, `Ext`, `Rel`, `Match`,
//! `Glob`, `Walk` and a sorted `ReadDir`. Ported, not approximated: store
//! patterns and marker globs must match exactly what the Go version matched.

use std::fs;
use std::path::{Component, Path};

use crate::paths;

const SEP: char = '\\';

fn is_sep(c: u8) -> bool {
    c == b'\\' || c == b'/'
}

/// `filepath.VolumeName`'s length (drive letter, UNC share, device path).
fn vol_len(p: &str) -> usize {
    match Path::new(p).components().next() {
        Some(Component::Prefix(pc)) => pc.as_os_str().len(),
        _ => 0,
    }
}

/// `filepath.Join`.
pub(crate) fn j(parts: &[&str]) -> String {
    paths::join(parts)
}

/// `filepath.Dir`.
pub(crate) fn dir(p: &str) -> String {
    let vol = vol_len(p);
    let b = p.as_bytes();
    let mut i = b.len();
    while i > vol && !is_sep(b[i - 1]) {
        i -= 1;
    }
    let d = paths::clean_lexical(&p[vol..i]);
    if d == "." && vol > 2 {
        return p[..vol].to_string();
    }
    format!("{}{}", &p[..vol], d)
}

/// `filepath.Base`.
pub(crate) fn base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let p = p.trim_end_matches(['\\', '/']);
    let p = &p[vol_len(p)..];
    let p = match p.rfind(['\\', '/']) {
        Some(i) => &p[i + 1..],
        None => p,
    };
    if p.is_empty() {
        SEP.to_string()
    } else {
        p.to_string()
    }
}

/// `filepath.Ext`.
pub(crate) fn ext(p: &str) -> String {
    for (i, c) in p.char_indices().rev() {
        if c == '\\' || c == '/' {
            break;
        }
        if c == '.' {
            return p[i..].to_string();
        }
    }
    String::new()
}

/// `filepath.ToSlash`.
pub(crate) fn to_slash(p: &str) -> String {
    p.replace('\\', "/")
}

/// `filepath.FromSlash`.
pub(crate) fn from_slash(p: &str) -> String {
    p.replace('/', "\\")
}

fn same_word(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// `filepath.Rel` for Windows.
pub(crate) fn rel(basepath: &str, targpath: &str) -> Option<String> {
    let (bv, tv) = (vol_len(basepath), vol_len(targpath));
    let base_c = paths::clean_lexical(basepath);
    let targ_c = paths::clean_lexical(targpath);
    if same_word(&targ_c, &base_c) {
        return Some(".".into());
    }
    let mut base = base_c[bv..].to_string();
    let targ = &targ_c[tv..];
    if base == "." {
        base.clear();
    } else if base.is_empty() && bv > 2 {
        base = SEP.to_string();
    }
    let base_slashed = base.starts_with(SEP);
    let targ_slashed = targ.starts_with(SEP);
    if base_slashed != targ_slashed || !same_word(&base_c[..bv], &targ_c[..tv]) {
        return None;
    }
    let (bb, tb) = (base.as_bytes(), targ.as_bytes());
    let (bl, tl) = (bb.len(), tb.len());
    let (mut b0, mut bi, mut t0, mut ti) = (0, 0, 0, 0);
    loop {
        while bi < bl && bb[bi] != b'\\' {
            bi += 1;
        }
        while ti < tl && tb[ti] != b'\\' {
            ti += 1;
        }
        if !same_word(&targ[t0..ti], &base[b0..bi]) {
            break;
        }
        if bi < bl {
            bi += 1;
        }
        if ti < tl {
            ti += 1;
        }
        b0 = bi;
        t0 = ti;
        if bi >= bl && ti >= tl {
            break;
        }
    }
    if &base[b0..bi] == ".." {
        return None;
    }
    if b0 != bl {
        let seps = base[b0..bl].matches(SEP).count();
        let mut out = String::from("..");
        for _ in 0..seps {
            out.push_str("\\..");
        }
        if t0 != tl {
            out.push(SEP);
            out.push_str(&targ[t0..]);
        }
        return Some(out);
    }
    Some(targ[t0..].to_string())
}

/// `filepath.Match` on Windows: `\` is the separator, never an escape.
/// `None` is `ErrBadPattern`.
pub(crate) fn match_pattern(pattern: &str, name: &str) -> Option<bool> {
    let mut pattern: Vec<char> = pattern.chars().collect();
    let mut name: Vec<char> = name.chars().collect();
    'outer: while !pattern.is_empty() {
        let (star, chunk, rest) = scan_chunk(&pattern);
        pattern = rest;
        if star && chunk.is_empty() {
            return Some(!name.contains(&SEP));
        }
        let (t, ok, bad) = match_chunk(&chunk, &name);
        if ok && (t.is_empty() || !pattern.is_empty()) {
            name = t;
            continue;
        }
        if bad {
            return None;
        }
        if star {
            let mut i = 0;
            while i < name.len() && name[i] != SEP {
                let (t, ok, bad) = match_chunk(&chunk, &name[i + 1..]);
                if ok {
                    if pattern.is_empty() && !t.is_empty() {
                        i += 1;
                        continue;
                    }
                    name = t;
                    continue 'outer;
                }
                if bad {
                    return None;
                }
                i += 1;
            }
        }
        while !pattern.is_empty() {
            let (_, chunk, rest) = scan_chunk(&pattern);
            pattern = rest;
            if match_chunk(&chunk, &[]).2 {
                return None;
            }
        }
        return Some(false);
    }
    Some(name.is_empty())
}

fn scan_chunk(p: &[char]) -> (bool, Vec<char>, Vec<char>) {
    let mut p = p;
    let mut star = false;
    while let Some('*') = p.first() {
        p = &p[1..];
        star = true;
    }
    let mut inrange = false;
    let mut i = 0;
    while i < p.len() {
        match p[i] {
            '[' => inrange = true,
            ']' => inrange = false,
            '*' if !inrange => break,
            _ => {}
        }
        i += 1;
    }
    (star, p[..i].to_vec(), p[i..].to_vec())
}

/// Returns (rest, ok, bad pattern).
fn match_chunk(chunk: &[char], s: &[char]) -> (Vec<char>, bool, bool) {
    let (mut chunk, mut s) = (chunk, s);
    let mut failed = false;
    while !chunk.is_empty() {
        if !failed && s.is_empty() {
            failed = true;
        }
        match chunk[0] {
            '[' => {
                let mut r = '\0';
                if !failed {
                    r = s[0];
                    s = &s[1..];
                }
                chunk = &chunk[1..];
                let mut negated = false;
                if chunk.first() == Some(&'^') {
                    negated = true;
                    chunk = &chunk[1..];
                }
                let mut matched = false;
                let mut nrange = 0;
                loop {
                    if chunk.first() == Some(&']') && nrange > 0 {
                        chunk = &chunk[1..];
                        break;
                    }
                    let Some((lo, rest)) = get_esc(chunk) else {
                        return (vec![], false, true);
                    };
                    chunk = rest;
                    let mut hi = lo;
                    if chunk[0] == '-' {
                        let Some((h, rest)) = get_esc(&chunk[1..]) else {
                            return (vec![], false, true);
                        };
                        hi = h;
                        chunk = rest;
                    }
                    if lo <= r && r <= hi {
                        matched = true;
                    }
                    nrange += 1;
                }
                if matched == negated {
                    failed = true;
                }
            }
            '?' => {
                if !failed {
                    if s[0] == SEP {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
            c => {
                if !failed {
                    if c != s[0] {
                        failed = true;
                    }
                    s = &s[1..];
                }
                chunk = &chunk[1..];
            }
        }
    }
    if failed {
        return (vec![], false, false);
    }
    (s.to_vec(), true, false)
}

fn get_esc(chunk: &[char]) -> Option<(char, &[char])> {
    if chunk.is_empty() || chunk[0] == '-' || chunk[0] == ']' {
        return None;
    }
    let rest = &chunk[1..];
    if rest.is_empty() {
        return None;
    }
    Some((chunk[0], rest))
}

fn has_meta(p: &str) -> bool {
    p.contains(['*', '?', '['])
}

/// `filepath.Glob`: errors (a bad pattern) give no matches, as Go's callers
/// here ignore them.
pub(crate) fn glob(pattern: &str) -> Vec<String> {
    glob_depth(pattern, 0).unwrap_or_default()
}

fn glob_depth(pattern: &str, depth: usize) -> Option<Vec<String>> {
    if depth == 10000 {
        return None;
    }
    match_pattern(pattern, "")?;
    if !has_meta(pattern) {
        return Some(if fs::symlink_metadata(pattern).is_ok() {
            vec![pattern.to_string()]
        } else {
            vec![]
        });
    }
    let vol = vol_len(pattern);
    let b = pattern.as_bytes();
    let mut i = b.len();
    while i > vol && !is_sep(b[i - 1]) {
        i -= 1;
    }
    let (d, file) = (&pattern[..i], &pattern[i..]);
    let (vlen, d) = clean_glob_path(d);
    if !has_meta(&d[vlen.min(d.len())..]) {
        return glob_in(&d, file, vec![]);
    }
    if d == pattern {
        return None;
    }
    let mut out = vec![];
    for m in glob_depth(&d, depth + 1)? {
        out = glob_in(&m, file, out)?;
    }
    Some(out)
}

fn clean_glob_path(p: &str) -> (usize, String) {
    let vl = vol_len(p);
    if p.is_empty() {
        (0, ".".into())
    } else if vl + 1 == p.len() && is_sep(p.as_bytes()[p.len() - 1]) {
        (vl + 1, p.to_string())
    } else if vl == p.len() && p.len() == 2 {
        (vl, format!("{p}."))
    } else {
        (vl.min(p.len() - 1), p[..p.len() - 1].to_string())
    }
}

fn glob_in(d: &str, pattern: &str, mut m: Vec<String>) -> Option<Vec<String>> {
    match fs::metadata(d) {
        Ok(md) if md.is_dir() => {}
        _ => return Some(m),
    }
    let Ok(rd) = fs::read_dir(d) else {
        return Some(m);
    };
    let mut names: Vec<String> = rd
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    for n in names {
        if match_pattern(pattern, &n)? {
            m.push(j(&[d, &n]));
        }
    }
    Some(m)
}

/// `os.ReadDir`: (name, is a folder) sorted by name; empty on error.
pub(crate) fn read_dir(d: &str) -> Option<Vec<(String, bool)>> {
    let rd = fs::read_dir(d).ok()?;
    let mut out: Vec<(String, bool)> = rd
        .flatten()
        .map(|e| {
            (
                e.file_name().to_string_lossy().into_owned(),
                e.file_type().map(|t| t.is_dir()).unwrap_or(false),
            )
        })
        .collect();
    out.sort();
    Some(out)
}

/// `filepath.Walk`, with errors skipped (every caller here ignores them).
pub(crate) fn walk(root: &str, f: &mut dyn FnMut(&str, &fs::Metadata)) {
    let Ok(md) = fs::symlink_metadata(root) else {
        return;
    };
    f(root, &md);
    if !md.is_dir() {
        return;
    }
    let Some(entries) = read_dir(root) else {
        return;
    };
    for (n, _) in entries {
        walk(&j(&[root, &n]), f);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filepath_helpers() {
        assert_eq!(dir(r"C:\a\b\c.txt"), r"C:\a\b");
        assert_eq!(dir(r"C:\a"), r"C:\");
        assert_eq!(base(r"C:\a\b\"), "b");
        assert_eq!(ext(r"C:\a.b\c"), "");
        assert_eq!(ext("x.lnk"), ".lnk");
        assert_eq!(rel(r"C:\a\B", r"c:\a\b\c\d").as_deref(), Some(r"c\d"));
        assert_eq!(rel(r"C:\a\b", r"C:\a\x").as_deref(), Some(r"..\x"));
        assert_eq!(rel(r"C:\a", r"D:\a"), None);
        assert_eq!(match_pattern("*.pub", "id_rsa.pub"), Some(true));
        assert_eq!(match_pattern("*", r"a\b"), Some(false));
        assert_eq!(match_pattern("[[]x", "[x"), Some(true));
        assert_eq!(match_pattern("[a-c]?", "bz"), Some(true));
        assert_eq!(match_pattern("[", "x"), None);
    }
}
