//! The real things the baits imitate.
//!
//! Every decoy in the catalog stands in for a real app's data, and every bait
//! inside a real browser sits next to that browser's real profiles. So the
//! catalog already knows where your real passwords, cookies, wallets and
//! sessions are: next to the baits, or where a decoy would go if you didn't
//! have the app. The flight recorder (package recorder) watches those real
//! files, quietly, so that after a catch ABA can say whether the program that
//! tripped a bait had already been at the real thing.
//!
//! Nothing here ever reads a real file. RealStores only names them; Resolve
//! lists the ones that exist.

use std::collections::HashSet;
use std::fs;

use super::*;
use crate::config::UserInfo;
use crate::gofs::{dir, ext, from_slash, glob, j, match_pattern, rel, to_slash};
use crate::paths;

// Kinds of real store, for what to do about one that was read.
/// saved passwords, cookies, the key that unlocks them
pub const STORE_BROWSER: &str = "browser";
pub const STORE_WALLET: &str = "wallet";
/// a logged-in app: Telegram, Discord
pub const STORE_SESSION: &str = "session";
/// SSH keys, cloud keys, saved git passwords, the system's password store
pub const STORE_KEYS: &str = "keys";
/// other saved logins (FileZilla…)
pub const STORE_APP: &str = "app";

/// Store is one real app's secrets: a folder and the files in it that matter.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Store {
    /// the catalog ID it comes from, or a name of its own
    pub id: String,
    /// "your Chrome", "your Exodus wallet"
    pub name: String,
    pub kind: String,
    pub root: String,
    /// Files are the files that matter, relative to Root, with "/" between
    /// folders: "*" stands for any one folder or part of a name ("*/Login
    /// Data" is Login Data in every profile).
    pub files: Vec<String>,
    /// Skip are folders under Root, in the same form, that hold baits (a fake
    /// profile inside a real browser): never part of the real store.
    pub skip: Vec<String>,
}

/// chromiumSecrets are the files of a Chromium-family browser (Chrome, Edge,
/// Brave…) that hold what stealers take, in every profile.
fn chromium_secrets() -> Vec<String> {
    vec![
        "Local State".into(), // the key that unlocks the passwords and cookies
        "*/Login Data".into(),
        "*/Login Data For Account".into(),
        "*/Ya Passman Data".into(),
        "*/Cookies".into(),
        "*/Network/Cookies".into(),
        "*/Web Data".into(), // saved cards and autofill
        format!("*/Local Extension Settings/{METAMASK_ID}/*"),
    ]
}

/// firefoxSecrets are the same for Firefox, in every profile folder.
const FIREFOX_SECRETS: &[&str] = &["*/logins.json", "*/key4.db", "*/cookies.sqlite"];

/// RealStores lists the real stores this person may have. planted lists the
/// bait IDs that are planted now (not retired): a decoy that's planted means
/// the real app isn't there, and its folder is fake.
pub fn real_stores(u: &UserInfo, planted: &HashSet<String>) -> Vec<Store> {
    let mut out = Vec::new();
    for s in CATALOG.iter() {
        let st = if s.inside.is_some() {
            inside_store(s, u)
        } else if s.root.is_some() && s.kind != KIND_FILE && !planted.contains(&s.id) {
            decoy_store(s, u)
        } else {
            None
        };
        out.extend(st);
    }
    out.extend(extra_stores(u));
    dedupe(out)
}

/// extraStores are real stores no bait stands in for: the keys in your own
/// .ssh folder, and Windows' Credential Manager (saved Windows, network and
/// app passwords).
fn extra_stores(u: &UserInfo) -> Vec<Store> {
    let st = |id: &str, name: &str, root: String, files: &[&str], skip: &[&str]| Store {
        id: id.into(),
        name: name.into(),
        kind: STORE_KEYS.into(),
        root,
        files: files.iter().map(|s| s.to_string()).collect(),
        skip: skip.iter().map(|s| s.to_string()).collect(),
    };
    vec![
        st(
            "ssh",
            "your SSH keys",
            j(&[&u.profile, ".ssh"]),
            &["id_*", "*.pem"],
            &["*.pub"],
        ),
        st(
            "credman",
            "your Windows Credential Manager",
            j(&[&u.roaming_app_data, "Microsoft", "Credentials"]),
            &["*"],
            &[],
        ),
        st(
            "credman-local",
            "your Windows Credential Manager",
            j(&[&u.local_app_data, "Microsoft", "Credentials"]),
            &["*"],
            &[],
        ),
    ]
}

/// insideStore is the real browser a bait profile was (or would be) planted in.
fn inside_store(s: &Spec, u: &UserInfo) -> Option<Store> {
    let root = s.inside.as_ref()?(u);
    if root.is_empty() {
        return None;
    }
    let mut st = Store {
        id: s.id.clone(),
        name: format!(
            "your {}",
            s.name
                .strip_prefix("extra profile inside your ")
                .unwrap_or(&s.name)
        ),
        kind: STORE_BROWSER.into(),
        root,
        ..Default::default()
    };
    if s.profiles_file() == FIREFOX_INDEX {
        let sub = if s.profile_dir.is_empty() {
            String::new()
        } else {
            format!("{}/", to_slash(&s.profile_dir))
        };
        st.files = FIREFOX_SECRETS
            .iter()
            .map(|f| format!("{sub}{f}"))
            .collect();
        st.skip = vec![format!("{sub}{}", firefox_folder(u, &s.id))];
        return Some(st);
    }
    st.files = chromium_secrets();
    st.skip = vec![profile_folder(u, &s.id)];
    Some(st)
}

/// `^\d{6}\.(log|ldb)$`
fn seq_name(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() == 10
        && b[..6].iter().all(u8::is_ascii_digit)
        && (&p[6..] == ".log" || &p[6..] == ".ldb")
}

/// decoyStore is where the real app a decoy imitates keeps its data: the
/// decoy's own files, with the parts that differ from one person to the next
/// (the profile folder, LevelDB's numbered files) left open.
fn decoy_store(s: &Spec, u: &UserInfo) -> Option<Store> {
    let mut root = s.root.as_ref()?(u);
    if root.is_empty() {
        return None;
    }
    let files = s.files_for(u);
    if files.len() == 1 && paths::same(&files[0].path, &root) {
        root = dir(&root); // the store is a single file (~/.git-credentials)
    }
    let mut st = Store {
        id: s.id.clone(),
        name: format!("your {}", s.name),
        kind: store_kind(s).into(),
        root,
        ..Default::default()
    };
    let mut seen = HashSet::new();
    let ffp = firefox_profile(u);
    for f in files.iter().filter(|f| f.audit) {
        let Some(r) = rel(&st.root, &f.path) else {
            continue;
        };
        if r.starts_with("..") {
            continue;
        }
        let mut parts: Vec<String> = to_slash(&r).split('/').map(String::from).collect();
        let last = parts.len() - 1;
        for (i, p) in parts.iter_mut().enumerate() {
            if *p == "Default"
                || *p == ffp
                || p.ends_with(".default-release")
                || p.ends_with(".default")
            {
                *p = "*".into();
            } else if i == last && seq_name(p) {
                *p = format!("*{}", ext(p));
            }
        }
        let pat = parts.join("/");
        if seen.insert(pat.clone()) {
            st.files.push(pat);
        }
    }
    if st.kind == STORE_BROWSER {
        let secrets: Vec<String> = if s.name.to_lowercase().contains("firefox") {
            FIREFOX_SECRETS.iter().map(|s| s.to_string()).collect()
        } else {
            chromium_secrets()
        };
        let add = prefixed(&st.files, &secrets);
        append_new(&mut st.files, add);
    }
    (!st.files.is_empty()).then_some(st)
}

/// prefixed puts the folder the decoy's own patterns are in ("User Data/",
/// "Opera Stable/") in front of a browser's usual secrets.
fn prefixed(have: &[String], secrets: &[String]) -> Vec<String> {
    let mut prefix = "";
    for h in have {
        if let Some(i) = h.find("*/")
            && i > 0
        {
            prefix = &h[..i];
            break;
        }
        if h.ends_with("Local State") && h != "Local State" {
            prefix = h.strip_suffix("Local State").unwrap();
            break;
        }
    }
    secrets.iter().map(|s| format!("{prefix}{s}")).collect()
}

fn append_new(xs: &mut Vec<String>, add: Vec<String>) {
    for a in add {
        if !xs.contains(&a) {
            xs.push(a);
        }
    }
}

fn store_kind(s: &Spec) -> &'static str {
    match s.category.as_str() {
        "Browsers" => return STORE_BROWSER,
        "Wallets" => return STORE_WALLET,
        "Credentials" => return STORE_KEYS,
        _ => {}
    }
    match s.id.as_str() {
        "telegram" | "discord" => STORE_SESSION,
        _ => STORE_APP,
    }
}

/// dedupe keeps one store per folder: a browser both a decoy and a bait
/// profile know about is listed once (the bait profile's, which knows its
/// fake folder).
fn dedupe(input: Vec<Store>) -> Vec<Store> {
    let mut out: Vec<Store> = Vec::new();
    for s in input {
        let mut dup = false;
        for o in out.iter_mut() {
            if (paths::same(&o.root, &s.root)
                || paths::under(&o.root, &s.root)
                || paths::under(&s.root, &o.root))
                && o.kind == s.kind
                && same_app(o, &s)
            {
                if o.skip.is_empty() && !s.skip.is_empty() {
                    *o = s.clone();
                }
                dup = true;
                break;
            }
        }
        if !dup {
            out.push(s);
        }
    }
    out
}

fn same_app(a: &Store, b: &Store) -> bool {
    first_word(&a.name).to_lowercase() == first_word(&b.name).to_lowercase()
}

fn first_word(name: &str) -> &str {
    name.strip_prefix("your ")
        .unwrap_or(name)
        .split_whitespace()
        .next()
        .unwrap_or("")
}

impl Store {
    /// Matches reports whether path is one of the store's files (and not in a
    /// folder holding baits).
    pub fn matches(&self, path: &str) -> bool {
        if !paths::under(path, &self.root) {
            return false;
        }
        let Some(r) = rel(&self.root, path) else {
            return false;
        };
        let r = to_slash(&r);
        if self.skip.iter().any(|sk| match_rel(sk, &r, true)) {
            return false;
        }
        self.files.iter().any(|f| match_rel(f, &r, false))
    }

    /// Resolve lists the store's files that exist now, sorted.
    pub fn resolve(&self) -> Vec<String> {
        if fs::metadata(&self.root).is_err() {
            return vec![];
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for f in &self.files {
            for p in glob(&j(&[&glob_escape(&self.root), &from_slash(f)])) {
                if seen.contains(&p) || !self.matches(&p) {
                    continue;
                }
                if !fs::symlink_metadata(&p).is_ok_and(|m| m.is_file()) {
                    continue;
                }
                seen.insert(p.clone());
                out.push(p);
            }
        }
        out.sort();
        out
    }

    /// Dirs lists the folders that exist now and can hold the store's files
    /// (every profile folder of a browser, a wallet's folder): watchers that
    /// watch folders rather than files watch these. Folders holding baits are
    /// left out.
    pub fn dirs(&self) -> Vec<String> {
        if fs::metadata(&self.root).is_err() {
            return vec![];
        }
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for f in &self.files {
            let d = f.rfind('/').map_or(".", |i| &f[..i]);
            let found = if d == "." {
                vec![self.root.clone()]
            } else {
                glob(&j(&[&glob_escape(&self.root), &from_slash(d)]))
            };
            for p in found {
                if seen.contains(&p) || !fs::metadata(&p).is_ok_and(|m| m.is_dir()) {
                    continue;
                }
                let r = rel(&self.root, &p).unwrap_or_default();
                if self
                    .skip
                    .iter()
                    .any(|sk| r != "." && match_rel(sk, &to_slash(&r), true))
                {
                    continue;
                }
                seen.insert(p.clone());
                out.push(p);
            }
        }
        out.sort();
        out
    }

    /// Prefixes are the longest fixed beginnings of the store's file paths (the
    /// root, and each pattern up to its first wildcard): a path that's one of the
    /// store's files starts with one of them. Watchers that can only match text
    /// cheaply look for these.
    pub fn prefixes(&self) -> Vec<String> {
        let mut out = Vec::new();
        for f in &self.files {
            let parts: Vec<&str> = f.split('/').collect();
            let fixed: Vec<&str> = parts
                .iter()
                .take_while(|p| !p.contains(['*', '?', '[']))
                .copied()
                .collect();
            let mut pre = self.root.clone();
            if !fixed.is_empty() {
                let mut all = vec![self.root.as_str()];
                all.extend(&fixed);
                pre = j(&all);
            }
            if fixed.len() < parts.len() {
                pre.push('\\');
            }
            append_new(&mut out, vec![pre]);
        }
        // One that starts with another adds nothing.
        let mut keep: Vec<String> = out
            .iter()
            .filter(|a| {
                !out.iter()
                    .any(|b| a != &b && a.starts_with(b.as_str()) && b.ends_with('\\'))
            })
            .cloned()
            .collect();
        keep.sort();
        keep
    }
}

/// matchRel matches a pattern of Store.files against a path relative to the
/// store's root, one folder at a time. prefix: the pattern only has to match
/// the start of the path (a folder and everything in it).
pub(crate) fn match_rel(pattern: &str, rel: &str, prefix: bool) -> bool {
    let (ps, rs): (Vec<&str>, Vec<&str>) = (pattern.split('/').collect(), rel.split('/').collect());
    if rs.len() < ps.len() || (!prefix && rs.len() != ps.len()) {
        return false;
    }
    ps.iter().zip(&rs).all(|(p, r)| {
        let (a, b) = if paths::folds_case() {
            (p.to_lowercase(), r.to_lowercase())
        } else {
            (p.to_string(), r.to_string())
        };
        match_pattern(&a, &b) == Some(true)
    })
}

/// globEscape keeps the characters glob gives a meaning to as they are, in a
/// folder name that has them. Windows has no escape character in globs: a "["
/// is matched by "[[]".
fn glob_escape(p: &str) -> String {
    if !p.contains(['*', '?', '[']) {
        return p.to_string();
    }
    let mut out = String::with_capacity(p.len() + 8);
    for c in p.chars() {
        match c {
            '[' => out.push_str("[[]"),
            '*' => out.push_str("[*]"),
            '?' => out.push_str("[?]"),
            c => out.push(c),
        }
    }
    out
}

/// StoreFor says which of stores path belongs to.
pub fn store_for(stores: &[Store], path: &str) -> Option<Store> {
    stores.iter().find(|s| s.matches(path)).cloned()
}
