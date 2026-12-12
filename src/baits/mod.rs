//! Package baits defines every bait ABA can plant (plain files and fake
//! application data that stealers target), decides which ones fit this PC, and
//! creates, checks, retires and removes them (Go: `internal/baits`).
//!
//! What a bait is and how it's planted, checked and retired is the same on
//! every operating system. Three things aren't, and each is in a *_<os> file:
//! the Catalog (where each app keeps its data and installs to), how a bait
//! file is made to blend in (blend), and the tripwire that has to be put on
//! the file itself, if the OS needs one. This port only has Windows.

mod apply;
mod blend_windows;
mod catalog_windows;
mod content;

mod recent;
mod sqlite;
mod stores;

pub use apply::*;
pub use blend_windows::*;
pub use catalog_windows::*;
pub use content::{Gen, gen_from_persona};
pub use recent::*;
pub use stores::*;

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::sync::Arc;

use serde::Deserialize;
use sha2::{Digest, Sha256};

use crate::config::{BaitConfig, Config, UserInfo};
use crate::gofs::{base, dir, glob, j, read_dir, rel, to_slash};
use crate::{paths, provenance};
use content::*;

#[cfg(test)]
mod baits_test;
#[cfg(test)]
mod blend_test;
#[cfg(test)]
mod embedded_test;
#[cfg(test)]
mod remove_test;
#[cfg(test)]
mod settle_test;
#[cfg(test)]
mod sqlite_test;
#[cfg(test)]
mod stores_test;
#[cfg(test)]
mod syncnote_test;

// Kind of bait.
/// a tempting document in your folders
pub const KIND_FILE: &str = "file";
/// fake data for an app you don't use
pub const KIND_DECOY: &str = "decoy";
/// credentials that phone home when used
pub const KIND_CANARY: &str = "canary";

/// A folder (or file) of the user's, worked out from where they keep things.
pub type PathFn = Arc<dyn Fn(&UserInfo) -> String + Send + Sync>;
/// A list of paths (or globs).
pub type PathsFn = Arc<dyn Fn(&UserInfo) -> Vec<String> + Send + Sync>;
/// A bait's files.
pub type FilesFn = Arc<dyn Fn(&UserInfo) -> Vec<FileSpec> + Send + Sync>;
/// What goes in a bait file.
pub type GenFn = Arc<dyn Fn(&Gen) -> Vec<u8> + Send + Sync>;

/// Spec describes one bait in the catalog.
#[derive(Clone, Default)]
pub struct Spec {
    pub id: String,
    pub name: String,
    pub category: String,
    pub kind: String,
    pub description: String,
    /// preselected when available
    pub default: bool,
    /// shown for opt-in baits
    pub caveat: String,
    /// Root is the app's data folder. If it already exists before install, the
    /// real app is (or was) installed and this decoy is unavailable.
    pub root: Option<PathFn>,
    /// Markers are globs whose existence means the genuine app is installed.
    pub markers: Option<PathsFn>,
    /// genuine executables (lowercase)
    pub owner_exes: Vec<String>,
    /// substring of the genuine app's signer
    pub signer: String,
    /// SharedSDK: the file sits where a vendor SDK's default credential lookup
    /// reads on startup, so many legitimate signed apps touch it. Signed,
    /// non-script readers are logged but not alerted; everything else trips it.
    pub shared_sdk: bool,
    /// RequiresAny: this bait lives inside one of these (e.g. MetaMask inside a fake browser).
    pub requires_any: Vec<String>,
    pub files: Option<FilesFn>,
    /// Inside and Host make this a bait inside a real app (see embedded_profile):
    /// Inside is the app's data folder it's planted in, Host the app's
    /// executable in the places it installs to. It's only available when the
    /// app is there, the opposite of a decoy.
    pub inside: Option<PathFn>,
    pub host: Option<PathsFn>,
    /// Profiles is the file in Inside where the app lists the profiles it
    /// uses: "Local State" for the Chromium family (when empty), "profiles.ini"
    /// for Firefox. It existing shows the app has been used.
    pub profiles: String,
    /// ProfileDir is the folder under Inside that Firefox keeps its profile
    /// folders in: "Profiles" on Windows and macOS, Inside itself on Linux.
    pub profile_dir: String,
    /// Synced (optional) says, in one sentence, that the folder the bait is
    /// planted in is kept in sync with a cloud (on macOS: Desktop and
    /// Documents in iCloud Drive), so the decoy will be uploaded and show up
    /// on the person's other devices. "" when it isn't. Setup asks before
    /// planting such baits (yes by default).
    pub synced: Option<PathFn>,
    /// Adopt: a file that's already at the bait's path becomes the bait, as it
    /// is. Only for a bait you added yourself (`aba bait add <path>`): you
    /// chose that file. A catalog bait never takes over a file (see Settle).
    pub adopt: bool,
    /// Since is the config version that introduced this bait, when it's newer
    /// than the catalog's first version: setup then offers it to installs
    /// configured before it existed.
    pub since: i64,
}

impl fmt::Debug for Spec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Spec")
            .field("id", &self.id)
            .field("name", &self.name)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Spec {
    /// `s.Files(u)`: the bait's files for u (none when the spec has no Files).
    pub fn files_for(&self, u: &UserInfo) -> Vec<FileSpec> {
        self.files.as_ref().map(|f| f(u)).unwrap_or_default()
    }

    fn profiles_file(&self) -> &str {
        if self.profiles.is_empty() {
            "Local State"
        } else {
            &self.profiles
        }
    }
}

/// FileSpec is one file of a bait.
#[derive(Clone)]
pub struct FileSpec {
    pub path: String,
    /// put the read/delete audit rule on it
    pub audit: bool,
    /// human-readable (shown by `bait show`)
    pub text: bool,
    pub generate: GenFn,
    /// Alt is where the file's name came from, when it was picked from a pool:
    /// what Settle needs to give it another name if a file of yours has this
    /// one already.
    pub alt: Option<Alt>,
}

impl fmt::Debug for FileSpec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSpec")
            .field("path", &self.path)
            .field("audit", &self.audit)
            .field("text", &self.text)
            .finish_non_exhaustive()
    }
}

impl FileSpec {
    fn new(
        path: String,
        audit: bool,
        generate: impl Fn(&Gen) -> Vec<u8> + Send + Sync + 'static,
    ) -> FileSpec {
        FileSpec {
            path,
            audit,
            text: false,
            generate: Arc::new(generate),
            alt: None,
        }
    }
    fn text(mut self) -> FileSpec {
        self.text = true;
        self
    }
    fn alt(mut self, alt: Alt) -> FileSpec {
        self.alt = Some(alt);
        self
    }
}

/// Alt is the pool a bait file's name was picked from, and what the pick is
/// kept under in UserInfo.names when it isn't the usual one.
#[derive(Clone, Debug, PartialEq)]
pub struct Alt {
    pub what: String,
    pub pool: Vec<String>,
}

// ---- per-install variation ----
//
// ABA is open source, so a stealer can know this catalog by heart. If every
// install used the same file names, skipping "wallet recovery phrase.txt" by
// name would be a one-line bypass. So each install picks its own names from
// pools of what file grabbers look for (pass, seed, wallet, backup, 2fa…):
// to skip the baits a stealer would have to skip everything it came for.
//
// The choice is derived from u.variant, a random value fixed at install time.
// Installs from before this existed have no Variant and keep their old names.

fn variant_hash(u: &UserInfo, what: &str) -> [u8; 32] {
    Sha256::digest(format!("{}|{what}", u.variant).as_bytes()).into()
}

fn variant_n(u: &UserInfo, what: &str, n: usize) -> usize {
    let h = variant_hash(u, what);
    (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) % n as u32) as usize
}

/// vary picks one of pool for this install (the first one without a Variant).
fn vary(u: &UserInfo, what: &str, pool: &[&str]) -> String {
    if let Some(n) = u.names.get(what).filter(|n| !n.is_empty()) {
        return n.clone(); // the usual pick was a file of yours: see Settle
    }
    if u.variant.is_empty() {
        return pool[0].to_string();
    }
    pool[variant_n(u, what, pool.len())].to_string()
}

/// varyChars is a per-install string of n characters from alphabet (def
/// without a Variant).
fn vary_chars(u: &UserInfo, what: &str, def: &str, n: usize, alphabet: &str) -> String {
    if u.variant.is_empty() {
        return def.to_string();
    }
    let h = variant_hash(u, what);
    let a = alphabet.as_bytes();
    (0..n)
        .map(|i| a[h[i % h.len()].wrapping_add(i as u8) as usize % a.len()] as char)
        .collect()
}

/// varyFile is vary for the name of a bait's file. It also returns what Settle
/// needs to pick another name of the pool.
fn vary_file(u: &UserInfo, what: &str, pool: &[&str]) -> (String, Alt) {
    (
        vary(u, what, pool),
        Alt {
            what: what.into(),
            pool: pool.iter().map(|s| s.to_string()).collect(),
        },
    )
}

fn passwords_name(u: &UserInfo, place: &str) -> (String, Alt) {
    vary_file(
        u,
        &format!("passwords-{place}"),
        &[
            "passwords.txt",
            "my passwords.txt",
            "Passwords.txt",
            "password list.txt",
            "logins and passwords.txt",
            "pass.txt",
            "accounts and passwords.txt",
            "passwords backup.txt",
        ],
    )
}

/// Settle keeps a catalog bait off files that are already there. A
/// Passwords.kdbx of your own is not a bait, and ABA must never take it for
/// one: it would watch your file, alert on your own programs opening it, and
/// put it back if you deleted it.
///
/// Where this install's name for one of s's files is taken, the next free name
/// of its pool is used instead and kept in u.names. ours are the files ABA
/// planted itself (paths::key of each): those aren't in the way. Settle returns
/// the files that still are (no pool to pick from, or every name of it taken):
/// s can't be planted while they're there.
///
/// It's for a bait that isn't planted yet. Baits inside a real app's data are
/// placed by free_profile, and a bait you added yourself is a file you chose.
pub fn settle(s: &Spec, u: &mut UserInfo, ours: &HashSet<String>) -> Vec<String> {
    let mut in_the_way = Vec::new();
    if s.files.is_none() || s.adopt || s.inside.is_some() {
        return in_the_way;
    }
    for f in s.files_for(u) {
        if !taken(&f.path, ours) {
            continue;
        }
        let mut free = String::new();
        if let Some(alt) = &f.alt {
            let (d, mut at) = (dir(&f.path), 0);
            let b = base(&f.path);
            for (i, name) in alt.pool.iter().enumerate() {
                if *name == b {
                    at = i;
                }
            }
            for i in 1..alt.pool.len() {
                let name = &alt.pool[(at + i) % alt.pool.len()];
                if !taken(&j(&[&d, name]), ours) {
                    free = name.clone();
                    break;
                }
            }
        }
        if free.is_empty() {
            in_the_way.push(f.path);
            continue;
        }
        // (Go copies the map here, as u may share it with a config; a Rust
        // UserInfo owns its map.)
        u.names.insert(f.alt.unwrap().what, free);
    }
    in_the_way
}

/// taken reports whether something that isn't ABA's is at path already.
///
/// It only looks at whether something is there, never inside: the file could
/// be a bait (one you added yourself, or one of another install's names), and
/// opening a bait gets the program that does it frozen, together with whatever
/// started it. A file left by the original honeypot script counts as taken too
/// (the bait gets another name and that file is left alone).
fn taken(path: &str, ours: &HashSet<String>) -> bool {
    if ours.contains(&paths::key(path)) {
        return false;
    }
    // Not there: free. Anything else (a folder ABA can't look into) counts as
    // taken: better one bait fewer than a bait on top of something.
    !matches!(std::fs::symlink_metadata(path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
}

/// ldbName is a LevelDB file name the way real ones look: a six-digit sequence
/// number that depends on how long the app has been used.
fn ldb_name(u: &UserInfo, what: &str, def: &str, ext: &str) -> String {
    if u.variant.is_empty() {
        return def.to_string();
    }
    format!("0000{}{ext}", vary_chars(u, what, "", 2, "0123456789"))
}

const METAMASK_ID: &str = "nkbihfbeogaeaoehlefnkodbefgpgknn";

/// decoyBrowsers can host fake extension data, in order of preference.
const DECOY_BROWSERS: &[&str] = &["vivaldi", "yandex", "brave"];

/// ChooseHost picks the decoy browser that will host dependent baits (MetaMask)
/// from the selected IDs. Returns "" if none is selected.
pub fn choose_host(selected: &HashSet<String>) -> String {
    DECOY_BROWSERS
        .iter()
        .find(|b| selected.contains(**b))
        .map(|b| b.to_string())
        .unwrap_or_default()
}

fn chromium_files(user_data: &str, passwords: &str) -> Vec<FileSpec> {
    let passwords = if passwords.is_empty() {
        "Login Data"
    } else {
        passwords
    };
    vec![
        FileSpec::new(j(&[user_data, "Local State"]), true, gen_local_state),
        FileSpec::new(
            j(&[user_data, "Default", passwords]),
            true,
            sqlite::gen_login_data,
        ),
        FileSpec::new(
            j(&[user_data, "Default", "Network", "Cookies"]),
            true,
            sqlite::gen_cookies,
        ),
        FileSpec::new(
            j(&[user_data, "Default", "Web Data"]),
            true,
            sqlite::gen_web_data,
        ),
        FileSpec::new(
            j(&[user_data, "Default", "Preferences"]),
            false,
            gen_preferences,
        ),
    ]
}

// ---- baits inside real browsers ----
//
// A decoy is fake data for an app you don't have. A stealer that knows ABA
// can turn that around: check that the app is really installed before
// touching its data, and no decoy is ever opened. So for the browsers you do
// have, ABA plants a fake extra *profile* inside the real one's data: a
// "Profile 23" folder next to "Default". Stealers take every profile folder
// they find (that's how they get people's work and second accounts), and here
// "is the browser installed?" says yes.
//
// The browser itself only opens the profiles listed in its "Local State"
// file, so it never touches this one. If it ever does (you created profiles
// until it reached that number, and it adopted the folder), ABA retires the
// bait like a decoy whose app got installed.

#[derive(Default, Deserialize)]
struct LocalState {
    #[serde(default)]
    profile: LocalStateProfile,
}

#[derive(Default, Deserialize)]
struct LocalStateProfile {
    #[serde(
        default,
        rename = "info_cache",
        deserialize_with = "crate::gojson::null_default"
    )]
    info_cache: BTreeMap<String, serde_json::Value>,
    #[serde(default, rename = "profiles_created")]
    created: i64,
}

fn read_local_state(user_data: &str) -> Option<LocalState> {
    let b = std::fs::read(j(&[user_data, "Local State"])).ok()?;
    serde_json::from_slice(&b).ok()
}

/// ProfileFolder is the folder name of an embedded profile bait.
pub fn profile_folder(u: &UserInfo, id: &str) -> String {
    if let Some(f) = u.embedded.get(id).filter(|f| !f.is_empty()) {
        return f.clone();
    }
    format!("Profile {}", 21 + variant_n(u, id, 18))
}

/// FreeProfile picks a profile folder name the browser isn't using and won't
/// get to soon: well past the number of profiles it has ever created.
pub fn free_profile(s: &Spec, u: &UserInfo) -> String {
    let ud = s.inside.as_ref().map(|f| f(u)).unwrap_or_default();
    if s.profiles_file() == FIREFOX_INDEX {
        // A Firefox profile folder: eight random letters and digits, then what
        // Firefox names a second default profile.
        let used = firefox_profiles(&ud);
        for _ in 0..60 {
            let name = format!(
                "{}.default-release-1",
                rand_alnum(8, "abcdefghijklmnopqrstuvwxyz0123456789")
            );
            if std::fs::metadata(j(&[&ud, &s.profile_dir, &name])).is_err() && !used.contains(&name)
            {
                return name;
            }
        }
    }
    let ls = read_local_state(&ud).unwrap_or_default();
    let base = (ls.profile.created + 8).max(12);
    for _ in 0..60 {
        let name = format!("Profile {}", base + rint(20));
        if std::fs::metadata(j(&[&ud, &name])).is_ok() {
            continue;
        }
        if !ls.profile.info_cache.contains_key(&name) {
            return name;
        }
    }
    format!("Profile {}", base + 20 + rint(900))
}

/// profileMargin is how close a Chromium browser's count of profiles ever
/// created may come to the fake profile's number before the fake is moved
/// further out (see Crowded). FreeProfile starts it at least 8 past.
const PROFILE_MARGIN: i64 = 4;

/// Crowded reports whether the real browser is about to name a new profile
/// after an embedded bait's folder. A Chromium browser names the profile you
/// add "Profile N", N from the count of profiles it has ever created
/// (profile.profiles_created in Local State, absent until the first one: 1),
/// skipping the names it has registered but not folders that merely exist: it
/// would wipe the fake profile and take its folder. Abandoned profiles count
/// too, so the count only grows. Firefox names profiles at random: never.
pub fn crowded(s: &Spec, u: &UserInfo) -> bool {
    let Some(inside) = &s.inside else {
        return false;
    };
    if s.profiles_file() == FIREFOX_INDEX {
        return false;
    }
    let Some(n) = sscan_profile(&profile_folder(u, &s.id)) else {
        return false;
    };
    let Some(ls) = read_local_state(&inside(u)) else {
        return false;
    };
    ls.profile.created.max(1) + PROFILE_MARGIN >= n
}

/// `fmt.Sscanf(name, "Profile %d", &n)`.
fn sscan_profile(name: &str) -> Option<i64> {
    let rest = name.strip_prefix("Profile ")?.trim_start();
    let end = rest
        .char_indices()
        .find(|&(i, c)| !(c.is_ascii_digit() || (i == 0 && (c == '-' || c == '+'))))
        .map_or(rest.len(), |(i, _)| i);
    rest[..end].parse().ok()
}

/// TakenOver reports whether the real browser has made an embedded bait's
/// folder a profile of its own on disk, whether or not it has written that
/// down in its list of profiles yet (it does so lazily, seconds later): the
/// folder now holds at least two things the fake profile never had (a real
/// profile's settings, caches, sessions…). A stealer only reads the fake; a
/// database it opens may leave a journal beside it, which doesn't count.
pub fn taken_over(s: &Spec, u: &UserInfo) -> bool {
    if s.inside.is_none() {
        return false;
    }
    let files = s.files_for(u);
    let Some(first) = files.first() else {
        return false;
    };
    let d = dir(&first.path);
    let mut ours = HashSet::new();
    for f in &files {
        if let Some(r) = rel(&d, &f.path) {
            ours.insert(to_slash(&r).split('/').next().unwrap_or("").to_lowercase());
        }
    }
    let Some(entries) = read_dir(&d) else {
        return false;
    };
    let foreign = entries
        .iter()
        .map(|(n, _)| n.to_lowercase())
        .filter(|n| {
            !(ours.contains(n)
                || n.ends_with("-journal")
                || n.ends_with("-wal")
                || n.ends_with("-shm"))
        })
        .count();
    foreign >= 2
}

/// Adopted reports whether the real browser has taken an embedded bait's
/// folder as one of its own profiles (it's listed in Local State).
pub fn adopted(s: &Spec, u: &UserInfo) -> bool {
    let Some(inside) = &s.inside else {
        return false;
    };
    if s.profiles_file() == FIREFOX_INDEX {
        return firefox_profiles(&inside(u)).contains(&firefox_folder(u, &s.id));
    }
    match read_local_state(&inside(u)) {
        Some(ls) => ls
            .profile
            .info_cache
            .contains_key(&profile_folder(u, &s.id)),
        None => false,
    }
}

/// ProfilesIndex is the file in which the real browser lists its profiles,
/// the one Adopted and Crowded read for an embedded bait; "" for a bait that
/// isn't embedded. Where that browser isn't installed, ABA may have put a fake
/// one there (a decoy), and then this file is itself a bait.
pub fn profiles_index(s: &Spec, u: &UserInfo) -> String {
    match &s.inside {
        Some(inside) => j(&[&inside(u), s.profiles_file()]),
        None => String::new(),
    }
}

const FIREFOX_INDEX: &str = "profiles.ini";

/// firefoxProfiles lists the profile folders a Firefox data folder's
/// profiles.ini names: the only ones Firefox opens.
fn firefox_profiles(root: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    let Ok(b) = std::fs::read(j(&[root, FIREFOX_INDEX])) else {
        return out;
    };
    for line in String::from_utf8_lossy(&b)
        .replace("\r\n", "\n")
        .split('\n')
    {
        if let Some(v) = line.trim().strip_prefix("Path=") {
            out.insert(base(&crate::gofs::from_slash(v)));
        }
    }
    out
}

/// firefoxFolder is the folder name of an embedded Firefox profile bait.
fn firefox_folder(u: &UserInfo, id: &str) -> String {
    if let Some(f) = u.embedded.get(id).filter(|f| !f.is_empty()) {
        return f.clone();
    }
    format!(
        "{}.default-release-1",
        vary_chars(u, id, "w7d2kq9p", 8, "abcdefghijklmnopqrstuvwxyz0123456789")
    )
}

/// embeddedFirefox is a fake profile inside a real Firefox: a folder next to
/// the real profiles that profiles.ini doesn't list, so Firefox never opens
/// it, and stealers that take every profile folder do. root holds
/// profiles.ini, sub (under root) the profile folders; since is the config
/// version that first offered it (see Spec.since).
fn embedded_firefox(
    id: &str,
    browser: &str,
    signer: &str,
    since: i64,
    root: PathFn,
    sub: &str,
    hosts: PathsFn,
) -> Spec {
    let (fid, froot, fsub) = (id.to_string(), root.clone(), sub.to_string());
    Spec {
        id: id.into(),
        name: format!("extra profile inside your {browser}"),
        category: "Browsers".into(),
        kind: KIND_DECOY.into(),
        default: true,
        since,
        description: format!(
            "A fake profile next to your real ones. Stealers take every profile; {browser} never opens this one."
        ),
        owner_exes: ["firefox", "firefox-bin", "firefox-esr", "firefox.exe"]
            .map(String::from)
            .to_vec(),
        signer: signer.into(),
        inside: Some(root),
        host: Some(hosts),
        profiles: FIREFOX_INDEX.into(),
        profile_dir: sub.into(),
        files: Some(Arc::new(move |u: &UserInfo| {
            let d = j(&[&froot(u), &fsub, &firefox_folder(u, &fid)]);
            vec![
                FileSpec::new(j(&[&d, "logins.json"]), true, gen_firefox_logins),
                FileSpec::new(j(&[&d, "key4.db"]), true, sqlite::gen_key4),
                FileSpec::new(j(&[&d, "cookies.sqlite"]), true, sqlite::gen_moz_cookies),
                FileSpec::new(j(&[&d, "times.json"]), false, |_: &Gen| {
                    format!(
                        r#"{{"created":{},"firstUse":null}}"#,
                        past(400).timestamp_millis()
                    )
                    .into_bytes()
                }),
            ]
        })),
        ..Default::default()
    }
}

fn embedded_profile(
    id: &str,
    browser: &str,
    exe: &str,
    signer: &str,
    user_data: PathFn,
    app_dirs: PathsFn,
) -> Spec {
    let (fid, fud, hexe) = (id.to_string(), user_data.clone(), exe.to_string());
    Spec {
        id: id.into(),
        name: format!("extra profile inside your {browser}"),
        category: "Browsers".into(),
        kind: KIND_DECOY.into(),
        default: true,
        since: 3,
        description: format!(
            "A fake profile next to your real ones. Stealers take every profile; {browser} never opens this one."
        ),
        owner_exes: vec![exe.into()],
        signer: signer.into(),
        inside: Some(user_data),
        host: Some(Arc::new(move |u: &UserInfo| {
            app_dirs(u).iter().map(|d| j(&[d, &hexe])).collect()
        })),
        files: Some(Arc::new(move |u: &UserInfo| {
            let d = j(&[&fud(u), &profile_folder(u, &fid)]);
            vec![
                FileSpec::new(j(&[&d, "Login Data"]), true, sqlite::gen_login_data),
                FileSpec::new(j(&[&d, "Network", "Cookies"]), true, sqlite::gen_cookies),
                FileSpec::new(j(&[&d, "Web Data"]), true, sqlite::gen_web_data),
                FileSpec::new(j(&[&d, "Preferences"]), false, gen_preferences),
            ]
        })),
        ..Default::default()
    }
}

/// ByID finds a spec.
pub fn by_id(id: &str) -> Option<Spec> {
    CATALOG.iter().find(|s| s.id == id).cloned()
}

/// Availability of a bait on this PC.
#[derive(Clone, Debug, Default)]
pub struct Availability {
    pub spec: Spec,
    pub available: bool,
    /// why not
    pub reason: String,
}

/// Plan reports which catalog baits fit this user. already_ours lists bait IDs
/// ABA already created (their Root existing is expected, not a real app).
pub fn plan(u: &UserInfo, already_ours: &HashSet<String>) -> Vec<Availability> {
    let mut out = Vec::new();
    let mut avail: HashSet<String> = HashSet::new();
    for s in CATALOG.iter() {
        let ours = already_ours.contains(&s.id);
        let mut a = Availability {
            spec: s.clone(),
            available: true,
            reason: String::new(),
        };
        if s.markers.is_some() {
            // A marker that isn't the genuine app doesn't take away a bait that's
            // already planted: planting a fake one is how you'd try to get rid of it.
            let (m, genuine) = installed(s, u);
            if !m.is_empty() && (genuine || !ours) {
                (a.available, a.reason) = (false, format!("you have it installed ({m})"));
            }
        }
        if let Some(inside) = &s.inside {
            // Needs the real browser: its program, and data it has actually used.
            let data = std::fs::metadata(j(&[&inside(u), s.profiles_file()]));
            let hosts = s.host.as_ref().map(|h| h(u)).unwrap_or_default();
            if first_existing(&hosts).is_empty() || data.is_err() {
                (a.available, a.reason) = (false, "you don't use it".into());
            }
        }
        if a.available
            && !ours
            && let Some(root) = &s.root
            && std::fs::metadata(root(u)).is_ok()
        {
            (a.available, a.reason) = (
                false,
                "its data folder already exists (you use or used it)".into(),
            );
        }
        if a.available && s.kind == KIND_FILE && !ours {
            for f in s.files_for(u) {
                let d = dir(&f.path);
                if std::fs::metadata(&d).is_err() {
                    (a.available, a.reason) = (false, format!("folder {d} doesn't exist"));
                }
            }
        }
        if a.available && !ours {
            let mut uu = u.clone(); // Settle only changes its own copy
            let inw = settle(s, &mut uu, &HashSet::new());
            if let Some(first) = inw.first() {
                (a.available, a.reason) = (
                    false,
                    format!("you already have a file there with that name ({first})"),
                );
            }
        }
        if a.available
            && !s.requires_any.is_empty()
            && !s.requires_any.iter().any(|r| avail.contains(r))
        {
            (a.available, a.reason) = (
                false,
                format!(
                    "needs one of the fake browsers ({}), and you use all of them",
                    s.requires_any.join(", ")
                ),
            );
        }
        if a.available {
            avail.insert(s.id.clone());
        }
        out.push(a);
    }
    out
}

/// InstalledMarker returns the first marker that exists (the real app may be installed).
pub fn installed_marker(s: &Spec, u: &UserInfo) -> String {
    match &s.markers {
        Some(m) => first_existing(&m(u)),
        None => String::new(),
    }
}

#[cfg(test)]
type GenuineFn = fn(&str, &str) -> bool;

#[cfg(test)]
thread_local! {
    /// Stands in for Genuine in a test (Go: tests assign the Genuine variable).
    pub(crate) static GENUINE_STUB: std::cell::Cell<Option<GenuineFn>> = const { std::cell::Cell::new(None) };
}

/// Genuine reports whether the file at path really is the app's executable:
/// validly signed by its publisher. (Tests stand in for it: GENUINE_STUB.)
pub fn genuine(path: &str, signer: &str) -> bool {
    #[cfg(test)]
    if let Some(f) = GENUINE_STUB.with(|g| g.get()) {
        return f(path, signer);
    }
    let r = provenance::verify(path);
    r.valid && (signer.is_empty() || r.signer.to_lowercase().contains(&signer.to_lowercase()))
}

/// Installed looks for the app a decoy imitates. It returns the marker found
/// and whether it's genuine.
///
/// Most of these apps install into your own profile, where no admin rights are
/// needed, so anything running as you can create "Discord\Update.exe" too.
/// An empty or unsigned file there isn't the app: it's what a stealer would
/// plant to make ABA retire its Discord decoy by itself. Only a file signed by
/// the app's publisher counts, or one in Program Files (which takes admin
/// rights to write to: admin_only).
pub fn installed(s: &Spec, u: &UserInfo) -> (String, bool) {
    let Some(markers) = &s.markers else {
        return (String::new(), false);
    };
    let mut marker = String::new();
    for g in markers(u) {
        let found = if g.contains(['*', '?', '[']) {
            glob(&g)
        } else if std::fs::metadata(&g).is_ok() {
            vec![g]
        } else {
            vec![]
        };
        for m in found {
            if marker.is_empty() {
                marker = m.clone();
            }
            if admin_only(&m) || genuine(&m, &s.signer) {
                return (m, true);
            }
        }
    }
    (marker, false)
}

/// OwnerDirs are the folders the genuine app installs into (where its markers
/// are): the only places "the real app" can be running from.
pub fn owner_dirs(s: &Spec, u: &UserInfo) -> Vec<String> {
    let mut markers = s.markers.as_ref().map(|m| m(u)).unwrap_or_default();
    if let Some(h) = &s.host {
        markers.extend(h(u));
    }
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for m in markers {
        let d = dir(&m);
        if d.contains(['*', '?', '[']) || !seen.insert(d.to_lowercase()) {
            continue;
        }
        out.push(d);
    }
    out
}

fn firefox_profile(u: &UserInfo) -> String {
    format!(
        "{}.default-release",
        vary_chars(
            u,
            "firefox",
            "q8m3kx2v",
            8,
            "abcdefghijklmnopqrstuvwxyz0123456789"
        )
    )
}

fn first_existing(globs: &[String]) -> String {
    for g in globs {
        if g.contains(['*', '?', '[']) {
            if let Some(m) = glob(g).into_iter().next() {
                return m;
            }
            continue;
        }
        if std::fs::metadata(g).is_ok() {
            return g.clone();
        }
    }
    String::new()
}

/// Categories returns category names in catalog order.
pub fn categories() -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in CATALOG.iter() {
        if !out.contains(&s.category) {
            out.push(s.category.clone());
        }
    }
    out
}

/// DependentsOf returns IDs that require id.
pub fn dependents_of(id: &str) -> Vec<String> {
    let mut out: Vec<String> = CATALOG
        .iter()
        .filter(|s| s.requires_any.iter().any(|r| r == id))
        .map(|s| s.id.clone())
        .collect();
    out.sort();
    out
}

/// CustomSpec builds a spec for a user-chosen file (adopted if it exists,
/// otherwise filled with a fake passwords list).
pub fn custom_spec(id: &str, path: &str) -> Spec {
    let p = path.to_string();
    Spec {
        id: id.into(),
        name: format!("{} (custom)", base(path)),
        category: "Custom".into(),
        kind: KIND_FILE.into(),
        adopt: true,
        files: Some(Arc::new(move |_: &UserInfo| {
            vec![FileSpec::new(p.clone(), true, gen_passwords_txt).text()]
        })),
        ..Default::default()
    }
}

/// SpecFor resolves a configured bait (catalog or custom).
pub fn spec_for(b: &BaitConfig) -> Option<Spec> {
    if !b.path.is_empty() {
        return Some(custom_spec(&b.id, &b.path));
    }
    by_id(&b.id)
}

/// SpecByID resolves an ID using the config's custom baits too.
pub fn spec_by_id(cfg: &Config, id: &str) -> Option<Spec> {
    match cfg.baits.iter().find(|b| b.id == id) {
        Some(b) => spec_for(b),
        None => by_id(id),
    }
}

/// Moved reports whether a planted bait's files are no longer where its spec
/// puts them for u (the install was given new bait names).
pub fn moved(bs: &crate::config::BaitState, s: &Spec, u: &UserInfo) -> bool {
    let want = s.files_for(u);
    if want.len() != bs.files.len() {
        return true;
    }
    let have: HashSet<String> = bs.files.iter().map(|f| paths::key(&f.path)).collect();
    want.iter().any(|f| !have.contains(&paths::key(&f.path)))
}

/// SyncNote says whether any of the chosen baits (ids) would be planted in a
/// folder that syncs to a cloud: the sentence that explains it, and which
/// baits those are.
pub fn sync_note(plan: &[Availability], u: &UserInfo, ids: &[String]) -> (String, Vec<String>) {
    let chosen: HashSet<&String> = ids.iter().collect();
    let (mut note, mut synced) = (String::new(), Vec::new());
    for a in plan {
        let Some(sf) = &a.spec.synced else { continue };
        if !a.available || !chosen.contains(&a.spec.id) {
            continue;
        }
        let n = sf(u);
        if !n.is_empty() {
            note = n;
            synced.push(a.spec.id.clone());
        }
    }
    (note, synced)
}
