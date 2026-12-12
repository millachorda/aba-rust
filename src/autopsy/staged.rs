//! Files that appeared while the program ran, where stealers stage what they
//! collect: a folder in Temp, an archive in the program's own folder. A file
//! that appeared there isn't proof the program made it (anything else
//! running could have); one it holds open is.

use std::collections::{BTreeMap, HashSet};
use std::fs;

use chrono::{DateTime, Local};

use super::archive::file_crc;
use super::{Case, Dir, Time};
use crate::alerts::{ArchiveEntry, Staged, Unpacked};
use crate::{gofs, paths};

// Limits on the search.
/// entries looked at in all
const MAX_VISIT: usize = 30000;
/// a folder with more is looked at only that far
const MAX_PER_DIR: usize = 3000;
const MAX_STAGED: usize = 200;
const MAX_STAGED_B: u64 = 4 << 30;

struct Walk<'a> {
    since: Time,
    skip: &'a HashSet<String>,
    evidence: &'a str,
    own: Option<&'a dyn Fn(&str) -> bool>,
    data_dir: String,
    visited: usize,
    done: HashSet<String>,
    out: Vec<Staged>,
    mine: BTreeMap<String, Unpacked>,
}

impl Walk<'_> {
    fn walk(&mut self, dir: &str, depth: i64) {
        let k = paths::key(dir);
        if self.visited >= MAX_VISIT || self.done.contains(&k) {
            return;
        }
        self.done.insert(k);
        if !self.evidence.is_empty()
            && (paths::same(dir, self.evidence) || paths::under(dir, self.evidence))
        {
            return;
        }
        if paths::same(dir, &self.data_dir) || paths::under(dir, &self.data_dir) {
            return;
        }
        let Ok(rd) = fs::read_dir(dir) else {
            return;
        };
        // In the order the folder gives them, like Go's File.ReadDir(n).
        let entries: Vec<fs::DirEntry> = rd.take(MAX_PER_DIR).flatten().collect();
        for e in entries {
            self.visited += 1;
            if self.visited >= MAX_VISIT {
                return;
            }
            let p = gofs::j(&[dir, &e.file_name().to_string_lossy()]);
            let Ok(ft) = e.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                if depth > 0 {
                    self.walk(&p, depth - 1);
                }
                continue;
            }
            if !ft.is_file() || self.skip.contains(&p) {
                continue;
            }
            let Ok(md) = e.metadata() else {
                continue;
            };
            if md.len() > MAX_STAGED_B {
                continue;
            }
            let at = appeared(&md);
            if at.is_some_and(|at| at < self.since) {
                continue;
            }
            if self.own.is_some_and(|own| own(&p)) {
                let u = self
                    .mine
                    .entry(dir.to_string())
                    .or_insert_with(|| Unpacked {
                        dir: dir.to_string(),
                        ..Default::default()
                    });
                u.files += 1;
                u.size += md.len() as i64;
                continue;
            }
            if self.out.len() < MAX_STAGED {
                self.out.push(Staged {
                    path: p,
                    size: md.len() as i64,
                    appeared: at,
                    ..Default::default()
                });
            }
        }
    }
}

/// findStaged lists regular files under dirs that appeared at or after
/// since, skipping skip (the baits) and ABA's own evidence folder. where is
/// the list of folders actually looked through. Files own says are the
/// program's own (its unpacked code, see `own_code`) aren't listed, only counted
/// by folder in mine, so a program that unpacks thousands of files can't push
/// what it collected off the list.
pub(crate) fn find_staged(
    dirs: &[Dir],
    since: Time,
    skip: &HashSet<String>,
    evidence: &str,
    own: Option<&dyn Fn(&str) -> bool>,
) -> (Vec<Staged>, Vec<String>, BTreeMap<String, Unpacked>) {
    let mut w = Walk {
        since,
        skip,
        evidence,
        own,
        data_dir: paths::data_dir(),
        visited: 0,
        done: HashSet::new(),
        out: Vec::new(),
        mine: BTreeMap::new(),
    };
    let mut r#where = Vec::new();
    for d in dirs {
        if d.path.is_empty() || fs::metadata(&d.path).is_err() {
            continue;
        }
        if !w.done.contains(&paths::key(&d.path)) {
            r#where.push(d.path.clone());
        }
        w.walk(&d.path, d.depth);
    }
    sort_staged(&mut w.out);
    (w.out, r#where, w.mine)
}

/// sortStaged puts what the program holds open first, then newest first.
pub(crate) fn sort_staged(s: &mut [Staged]) {
    s.sort_by(|a, b| {
        b.held_open
            .cmp(&a.held_open)
            .then(b.appeared.cmp(&a.appeared))
    });
}

/// codeExts are the kinds of file a program runs code from: what a
/// self-unpacking program (PyInstaller, Electron, a .NET single file…)
/// unpacks next to the libraries it loads.
const CODE_EXTS: &[&str] = &[
    ".dll",
    ".pyd",
    ".pyc",
    ".exe",
    ".so",
    ".dylib",
    ".node",
    ".jar",
    ".manifest",
    ".mui",
];

/// ownCode says whether p is the program's own code: a file it runs code from
/// (code, its loaded program and libraries), or a program file (by its kind)
/// in a folder it runs code from (dirs). Never a file of data: what it
/// collected is listed even when it put it beside its own libraries.
pub(crate) fn own_code(p: &str, code: &HashSet<String>, dirs: &HashSet<String>) -> bool {
    code.contains(&paths::key(p))
        || (dirs.contains(&paths::key(&gofs::dir(p)))
            && CODE_EXTS.contains(&gofs::ext(p).to_lowercase().as_str()))
}

/// homeDirs are the staging places every system has: the downloads,
/// desktop and documents (stealers drop what they collect beside
/// themselves), and the top of the home and app data folders (where they
/// make a folder of their own).
pub(crate) fn home_dirs(c: &Case) -> Vec<Dir> {
    let u = &c.user;
    [
        &u.downloads,
        &u.desktop,
        &u.documents,
        &u.profile,
        &u.local_app_data,
        &u.roaming_app_data,
    ]
    .into_iter()
    .filter(|d| !d.is_empty() && !d.to_lowercase().contains("onedrive"))
    .map(|d| Dir {
        path: d.clone(),
        depth: 1,
    })
    .collect()
}

/// allCode: every entry of an archive is a program file (and none is a bait
/// or a copy of a real file).
pub(crate) fn all_code(entries: &[ArchiveEntry]) -> bool {
    !entries.is_empty()
        && entries.iter().all(|e| {
            e.what.is_empty()
                && CODE_EXTS.contains(
                    &slash_ext(&e.name.replace('\\', "/"))
                        .to_lowercase()
                        .as_str(),
                )
        })
}

/// Go's `path.Ext`.
fn slash_ext(p: &str) -> &str {
    for (i, c) in p.char_indices().rev() {
        if c == '/' {
            break;
        }
        if c == '.' {
            return &p[i..];
        }
    }
    ""
}

/// addMine counts a staged file as the program's own code, by folder.
pub(crate) fn add_mine(mine: &mut BTreeMap<String, Unpacked>, st: &Staged) {
    let dir = gofs::dir(&st.path);
    let u = mine.entry(dir.clone()).or_insert_with(|| Unpacked {
        dir,
        ..Default::default()
    });
    u.files += 1;
    u.size += st.size;
}

/// unpackedList is mine in order of folder.
pub(crate) fn unpacked_list(mine: BTreeMap<String, Unpacked>) -> Vec<Unpacked> {
    mine.into_values().collect()
}

/// selfCopy recognises a copy of the program's own file (by size, then
/// checksum), e.g. one it put in a startup folder.
pub(crate) struct SelfCopy {
    path: String,
    size: i64,
    /// its checksum, once read (None inside: it couldn't be)
    crc: Option<Option<u32>>,
}

impl SelfCopy {
    pub(crate) fn new(image: &str) -> SelfCopy {
        let size = if image.is_empty() {
            -1
        } else {
            fs::metadata(image).map_or(-1, |m| m.len() as i64)
        };
        SelfCopy {
            path: image.to_string(),
            size,
            crc: None,
        }
    }

    pub(crate) fn is(&mut self, p: &str, size: i64) -> bool {
        if self.size <= 0 || size != self.size || paths::same(p, &self.path) {
            return false;
        }
        let Some(mine) = *self.crc.get_or_insert_with(|| file_crc(&self.path)) else {
            return false;
        };
        file_crc(p) == Some(mine)
    }
}

/// appeared is when a file came to be where it is. A copy keeps the time its
/// original was last written, so that one won't do: Windows gives every new
/// file its own creation time.
fn appeared(md: &fs::Metadata) -> Option<DateTime<Local>> {
    let m = md.modified().ok().map(DateTime::<Local>::from);
    match md.created().ok().map(DateTime::<Local>::from) {
        Some(c) if m.is_none_or(|m| m <= c) => Some(c),
        _ => m,
    }
}

/// DefaultStagingDirs are where stealers on Windows stage what they collect.
pub fn default_staging_dirs(c: &Case) -> Vec<Dir> {
    let mut out = vec![
        Dir {
            path: gofs::j(&[&c.user.local_app_data, "Temp"]),
            depth: 3,
        },
        Dir {
            path: r"C:\Windows\Temp".into(),
            depth: 2,
        },
        Dir {
            path: r"C:\Users\Public".into(),
            depth: 2,
        },
        Dir {
            path: r"C:\ProgramData".into(),
            depth: 1,
        },
    ];
    out.extend(home_dirs(c));
    out
}

/// StartupDirs are the folders whose programs Windows starts at every sign-in.
pub fn startup_dirs(c: &Case) -> Vec<String> {
    let mut out = Vec::new();
    if !c.user.roaming_app_data.is_empty() {
        out.push(gofs::j(&[
            &c.user.roaming_app_data,
            "Microsoft",
            "Windows",
            "Start Menu",
            "Programs",
            "Startup",
        ]));
    }
    out.push(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup".into());
    out
}
