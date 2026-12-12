//! What's inside an archive a stealer made: stealers zip up what they
//! collected before they upload it, so the list of names in it is the list of
//! what it took (or was about to). Each name is checked against the baits and
//! the real stores: by its contents where the archive says what they are
//! (a zip keeps a checksum of every file), by its name otherwise.
//!
//! Go reads these with `archive/zip`, `archive/tar` and `compress/gzip`. Here:
//! the `zip` crate, read raw (names, sizes and checksums from the central
//! directory, nothing decompressed, as Go's listing does), the `tar` crate and
//! flate2's `MultiGzDecoder` (Go's gzip reader reads concatenated members too).
//! Malformed input gives an error, never a panic.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Read};

use crate::alerts::ArchiveEntry;
use crate::baits::Store;
use crate::gofs;

/// maxEntries is how many names of one archive are listed.
const MAX_ENTRIES: usize = 500;

/// archiveKind says what kind of archive a file is, from its first bytes
/// ("" if none ABA can read; "7z" and "rar" are recognised but not read).
pub(crate) fn archive_kind(p: &str) -> &'static str {
    let Ok(f) = File::open(p) else {
        return "";
    };
    let mut head = Vec::with_capacity(512);
    let _ = f.take(512).read_to_end(&mut head);
    if head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06") {
        "zip"
    } else if head.starts_with(&[0x1f, 0x8b]) {
        "tar.gz"
    } else if head.starts_with(b"7z\xbc\xaf\x27\x1c") {
        "7z"
    } else if head.starts_with(b"Rar!\x1a\x07") {
        "rar"
    } else if head.len() >= 262 && &head[257..262] == b"ustar" {
        "tar"
    } else {
        ""
    }
}

/// known is what an archive's entries (and loose staged files) are checked
/// against: the baits and the real stores' files.
pub(crate) struct Known {
    baits: Vec<KnownFile>,
    reals: Vec<KnownFile>,
    stores: Vec<Store>,
}

struct KnownFile {
    path: String,
    what: String,
    size: i64,
    /// the checksum, once read (None inside: it couldn't be)
    crc: Option<Option<u32>>,
}

impl KnownFile {
    fn new(path: &str, what: &str) -> Option<KnownFile> {
        let md = std::fs::metadata(path).ok()?;
        Some(KnownFile {
            path: path.to_string(),
            what: what.to_string(),
            size: md.len() as i64,
            crc: None,
        })
    }

    /// crcOf reads a file to checksum it, at most once. A real store's file is
    /// read only here, only to compare it with a copy found in what the program
    /// staged, and nothing of it is kept.
    fn crc_of(&mut self) -> Option<u32> {
        *self.crc.get_or_insert_with(|| file_crc(&self.path))
    }
}

// Verdicts on a staged file or archive entry.
pub(crate) const IS_BAIT: &str = "bait";
/// the same bytes as a real store's file now
pub(crate) const IS_REAL: &str = "real";
pub(crate) const LIKE_REAL: &str = "like-real";
pub(crate) const LIKE_BAIT: &str = "like-bait";
pub(crate) const NOT_KNOWN: &str = "";

/// A way to get an entry's checksum, if it can.
pub(crate) type CrcFn<'a> = &'a mut dyn FnMut() -> Option<u32>;

impl Known {
    // shortcut: maps are walked in key order (Go's order is random), so when
    // two baits match, the first by path wins.
    pub(crate) fn new(
        bait_files: &BTreeMap<String, String>,
        stores: &[Store],
        real_files: &BTreeMap<String, String>,
    ) -> Known {
        Known {
            baits: bait_files
                .iter()
                .filter_map(|(p, n)| KnownFile::new(p, n))
                .collect(),
            reals: real_files
                .iter()
                .filter_map(|(p, n)| KnownFile::new(p, n))
                .collect(),
            stores: stores.to_vec(),
        }
    }

    /// classify says what a file named name (of size bytes, whose checksum crc
    /// gives if it can) is: a bait, a copy of a real store's file, or named like
    /// one.
    pub(crate) fn classify(
        &mut self,
        name: &str,
        size: i64,
        mut crc: Option<CrcFn<'_>>,
    ) -> (&'static str, String) {
        if size == 0 {
            // Every empty file has the same (no) contents: matching an empty
            // bait or real file by them says nothing.
            crc = None;
        }
        let mut sum: Option<Option<u32>> = None;
        let mut get_sum = || *sum.get_or_insert_with(|| crc.as_mut().and_then(|f| f()));
        for b in self.baits.iter_mut().filter(|b| b.size == size) {
            if let Some(s) = get_sum()
                && b.crc_of() == Some(s)
            {
                return (IS_BAIT, format!("a bait ({}): fake, nothing lost", b.what));
            }
        }
        for r in self.reals.iter_mut().filter(|r| r.size == size) {
            if let Some(s) = get_sum()
                && r.crc_of() == Some(s)
            {
                return (
                    IS_REAL,
                    format!("{}: the same bytes as your real file {}", r.what, r.path),
                );
            }
        }
        if let Some(b) = self.baits.iter().find(|b| tail_match(name, &b.path)) {
            return (LIKE_BAIT, format!("named like a bait ({})", b.what));
        }
        if let Some(r) = self.reals.iter().find(|r| tail_match(name, &r.path)) {
            return (
                LIKE_REAL,
                format!(
                    "named like {}'s file {} (its contents don't match that file as it is now; it may have changed since)",
                    r.what,
                    gofs::base(&r.path)
                ),
            );
        }
        let entry = slash_base(&name.replace('\\', "/"));
        for s in &self.stores {
            for f in &s.files {
                let g = slash_base(f);
                if !g.contains(['*', '?', '[']) && fold_eq(&entry, &g) {
                    return (LIKE_REAL, format!("named like a file of {}", s.name));
                }
            }
        }
        (NOT_KNOWN, String::new())
    }

    /// listArchive lists what's in the archive at p (of kind), classifying each
    /// entry. More is how many weren't listed. The error, if any, comes with
    /// what was listed before it.
    pub(crate) fn list_archive(
        &mut self,
        p: &str,
        kind: &str,
    ) -> (Vec<ArchiveEntry>, i64, Option<anyhow::Error>) {
        let mut entries = Vec::new();
        let mut more = 0i64;
        let mut add = |k: &mut Known, name: &str, size: i64, crc: CrcFn<'_>| {
            if entries.len() >= MAX_ENTRIES {
                more += 1;
                return;
            }
            let (_, what) = k.classify(name, size, Some(crc));
            entries.push(ArchiveEntry {
                name: name.to_string(),
                size,
                what,
            });
        };
        let err: Option<anyhow::Error> = match kind {
            "zip" => (|| {
                let mut zr = zip::ZipArchive::new(BufReader::new(File::open(p)?))?;
                for i in 0..zr.len() {
                    // Raw: the central directory's name, size and checksum,
                    // nothing decompressed.
                    let f = zr.by_index_raw(i)?;
                    if f.is_dir() {
                        continue;
                    }
                    let c = f.crc32();
                    add(self, f.name(), f.size() as i64, &mut || Some(c));
                }
                Ok(())
            })()
            .err(),
            "tar" | "tar.gz" => (|| {
                let fh = BufReader::new(File::open(p)?);
                let r: Box<dyn Read> = if kind == "tar.gz" {
                    Box::new(flate2::read::MultiGzDecoder::new(fh))
                } else {
                    Box::new(fh)
                };
                let mut tr = tar::Archive::new(r);
                for e in tr.entries()? {
                    let mut e = e?;
                    if e.header().entry_type() != tar::EntryType::Regular {
                        continue;
                    }
                    let name = String::from_utf8_lossy(&e.path_bytes()).into_owned();
                    let size = e.size() as i64;
                    // A tar keeps no checksums: the entry is read (it's next in
                    // the stream anyway) when its size is one worth comparing.
                    let worth = self.size_known(size);
                    add(self, &name, size, &mut || {
                        if !worth {
                            return None;
                        }
                        let mut h = crc32fast::Hasher::new();
                        copy_hash(&mut (&mut e).take(1 << 30), &mut h).ok()?;
                        Some(h.finalize())
                    });
                }
                Ok(())
            })()
            .err(),
            _ => None,
        };
        (entries, more, err)
    }

    fn size_known(&self, n: i64) -> bool {
        self.baits.iter().chain(&self.reals).any(|f| f.size == n)
    }
}

/// tailMatch: name ends with the last two parts of p ("Default/Login Data"),
/// or the last one when that's all name has.
fn tail_match(name: &str, p: &str) -> bool {
    let name = name.replace('\\', "/");
    let n: Vec<&str> = name.trim_matches('/').split('/').collect();
    let q_owned = gofs::to_slash(p);
    let q: Vec<&str> = q_owned.split('/').collect();
    let k = n.len().min(2);
    if q.len() < k || k == 0 {
        return false;
    }
    // Archive names come from any system: compared without case.
    (1..=k).all(|i| fold_eq(n[n.len() - i], q[q.len() - i]))
}

/// Go's `strings.EqualFold`.
// shortcut: full lowercasing, not Unicode simple folding; differs only for
// rare characters (Kelvin sign, final sigma).
fn fold_eq(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

/// Go's `path.Base`.
pub(crate) fn slash_base(p: &str) -> String {
    if p.is_empty() {
        return ".".into();
    }
    let t = p.trim_end_matches('/');
    if t.is_empty() {
        return "/".into();
    }
    t.rsplit('/').next().unwrap_or(t).to_string()
}

fn copy_hash(r: &mut dyn Read, h: &mut crc32fast::Hasher) -> io::Result<()> {
    let mut buf = vec![0u8; 64 << 10];
    loop {
        match r.read(&mut buf) {
            Ok(0) => return Ok(()),
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
}

/// fileCRC checksums a loose file (at most 1 GB of it).
pub(crate) fn file_crc(p: &str) -> Option<u32> {
    let f = File::open(p).ok()?;
    let mut h = crc32fast::Hasher::new();
    copy_hash(&mut f.take(1 << 30), &mut h).ok()?;
    Some(h.finalize())
}
