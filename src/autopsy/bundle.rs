//! The evidence folder: what the autopsy found, a copy of the program, what it
//! staged, and (optionally) a copy of its memory, saved where only
//! administrators can read before `aba kill` ends the program for good.
//!
//! The program's memory and what it staged hold whatever it collected, which
//! may be your own passwords and cookies. They stay in that folder: nothing
//! is ever uploaded, and `aba export-ioc` leaves them out.

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufWriter, Read, Write};

use anyhow::anyhow;

use super::{Case, Hooks, MEM_IMAGE_MAX, SAMPLE_MAX, STAGED_COPY_MAX, Time, evidence_dir};
use crate::alerts::Autopsy;
use crate::gofs;

fn readme(id: &str) -> String {
    format!(
        "ABA evidence for alert {id}
==========================================

This folder was saved by A Better Antivirus while the program it caught was
frozen, before anything could end it. Only administrators can read it.

  autopsy.json     what ABA found: real data it opened, files it staged,
                   addresses it was sending to (also: aba report {id})
  program/         a copy of the program itself (renamed so it can't be run
                   by a double-click). It is MALWARE: don't run it.
  staged/          copies of files it had collected, when there were any.
                   THEY MAY HOLD YOUR OWN PASSWORDS, COOKIES AND KEYS.
  memory/          a copy of the program's memory, when one was taken.
                   IT HOLDS WHATEVER THE PROGRAM HAD COLLECTED, WHICH MAY BE
                   YOUR OWN PASSWORDS, COOKIES AND KEYS. Don't share it with
                   anyone you wouldn't give those to.

To share what's safe to share (the program's fingerprint, where it was
sending, the attacker's wallet), use:  aba export-ioc {id}
That never includes anything from staged/ or memory/.

Delete this folder when you no longer need it.
"
    )
}

/// memImage writes a copy of one process's memory: the bytes, one region
/// after another, and an index of where each came from.
pub(crate) struct MemImage {
    dir: String,
    pid: u32,
    w: Option<BufWriter<File>>,
    index: Option<File>,
    pub(crate) written: i64,
    pub(crate) full: bool,
    err: Option<io::Error>,
}

impl MemImage {
    pub(crate) fn new(dir: &str, pid: u32) -> MemImage {
        MemImage {
            dir: gofs::j(&[dir, "memory"]),
            pid,
            w: None,
            index: None,
            written: 0,
            full: false,
            err: None,
        }
    }

    fn open(&mut self) -> io::Result<()> {
        fs::create_dir_all(&self.dir)?;
        let create = |name: String| {
            OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(true)
                .open(gofs::j(&[&self.dir, &name]))
        };
        let f = create(format!("pid-{}.bin", self.pid))?;
        self.w = Some(BufWriter::with_capacity(1 << 20, f));
        let mut index = create(format!("pid-{}.regions.txt", self.pid))?;
        let _ = writeln!(index, "# address size offset-in-pid-{}.bin", self.pid);
        self.index = Some(index);
        Ok(())
    }

    pub(crate) fn write(&mut self, base: u64, mut b: &[u8]) {
        if self.full || self.err.is_some() {
            return;
        }
        if self.w.is_none()
            && let Err(e) = self.open()
        {
            self.err = Some(e);
            return;
        }
        if self.written + b.len() as i64 > MEM_IMAGE_MAX {
            b = &b[..(MEM_IMAGE_MAX - self.written) as usize];
            self.full = true;
        }
        if let Some(index) = &mut self.index {
            let _ = writeln!(index, "{base:#x} {} {}", b.len(), self.written);
        }
        if let Some(w) = &mut self.w {
            match w.write_all(b) {
                Ok(()) => self.written += b.len() as i64,
                Err(e) => self.err = Some(e),
            }
        }
    }

    pub(crate) fn close(&mut self) -> io::Result<()> {
        if let Some(mut w) = self.w.take()
            && let Err(e) = w.flush()
            && self.err.is_none()
        {
            self.err = Some(e);
        }
        self.index = None;
        match self.err.take() {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

/// saveEvidence writes the evidence folder for c.
pub(crate) fn save_evidence(
    c: &Case,
    h: &Hooks,
    a: &mut Autopsy,
    img: Option<&mut MemImage>,
) -> anyhow::Result<()> {
    let dir = evidence_dir(&h.evidence_dir, &c.alert_id);
    fs::create_dir_all(&dir)?;
    a.evidence = dir.clone();
    let mut errs = Vec::new();
    if let Err(e) = fs::write(gofs::j(&[&dir, "README.txt"]), readme(&c.alert_id)) {
        errs.push(e.to_string());
    }
    if let Some(img) = img {
        if let Err(e) = img.close() {
            errs.push(format!("memory: {e}"));
        } else if img.written > 0 {
            a.memory_image = true;
            if img.full {
                a.notes.push(format!(
                    "The copy of its memory stops at {} MB.",
                    MEM_IMAGE_MAX >> 20
                ));
            }
        }
    }
    if !c.image.is_empty() && !c.test {
        let dst = gofs::j(&[&dir, "program", &format!("{}.sample", gofs::base(&c.image))]);
        if let Err(e) = copy_capped(&c.image, &dst, SAMPLE_MAX) {
            errs.push(format!("program: {e}"));
        }
    }
    let mut copied = 0i64;
    for (i, st) in a.staged.iter_mut().enumerate() {
        if !st.held_open
            && st.archive.is_empty()
            && !st.what.starts_with("your real")
            && !st.what.contains("same bytes")
        {
            continue;
        }
        if copied + st.size > STAGED_COPY_MAX {
            continue;
        }
        let dst = gofs::j(&[&dir, "staged", &format!("{i:02}-{}", gofs::base(&st.path))]);
        if copy_capped(&st.path, &dst, STAGED_COPY_MAX - copied).is_ok() {
            st.saved = dst;
            copied += st.size;
        }
    }
    for gone in prune_evidence(
        &h.evidence_dir,
        &dir,
        EVIDENCE_TOTAL_MAX,
        chrono::Local::now(),
    ) {
        h.logf(format_args!(
            "evidence: removed {gone} to make room for newer evidence"
        ));
    }
    if !errs.is_empty() {
        return Err(anyhow!("{}", errs.join("; ")));
    }
    Ok(())
}

/// evidenceTotalMax is how much disk all the evidence folders together may
/// take. A program caught again and again (a false alarm nobody has answered
/// yet) would otherwise fill the disk, half a gigabyte of memory at a time.
const EVIDENCE_TOTAL_MAX: i64 = 2 << 30;

/// pruneEvidence keeps the evidence folders under root within max bytes in
/// all. The oldest give way first, and only their big parts: the copy of the
/// memory, then the staged files, then the copy of the program. What the
/// autopsy found (autopsy.json) is always kept, and so is all of keep, the
/// folder just written. It returns what it removed.
pub(crate) fn prune_evidence(root: &str, keep: &str, max: i64, now: Time) -> Vec<String> {
    let mut removed = Vec::new();
    let Some(entries) = gofs::read_dir(root) else {
        return removed;
    };
    // A folder is named after its alert, and an alert's ID starts with its
    // date and time: by name is oldest first.
    let mut folders = Vec::new();
    let mut total = 0i64;
    for (name, is_dir) in entries {
        if !is_dir {
            continue;
        }
        let p = gofs::j(&[root, &name]);
        total += dir_size(&p);
        if p != keep {
            folders.push(p);
        }
    }
    folders.sort();
    for part in ["memory", "staged", "program"] {
        for f in &folders {
            if total <= max {
                return removed;
            }
            let sub = gofs::j(&[f, part]);
            let n = dir_size(&sub);
            if n == 0 || fs::remove_dir_all(&sub).is_err() {
                continue;
            }
            total -= n;
            removed.push(sub);
            if let Ok(mut note) = OpenOptions::new()
                .create(true)
                .append(true)
                .open(gofs::j(&[f, "removed.txt"]))
            {
                let _ = writeln!(
                    note,
                    "{}: ABA removed {part}/ from this folder to make room for newer evidence.",
                    now.format("%Y-%m-%d %H:%M")
                );
            }
        }
    }
    removed
}

/// dirSize is how many bytes the files under dir take (0 if there's no dir).
fn dir_size(dir: &str) -> i64 {
    let mut n = 0i64;
    gofs::walk(dir, &mut |_, md| {
        if !md.is_dir() {
            n += md.len() as i64;
        }
    });
    n
}

/// copyCapped copies src to dst (at most max bytes), readable by its owner only.
pub(crate) fn copy_capped(src: &str, dst: &str, max: i64) -> io::Result<()> {
    let input = File::open(src)?;
    fs::create_dir_all(gofs::dir(dst))?;
    let mut out = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(dst)?;
    io::copy(&mut input.take(max.max(0) as u64), &mut out)?;
    out.flush()
}
