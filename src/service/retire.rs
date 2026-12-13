//! Decoys whose real app turned up (Go: retire.go).

use std::collections::HashMap;

use super::{Server, lk};
use crate::config::Config;
use crate::{baits, procinfo};

/// spec_of is the spec of bait id under cfg (which may be None).
pub(super) fn spec_of(cfg: Option<&Config>, id: &str) -> Option<baits::Spec> {
    match cfg {
        None => baits::by_id(id),
        Some(cfg) => baits::spec_by_id(cfg, id),
    }
}

/// app_running reports whether a program named like spec's genuine app is
/// running. It's only ever a reason to wait before retiring the decoy (the
/// real app may have its files open), never one to trust anything, so the
/// name is enough.
pub(super) fn app_running(spec: &baits::Spec) -> bool {
    if spec.owner_exes.is_empty() {
        return false;
    }
    procinfo::snapshot().is_ok_and(|snap| any_named(&snap, &spec.owner_exes))
}

/// any_named reports whether a process in snap runs a program called one of
/// names (lowercase file names).
pub(super) fn any_named(snap: &HashMap<u32, procinfo::Entry>, names: &[String]) -> bool {
    snap.values().any(|p| {
        let exe = procinfo::base_name(&p.exe).to_lowercase();
        names.contains(&exe)
    })
}

impl Server {
    /// retiring_for reports whether path belongs to a decoy waiting to be
    /// retired once its real app has closed (see retire_decoy), and every
    /// one of pids is that app (by program name: they hold the file, nothing
    /// is let through).
    pub(super) fn retiring_for(&self, path: &str, pids: &[u32]) -> bool {
        let Some(id) = self.eng.is_bait(path) else {
            return false;
        };
        let (waiting, cfg) = {
            let g = lk(&self.mu);
            (g.retire_later.contains_key(&id), g.cfg.clone())
        };
        let Some(spec) = spec_of(cfg.as_deref(), &id) else {
            return false;
        };
        if !waiting || pids.is_empty() {
            return false;
        }
        pids.iter().all(|&pid| {
            procinfo::image_path(pid).is_ok_and(|img| {
                let snap = HashMap::from([(
                    pid,
                    procinfo::Entry {
                        pid,
                        exe: img,
                        ..Default::default()
                    },
                )]);
                any_named(&snap, &spec.owner_exes)
            })
        })
    }
}
