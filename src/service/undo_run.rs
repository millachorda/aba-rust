//! The service's side of ransomware undo (Go: service.(*server).undoLoop,
//! undoMaintain, undoTake, undoWatch, undoOnAlert, undoHealth).

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Local;

use super::{Flag, Server};
use crate::alerts::Alert;
use crate::config::{self, Config, HealthItem, TIER_CRITICAL, TIER_INFO, TIER_WARN};
use crate::logf;
use crate::undo::{self, Undo};

/// Alerts whose catch already took a copy (Go: undoSeen).
static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);

fn cop(n: usize) -> &'static str {
    if n == 1 { "y" } else { "ies" }
}

impl Server {
    /// undo_loop looks after the copies: soon after start, then every 30
    /// minutes; the tripwire (copies vanishing) every minute.
    pub(super) fn undo_loop(self: &Arc<Self>, ctx: &Arc<Flag>) {
        if !undo::system().supported() {
            return;
        }
        {
            let log = self.log.clone();
            *undo::LOG.write().unwrap_or_else(|e| e.into_inner()) =
                Some(Box::new(move |s: &str| logf!(log, "{s}")));
        }
        if ctx.wait(Duration::from_secs(120)) {
            return;
        }
        self.safe("ransomware undo", || self.undo_maintain());
        let mut n = 0u32;
        while !ctx.wait(Duration::from_secs(60)) {
            n += 1;
            if n.is_multiple_of(30) {
                self.safe("ransomware undo", || self.undo_maintain());
            } else {
                self.safe("ransomware undo tripwire", || self.undo_watch());
            }
        }
    }

    fn undo_maintain(self: &Arc<Self>) {
        let Some(cfg) = self.cfg() else { return };
        let u = Undo::real();
        let _l = match u.lock(Duration::from_secs(60)) {
            Ok(l) => l,
            Err(e) => {
                logf!(self.log, "ransomware undo: {e:#}");
                return;
            }
        };
        self.undo_notice_off(&cfg, &u);
        if let Err(e) = u.reconcile() {
            logf!(self.log, "ransomware undo: {e:#}");
        }
        self.undo_watch_locked(&u);
        let now = Local::now();
        match u.prune_now(&cfg, now) {
            Ok(said) => {
                for s in said {
                    let off = if cfg.undo.on { "" } else { " (off)" };
                    logf!(self.log, "ransomware undo{off}: {s}");
                }
            }
            Err(e) => logf!(self.log, "ransomware undo: pruning: {e:#}"),
        }
        if let Err(e) = u.put_limits_back() {
            logf!(self.log, "ransomware undo: {e:#}");
        }
        if cfg.undo.on && u.due_now(&cfg, now) {
            self.undo_take(&u, &cfg, "scheduled");
        } else if let Ok(v) = u.volumes(&cfg) {
            let _ = u.note_disks(&v);
        }
    }

    /// undo_take takes a copy now; hold the lock.
    fn undo_take(&self, u: &Undo, cfg: &Config, why: &str) {
        match u.take(cfg, why) {
            Ok((true, s)) => logf!(self.log, "ransomware undo: took a copy ({why}): {s}"),
            Ok((false, s)) => logf!(self.log, "ransomware undo: no copy ({why}): {s}"),
            Err(e) => logf!(self.log, "ransomware undo: copy failed ({why}): {e:#}"),
        }
    }

    fn undo_watch(self: &Arc<Self>) {
        let u = Undo::real();
        let Ok(_l) = u.lock(Duration::from_secs(5)) else {
            return; // busy: the next minute will do
        };
        self.undo_watch_locked(&u);
    }

    /// undo_watch_locked raises an alert when ABA's copies vanish: Windows
    /// making room is news, anything else is what ransomware does first.
    fn undo_watch_locked(&self, u: &Undo) {
        let (gone, evicted) = match u.vanished() {
            Ok(x) => x,
            Err(e) => {
                logf!(self.log, "ransomware undo: {e:#}");
                return;
            }
        };
        if gone.is_empty() {
            return;
        }
        let n = gone.len();
        let ids: Vec<&str> = gone.iter().map(|c| c.id.as_str()).collect();
        if evicted {
            logf!(
                self.log,
                "ransomware undo: the system removed ABA's cop{} itself (to make room, or a feature update): {}",
                cop(n),
                ids.join(", ")
            );
            // guess: the alert text (0xc9 bytes in Go) wasn't recovered word for word.
            self.eng.system_alert(
                "tamper",
                TIER_INFO,
                &format!("Windows removed {n} of ABA's restore copies"),
                "Windows deleted them itself, to make room on the disk or during a feature update. ABA takes new ones on its schedule.",
                vec![],
            );
        } else {
            logf!(
                self.log,
                "ransomware undo: ABA's cop{} vanished without ABA: {}",
                cop(n),
                ids.join(", ")
            );
            self.eng.system_alert(
                "tamper",
                TIER_CRITICAL,
                "Something deleted ABA's restore copies",
                &format!(
                    "{n} of ABA's restore copies of your disk were deleted, and not by ABA or by Windows making room. Ransomware deletes them first, with administrator rights, just before it encrypts. If you didn't do this (System Protection, Disk Cleanup, vssadmin), check this computer now."
                ),
                vec![],
            );
        }
    }

    /// undo_notice_off raises an alert once when ransomware undo goes off.
    fn undo_notice_off(&self, cfg: &Config, u: &Undo) {
        let Ok(st) = u.store.load() else { return };
        if cfg.undo.on == st.was_on {
            return;
        }
        let on = cfg.undo.on;
        let _ = u.store.update(&mut |s| {
            s.was_on = on;
            Ok(())
        });
        if on {
            return;
        }
        let n = st.copies.len();
        let keep = undo::policy::keep_days(&cfg.undo);
        let left = if n == 1 {
            format!(
                "Its copy stays until it's {keep} days old, so files can still be put back meanwhile"
            )
        } else {
            format!("Its {n} copies stay until they're {keep} days old")
        };
        logf!(
            self.log,
            "ransomware undo: turned off; {n} copies left to age out"
        );
        self.eng.system_alert(
            "tamper",
            TIER_WARN,
            "Ransomware undo was turned off",
            &format!(
                "ABA takes no new copies of your disk. {left}. If you didn't turn it off, something else did: turn it back on in Settings › Undo, and check this computer."
            ),
            vec![],
        );
    }

    /// undo_on_alert holds the copies from before a critical catch and, for
    /// a program that wrote or deleted, takes one more copy right away.
    // Not wired yet: the alert path calls it once the engine reports catches.
    #[allow(dead_code)]
    pub(super) fn undo_on_alert(self: &Arc<Self>, a: &Alert) {
        if a.tier != TIER_CRITICAL || a.kind == "tamper" {
            return;
        }
        let Some(cfg) = self.cfg() else { return };
        let u = Undo::real();
        if !u.sys.supported() {
            return;
        }
        if let Ok(_l) = u.lock(Duration::from_secs(30)) {
            match u.hold_copies(a, Local::now()) {
                Ok(()) => logf!(
                    self.log,
                    "ransomware undo: holding ABA's copies from before {} for alert {}",
                    a.exe_name(),
                    a.id
                ),
                Err(e) => logf!(self.log, "ransomware undo: {e:#}"),
            }
        }
        // guess: the kinds that change files; Go excludes mine, clipboard,
        // elevate, defender and password catches.
        if !cfg.undo.on || !matches!(a.kind.as_str(), "write" | "delete") {
            return;
        }
        {
            let mut g = SEEN.lock().unwrap_or_else(|e| e.into_inner());
            if !g.get_or_insert_with(HashSet::new).insert(a.id.clone()) {
                return;
            }
        }
        let id = a.id.clone();
        self.go("ransomware undo (catch)", move |s| {
            let u = Undo::real();
            let Ok(_l) = u.lock(Duration::from_secs(120)) else {
                return;
            };
            let st = u.store.load().unwrap_or_default();
            // guess: at most one catch copy an hour.
            if st
                .last_catch_copy
                .is_some_and(|t| Local::now() - t < chrono::Duration::hours(1))
            {
                return;
            }
            let _ = u.store.update(&mut |s| {
                s.last_catch_copy = Some(Local::now());
                Ok(())
            });
            if let Some(cfg) = s.cfg() {
                s.undo_take(&u, &cfg, &format!("after catch {id}"));
            }
        });
    }

    /// undo_health is the health line for ransomware undo.
    // Not wired yet: health.rs adds it to the list.
    #[allow(dead_code)]
    pub(super) fn undo_health(&self, cfg: &Config) -> Option<HealthItem> {
        if !cfg.undo.on {
            return None;
        }
        let st = config::load_state().ok()?.undo.unwrap_or_default();
        let s = undo::status_from(undo::system(), cfg, &st, Local::now());
        let detail = match s.newest {
            Some(t) => format!(
                "on, {} cop{}, the newest from {}",
                s.copies,
                cop(s.copies as usize),
                t.format("%H:%M")
            ),
            None => "on; the first copy is being taken".into(),
        };
        Some(HealthItem {
            name: "Ransomware undo".into(),
            ok: s.warn.is_empty() && s.problem.is_empty(),
            detail,
        })
    }
}
