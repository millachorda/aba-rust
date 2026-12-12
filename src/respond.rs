//! Package respond undoes or finishes responses: release isolation, resume or
//! kill frozen processes, unblock programs. Used by the elevated CLI.
//!
//! Go's `(*Report, error)` is `(Report, anyhow::Result<()>)` here where the
//! report is filled in even when there's an error (the CLI prints both).

use std::time::Duration;

use chrono::Local;

use crate::alerts::{self, Alert};
use crate::autopsy;
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE,
    ACTION_KILL, BlockedProgram, FrozenProcess,
};
use crate::{netguard, procinfo, svcctl};

/// Report lists what was done.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub lines: Vec<String>,
    pub errors: Vec<String>,
}

impl Report {
    fn ok(&mut self, s: String) {
        self.lines.push(s);
    }
    fn bad(&mut self, s: String) {
        self.errors.push(s);
    }
}

/// Release restores the network and resumes/unblocks everything (alert_id ""),
/// or only what belongs to one alert. (Go's error is always nil: none here.)
pub fn release(alert_id: &str) -> Report {
    let mut rep = Report::default();

    // 1. Network first, without the state lock. Getting the user back online
    // must never depend on the service being responsive: if it's busy or
    // stuck holding the lock, isolation would otherwise stay in place.
    let snap = config::load_state().ok(); // lock-free read (writes are atomic renames)
    let ours = alert_id.is_empty()
        || snap
            .as_ref()
            .and_then(|s| s.isolation.as_ref())
            .is_some_and(|i| i.alert_id == alert_id);
    if ours {
        if let Err(e) = netguard::unisolate() {
            rep.bad(format!("remove isolation: {e:#}"));
        } else if snap.as_ref().is_none_or(|s| s.isolation.is_some()) || alert_id.is_empty() {
            rep.ok("network isolation removed".into());
        }
        if let Some(s) = snap.as_ref().filter(|s| !s.disabled_adapters.is_empty()) {
            match netguard::enable_adapters(&s.disabled_adapters) {
                Err(e) => rep.bad(format!("re-enable adapters: {e:#}")),
                Ok(()) => rep.ok(format!(
                    "re-enabled adapters: {}",
                    s.disabled_adapters.join(", ")
                )),
            }
        }
    }

    // 2. Unfreeze and unblock, and record it all, under the lock.
    let res = config::update_state(|st| {
        if ours {
            st.isolation = None;
            st.disabled_adapters.clear();
        }
        st.frozen = resume_where(std::mem::take(&mut st.frozen), alert_id, &mut rep);
        st.blocked = unblock_where(std::mem::take(&mut st.blocked), alert_id, &mut rep);
        Ok(())
    });
    if let Err(e) = res {
        // Still undo what we can without the bookkeeping.
        if let Some(snap) = snap {
            resume_where(snap.frozen, alert_id, &mut rep);
            unblock_where(snap.blocked, alert_id, &mut rep);
        }
        rep.bad(format!(
            "couldn't update ABA's records ({e:#}); the network was restored anyway"
        ));
        return rep;
    }
    released();
    mark_resolved(alert_id, "released");
    rep
}

fn resume_where(
    frozen: Vec<FrozenProcess>,
    alert_id: &str,
    rep: &mut Report,
) -> Vec<FrozenProcess> {
    let mut keep = Vec::new();
    for f in frozen {
        if !alert_id.is_empty() && f.alert_id != alert_id {
            keep.push(f);
            continue;
        }
        if !procinfo::alive(f.pid, f.create_time) {
            continue;
        }
        // (It's also held frozen by the service, see procinfo::hold: that part
        // is let go once it's off the record. See released.)
        match procinfo::resume(f.pid) {
            Err(e) => {
                rep.bad(format!("resume pid {}: {e:#}", f.pid));
                keep.push(f);
            }
            Ok(()) => rep.ok(format!(
                "resumed {} (pid {})",
                procinfo::base_name(&f.image),
                f.pid
            )),
        }
    }
    keep
}

/// released tells the service that frozen processes were just taken off the
/// record, so that it lets go of its holds on them: only then do the ones
/// that were resumed actually run again. (No service, no holds.)
fn released() {
    let _ = svcctl::send(svcctl::Signal::Released);
}

fn unblock_where(
    blocked: Vec<BlockedProgram>,
    alert_id: &str,
    rep: &mut Report,
) -> Vec<BlockedProgram> {
    let mut keep = Vec::new();
    for b in blocked {
        if !alert_id.is_empty() && b.alert_id != alert_id {
            keep.push(b);
            continue;
        }
        match netguard::unblock_program(&b.path) {
            Err(e) => {
                rep.bad(format!("unblock {}: {e:#}", b.path));
                keep.push(b);
            }
            Ok(()) => rep.ok(format!("internet restored for {}", b.path)),
        }
    }
    keep
}

/// Kill terminates the processes frozen for an alert. The program stays
/// blocked. The evidence is saved first (see [`preserve`]).
pub fn kill(alert_id: &str) -> (Report, anyhow::Result<()>) {
    let mut rep = Report::default();
    let a = match alerts::load(alert_id) {
        Ok(a) => a,
        Err(e) => return (rep, Err(e)),
    };
    preserve(&a, &mut rep);
    let res = config::update_state(|st| {
        let mut keep = Vec::new();
        for f in std::mem::take(&mut st.frozen) {
            if f.alert_id != a.id {
                keep.push(f);
                continue;
            }
            if !procinfo::alive(f.pid, f.create_time) {
                continue;
            }
            match procinfo::kill(f.pid) {
                Err(e) => {
                    rep.bad(format!("kill pid {}: {e:#}", f.pid));
                    keep.push(f);
                }
                Ok(()) => rep.ok(format!(
                    "killed {} (pid {})",
                    procinfo::base_name(&f.image),
                    f.pid
                )),
            }
        }
        st.frozen = keep;
        Ok(())
    });
    released();
    if rep.lines.is_empty() && rep.errors.is_empty() {
        rep.ok("nothing frozen for this alert (already exited or released)".into());
    }
    let _ = alerts::update(&a.id, |x| {
        x.add_action(ACTION_KILL, None, "by you");
        x.status = "resolved".into();
        x.note = "killed".into();
    });
    (rep, res)
}

/// Preserve makes sure the evidence about an alert's frozen program is saved
/// before it's ended: what the autopsy found, a copy of the program, what it
/// staged, its memory (see module autopsy). The service saves it a moment
/// after the catch; if it's still at it, this waits for it; if it never did
/// (an alert from an older version, or the service wasn't running), the
/// evidence is saved here, without the flight recorder's part.
pub fn preserve(a: &Alert, rep: &mut Report) {
    let st = config::load_state().ok();
    let alive = st.as_ref().is_some_and(|st| {
        st.frozen
            .iter()
            .any(|f| f.alert_id == a.id && procinfo::alive(f.pid, f.create_time))
    });
    if !alive {
        return;
    }
    let done = |x: &Alert| {
        x.autopsy
            .as_ref()
            .is_some_and(|ap| ap.finished.is_some() && !ap.evidence.is_empty())
    };
    if done(a) {
        return;
    }
    // A missing time is Go's zero time: long ago.
    let recent = a
        .time
        .is_some_and(|t| Local::now().signed_duration_since(t) < chrono::Duration::minutes(3));
    if (recent || a.autopsy.as_ref().is_some_and(|ap| ap.finished.is_none()))
        && let Ok(x) = autopsy::wait(&a.id, Duration::from_secs(90), alerts::load)
        && done(&x)
    {
        rep.ok(format!(
            "evidence saved to {}",
            x.autopsy.as_ref().unwrap().evidence
        ));
        return;
    }
    let cfg = config::load_config().ok();
    let Ok(c) = autopsy::case_from(a, cfg.as_ref(), st.as_ref()) else {
        return;
    };
    let ap = autopsy::run(
        c,
        &autopsy::system_hooks(cfg.as_ref().is_none_or(|c| !c.no_memory_image)),
    );
    let _ = alerts::update(&a.id, |x| match x.autopsy.as_mut() {
        Some(xa) if xa.finished.is_some() => {
            // keep the service's findings
            xa.evidence = ap.evidence.clone();
            xa.memory_image = ap.memory_image;
        }
        _ => x.autopsy = Some(ap.clone()),
    });
    if !ap.evidence.is_empty() {
        rep.ok(format!("evidence saved to {}", ap.evidence));
    }
}

/// Resume declares an alert a false positive: unfreeze and unblock its program.
pub fn resume(alert_id: &str) -> (Report, anyhow::Result<()>) {
    let a = match alerts::load(alert_id) {
        Ok(a) => a,
        Err(e) => return (Report::default(), Err(e)),
    };
    let mut rep = Report::default();
    let res = config::update_state(|st| {
        st.frozen = resume_where(std::mem::take(&mut st.frozen), &a.id, &mut rep);
        st.blocked = unblock_where(std::mem::take(&mut st.blocked), &a.id, &mut rep);
        Ok(())
    });
    released();
    // `aba resume` is "not sure: let it run again, without trusting it", and
    // the popup's "It's mine: unfreeze it (this time only)" runs it too.
    let note = if a.verdict.keep_running {
        format!(
            "you gave {} its internet back (nothing trusted)",
            alerts::browser_name(&a.exe_name())
        )
    } else {
        "let run again by you (nothing trusted)".to_string()
    };
    let _ = alerts::update(&a.id, |x| {
        x.status = "resolved".into();
        x.note = note;
    });
    (rep, res)
}

fn mark_resolved(alert_id: &str, note: &str) {
    let resolve = |id: &str| {
        let _ = alerts::update(id, |a| {
            a.status = "resolved".into();
            a.note = note.into();
        });
    };
    if !alert_id.is_empty() {
        resolve(alert_id);
        return;
    }
    for a in alerts::list(200).unwrap_or_default() {
        if a.status == "open"
            && (a.did(&ACTION_FREEZE)
                || a.did(&ACTION_ISOLATE)
                || a.did(&ACTION_BLOCK_PROGRAM)
                || a.did(&ACTION_DISABLE_ADAPTERS))
        {
            resolve(&a.id);
        }
    }
}

// No Go tests. Everything public here reads the live state and touches WFP,
// processes or the service, so only the filters' keep branch runs here.
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn other_alerts_are_kept_untouched() {
        let mut rep = Report::default();
        let frozen = vec![FrozenProcess {
            pid: 1,
            alert_id: "other".into(),
            ..Default::default()
        }];
        let blocked = vec![BlockedProgram {
            path: r"C:\x.exe".into(),
            alert_id: "other".into(),
            ..Default::default()
        }];
        assert_eq!(resume_where(frozen.clone(), "mine", &mut rep), frozen);
        assert_eq!(unblock_where(blocked.clone(), "mine", &mut rep), blocked);
        assert_eq!(rep, Report::default());
    }
}
