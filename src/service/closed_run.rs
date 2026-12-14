//! The service's side of the closed packages of 0.12.3 (activity for now):
//! Go has these as methods of `service.server` (startActivity, saveActivity);
//! here they live apart so the public-source port stays as it was.

use std::sync::{Arc, OnceLock};

use chrono::Local;

use crate::activity::{self, Recorder};
use crate::logx::Logger;

// shortcut: Go hands `(*Recorder).Touch` to the engine (an atomic func
// pointer) so each bait touch is counted; the Rust engine has no such hook
// yet, so only the seeded days and NetShield's blocks reach the log.
static ACTIVITY: OnceLock<Recorder> = OnceLock::new();

/// startActivity opens the activity log, seeding a new one from the last
/// 500 alerts (Go: `(*server).startActivity`).
pub(super) fn start_activity(log: &Arc<Logger>) {
    if ACTIVITY.get().is_some() {
        return;
    }
    let history = || crate::alerts::list(500).unwrap_or_default();
    let l = log.clone();
    let errf: Box<dyn Fn(String) + Send + Sync> = Box::new(move |m| l.printf(format_args!("{m}")));
    let r = activity::open(&activity::file(), Some(&history), Local::now(), Some(errf));
    let _ = ACTIVITY.set(r);
}

/// saveActivity records what NetShield blocked today and writes the log if
/// it changed (Go: `(*server).saveActivity`, each beat after the bookmark).
// shortcut: Go reads NetShield's live counts (`shieldToday`); this reads the
// stats.json saved on the previous beat, so it can lag a minute. Read the live
// stats once netshield_run exposes them.
pub(super) fn save_activity() {
    let Some(r) = ACTIVITY.get() else {
        return;
    };
    if let Some(v) = crate::netshield::load_stats() {
        let n = crate::netshield::blocked_today(&v);
        if n > 0 {
            r.blocked(&v.day, n);
        }
    }
    r.flush();
}
