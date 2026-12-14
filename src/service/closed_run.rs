//! The service's side of the closed packages of 0.12.3 (activity for now):
//! Go has these as methods of `service.server` (startActivity, saveActivity);
//! here they live apart so the public-source port stays as it was.

use std::sync::{Arc, OnceLock};

use chrono::Local;

use crate::activity::{self, Recorder};
use crate::logx::Logger;

// shortcut: Go hands `(*Recorder).Touch` to the engine (an atomic func
// pointer) so each bait touch is counted; the Rust engine has no such hook
// yet, so only the days seeded from the alerts reach the log.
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

/// saveActivity writes the log if it changed (Go: `(*server).saveActivity`,
/// on the health tick and at stop).
// shortcut: Go first records NetShield's blocked count for today
// (`shieldToday` -> `Recorder.Blocked`); NetShield isn't ported here yet.
pub(super) fn save_activity() {
    if let Some(r) = ACTIVITY.get() {
        r.flush();
    }
}
