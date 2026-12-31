//! The service's side of the closed packages of 0.12.3 (activity, weekly,
//! watchdog): Go has these as methods of `service.server`;
//! here they live apart so the public-source port stays as it was.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::thread;

use chrono::{DateTime, Local};

use crate::activity::{self, Recorder};
use crate::logx::Logger;
use crate::{alerts, config, logf, notify, platform, watchdog, weekly};

use super::{Server, lk};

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

/// touched counts a bait touch (Go: the engine calls `(*Recorder).Touch`).
pub(super) fn touched(t: DateTime<Local>, quiet: bool) {
    if let Some(r) = ACTIVITY.get() {
        r.touch(t, quiet);
    }
}

/// A summary is on its way.
static SENDING: AtomicBool = AtomicBool::new(false);

impl Server {
    /// weeklyCheck sends the weekly summary to the phone when it's due.
    pub(super) fn weekly_check(self: &Arc<Self>) {
        let (cfg, sec, dial) = {
            let g = lk(&self.mu);
            (g.cfg.clone(), g.secrets.clone(), g.dial.clone())
        };
        let (Some(cfg), Some(sec)) = (cfg, sec) else {
            return;
        };
        if !cfg.weekly_summary || !sec.phone.enabled() || SENDING.load(Ordering::SeqCst) {
            return;
        }
        let now = Local::now();
        let Ok(st) = config::load_state() else {
            return;
        };
        if !weekly::due(now, cfg.weekly_since, &st.weekly) {
            return;
        }
        let list = alerts::list(500).unwrap_or_default();
        let days = ACTIVITY
            .get()
            .map(|r| r.snapshot().last(7, now))
            .unwrap_or_default();
        let mut sum = weekly::this(now, &st, &list, cfg.net_shield.on, &days, |a| {
            !crate::appapi::views_rows::answers(a, &st).is_empty()
        });
        sum.name = notify::machine_name();
        let (title, body) = weekly::message(&sum, platform::PC);
        // On record before it's sent: if it can't be, the summary would go
        // out again at every check.
        if let Err(e) = config::update_state(|st| {
            st.weekly = weekly::tried(std::mem::take(&mut st.weekly), now, false);
            Ok(())
        }) {
            logf!(self.log, "weekly summary: {e:#}");
            return;
        }
        SENDING.store(true, Ordering::SeqCst);
        let s = self.clone();
        thread::spawn(move || {
            let m = notify::Message {
                title,
                body,
                priority: 2,
            };
            match super::send_phone(sec.phone, dial, m) {
                Ok(()) => {
                    let _ = config::update_state(|st| {
                        st.weekly.sent = Some(Local::now());
                        Ok(())
                    });
                    logf!(s.log, "weekly summary sent");
                }
                Err(e) => logf!(s.log, "weekly summary: {e:#} (tried again in an hour)"),
            }
            SENDING.store(false, Ordering::SeqCst);
        });
    }

    /// Keeps the scheduled task that warns when ABA isn't running in place.
    pub(super) fn ensure_watchdog(&self) {
        match watchdog::ensure() {
            Err(e) => logf!(self.log, "the \"ABA isn't running\" warning: {e:#}"),
            Ok(true) => logf!(self.log, "the \"ABA isn't running\" warning is in place"),
            Ok(false) => {}
        }
    }
}
