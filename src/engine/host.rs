//! Go: `host.go`. The host policy: what to do when the genuine browser opens
//! a fake profile it doesn't know (a `classify::Verdict` with `host` set).
//!
//! The browser never opens that folder by itself, so code is running inside
//! it. Which browser it is decides what that means:
//!
//!   - A stealer that wants the cookies a browser guards with its own
//!     encryption starts the genuine browser itself: suspended, with no
//!     window, and runs its code inside it. Such a copy is nobody's browser:
//!     it's frozen, all of it, with whatever started it (case "stop").
//!   - The window you're using was started by you and shows itself. Freezing
//!     it would lose your work, and it's not where a stealer keeps what it
//!     took: ABA cuts the internet of every window of that browser and tells
//!     you (case "keep").
//!   - One that had already exited when ABA looked was no browser you were
//!     using either (case "gone"): there's nothing left to stop.
//!
//! Each signal is gathered and weighed on its own (HostPlan), so that what a
//! real stealer turns out to do can be matched by adjusting one of them.
//!
//! Only Windows tells ABA these facts (`procinfo::browser`); elsewhere the
//! verdict stays what classify made it.

use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};

use super::{Engine, Incident, SharedAlert, WINDOW, eq_fold, lk};
use crate::alerts::{self, Alert, BaitHit};
use crate::baits;
use crate::classify::{self, Classifier, Verdict};
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE, TIER_CRITICAL,
    TIER_INFO,
};
use crate::detect::Access;
use crate::paths;
use crate::procinfo::{self, BrowserInstance};

/// adoptWait is how long ABA gives a browser that went through a fake profile
/// before cutting its internet: it may be taking the folder as a new profile
/// of its own (you added one), and it writes that down a moment later.
pub(super) const ADOPT_WAIT: Duration = Duration::from_millis(1500);

/// takeWait is how long ABA watches the browser you're using, after it went
/// to delete or overwrite a fake profile's files, for it to finish making that
/// folder a profile of its own (you added a profile, and it reached that
/// folder's name). It wipes the folder, makes a real profile in it and writes
/// that down in its list of profiles seconds later (Brave, in the VM: the
/// files deleted within 0.24 s, the folder made anew at 1.3 s, listed at
/// 10.1 s).
pub(super) const TAKE_WAIT: Duration = Duration::from_secs(15);

/// Why procinfo couldn't describe the browser (Go keeps the error itself;
/// only these two outcomes matter).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum FactsErr {
    /// `procinfo::ErrUnsupported`: the system doesn't say.
    Unsupported,
    /// Anything else (`procinfo::ErrGone` above all): it has exited.
    Gone,
}

pub(super) type Facts = Result<BrowserInstance, FactsErr>;

/// hostSeen is what procinfo.Browser said about an opener, gathered once,
/// before anything was frozen.
pub(super) struct HostSeen {
    facts: Facts,
    ct: i64,
    at: Instant,
}

/// hostLock lets one decision about a browser instance run at a time: the
/// events of its other processes join the alert it makes. (`n`, the number
/// of decisions waiting on it, lives next to it in the engine's state.)
#[derive(Default)]
pub(super) struct HostLock {
    held: Mutex<bool>,
    cv: Condvar,
}

/// Ends a decision about a browser instance when dropped (Go's `unlock`).
pub(super) struct HostGuard<'a> {
    e: &'a Engine,
    key: String,
    l: Arc<HostLock>,
}

impl Drop for HostGuard<'_> {
    fn drop(&mut self) {
        *self.l.held.lock().unwrap_or_else(|e| e.into_inner()) = false;
        self.l.cv.notify_one();
        let mut g = self.e.lock();
        if let Some((_, n)) = g.host_locks.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                g.host_locks.remove(&self.key);
            }
        }
    }
}

/// What started the browser, as far as the policy is concerned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum StarterKind {
    /// exited: nothing to judge or freeze
    #[default]
    Gone,
    /// judged fine, or beyond ABA's reach (Windows itself, elevated, ABA)
    Trusted,
    /// suspicious, not stopped on its own (a signed runtime, a signed program in your folders)
    Warn,
    /// it would be stopped itself for reading a bait (unsigned in your folders, a script host)
    Untrusted,
}

/// Whether the instance has a window on your screen.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) enum Vis {
    #[default]
    NotChecked,
    Unknown,
    Yes,
    No,
}

/// hostPlan is the policy's reading of one browser instance.
#[derive(Clone, Debug, Default)]
pub(super) struct HostPlan {
    /// the system doesn't tell: the verdict stays as it was
    pub(super) unsupported: bool,
    /// the opener had exited (case "gone")
    pub(super) gone: bool,
    /// (Go: nil when unsupported or gone; then it's the zero instance here.)
    pub(super) inst: BrowserInstance,
    pub(super) starter: StarterKind,
    /// the starter's own verdict, when it has one
    pub(super) starter_why: String,
    pub(super) visible: Vis,
    /// stop: it isn't the browser you're using (case "stop"); otherwise
    /// it's case "keep".
    pub(super) stop: bool,
    /// freezeStarter: what started it is frozen with it.
    pub(super) freeze_starter: bool,
}

impl HostPlan {
    /// starterName names what started the browser, for the alert.
    pub(super) fn starter_name(&self) -> String {
        if self.starter == StarterKind::Gone {
            return "a program that has since exited".into();
        }
        procinfo::base_name(&self.inst.starter_image)
    }

    /// stopVerdict is the verdict for a browser that isn't the one you're using.
    pub(super) fn stop_verdict(&self, v: &Verdict) -> Verdict {
        let inst = &self.inst;
        let name = alerts::browser_name(&inst.image);
        let mut how = "was started".to_string();
        if inst.created_suspended {
            how += " suspended";
        } else if !inst.hidden.is_empty() {
            how += " hidden";
        }
        how += &format!(" by {}", self.starter_name());
        if inst.created_suspended {
            how += " and never ran as a browser";
        }
        let mut parts = vec![how];
        if self.visible == Vis::No {
            parts.push("has no window on your screen".into());
        }
        let why = format!(
            "{name} {}, then went through a fake profile only a stealer would open: that's a stealer running its own code inside a genuine {name}, to get at the passwords and cookies it protects",
            parts.join(" and ")
        );
        let mut reasons = vec![why];
        if inst.created_suspended {
            reasons.push("created suspended: its first thread never ran, so it never got to be a browser; code was put into it instead".into());
        }
        for h in &inst.hidden {
            reasons.push(format!("started hidden: {h}"));
        }
        if !inst.flags.is_empty() && self.visible != Vis::Yes {
            reasons.push(format!("started with {}", inst.flags.join(", ")));
        }
        if self.starter != StarterKind::Gone && !inst.starter_image.is_empty() {
            let mut s = format!("started by {}", inst.starter_image);
            if !self.starter_why.is_empty() {
                s += &format!(": {}", self.starter_why);
            }
            reasons.push(s);
        }
        let mut froze = format!(
            "ABA froze that {name}, all of it (its main process and everything it started)"
        );
        if self.freeze_starter {
            froze += ", and what started it";
        }
        reasons.push(froze);
        reasons.extend(v.reasons.iter().cloned());
        Verdict {
            tier: TIER_CRITICAL,
            host: true,
            swept: v.swept.clone(),
            reasons,
            ..Default::default()
        }
    }

    /// which names the browser by what gave it away, for an alert's title: "a
    /// Chrome started suspended by ghost.exe", "an Edge with no window on your
    /// screen".
    pub(super) fn which(&self) -> String {
        let inst = &self.inst;
        let name = alerts::browser_name(&inst.image);
        let a = if name
            .chars()
            .next()
            .is_some_and(|c| "aeiou".contains(c.to_ascii_lowercase()))
        {
            "an "
        } else {
            "a "
        };
        if inst.created_suspended {
            return format!("{a}{name} started suspended by {}", self.starter_name());
        }
        if !inst.hidden.is_empty() {
            return format!("{a}{name} started hidden by {}", self.starter_name());
        }
        if self.starter == StarterKind::Untrusted {
            return format!("{a}{name} started by {}", self.starter_name());
        }
        if self.visible == Vis::No {
            return format!("{a}{name} with no window on your screen");
        }
        if let Some(f) = inst.flags.first() {
            let flag = f.split(' ').next().unwrap_or_default();
            return format!("{a}{name} started with {flag}");
        }
        format!("{a}{name} that isn't the one you're using")
    }

    /// keepVerdict is the verdict for the browser you're using: critical, but
    /// it keeps running (its internet is cut instead, as configured).
    pub(super) fn keep_verdict(&self, v: &Verdict) -> Verdict {
        let name = alerts::browser_name(&self.inst.image);
        let why = format!(
            "{name} opened a fake profile that only a stealer would open: something is running inside the {name} you're using (an add-on, or code a stealer put into it)"
        );
        let mut reasons = vec![why];
        match self.visible {
            Vis::Yes => reasons.push("it has a window on your screen, and nothing about how it was started is unusual: it's the browser you're using, so ABA doesn't freeze it (you'd lose your work)".into()),
            Vis::Unknown => reasons.push("ABA couldn't check whether it has a window on your screen, and nothing about how it was started is unusual: it's treated as the browser you're using, so it isn't frozen".into()),
            _ => {}
        }
        if self.starter != StarterKind::Gone && !self.inst.starter_image.is_empty() {
            reasons.push(format!("started by {}", self.inst.starter_image));
        }
        reasons.extend(v.reasons.iter().cloned());
        Verdict {
            tier: TIER_CRITICAL,
            host: true,
            keep_running: true,
            swept: v.swept.clone(),
            reasons,
            ..Default::default()
        }
    }
}

/// goneVerdict is the verdict for a browser that had exited before ABA could
/// look at it.
pub(super) fn gone_verdict(v: &Verdict, image: &str) -> Verdict {
    let name = alerts::browser_name(image);
    let why = format!(
        "{name} opened a fake profile that only a stealer would open, and had already exited before ABA could look at it: the {name} you're using doesn't come and go in a moment, a stealer running its code inside a throwaway copy of it does"
    );
    let mut reasons = vec![why];
    reasons.extend(v.reasons.iter().cloned());
    Verdict {
        tier: TIER_CRITICAL,
        host: true,
        swept: v.swept.clone(),
        reasons,
        ..Default::default()
    }
}

/// oldNews reports whether an access made at time t was made before alert a
/// was (at): word of it came late (the Security log can deliver seconds after
/// the fact), so it's part of what a is about, however a has been answered
/// since. Only what a program does after you undid ABA's response is a new
/// case.
pub(super) fn old_news(t: Option<DateTime<Local>>, at: Option<DateTime<Local>>) -> bool {
    match (t, at) {
        (None, _) => false,
        (Some(t), Some(at)) => t < at,
        // Go: before the zero time; never for a real access.
        (Some(_), None) => false,
    }
}

/// addHit adds a bait hit to an alert (unless it's there already) and
/// returns a copy to save.
pub(super) fn add_hit(a: &mut Alert, hit: BaitHit) -> Option<Alert> {
    if a.baits
        .iter()
        .any(|h| eq_fold(&h.path, &hit.path) && h.access == hit.access)
    {
        return None;
    }
    a.baits.push(hit);
    // the autopsy may be filling the alert in meanwhile (see autopsy)
    Some(a.clone())
}

/// embedded: the bait is a fake profile inside a real browser.
pub(super) fn embedded(bait_id: &str) -> bool {
    baits::by_id(bait_id).is_some_and(|s| s.inside.is_some())
}

/// sameImage reports whether a and b are the same program file.
pub(super) fn same_image(a: &str, b: &str) -> bool {
    !a.is_empty()
        && !b.is_empty()
        && (paths::same(a, b) || eq_fold(&paths::clean_lexical(a), &paths::clean_lexical(b)))
}

fn facts_err(e: &anyhow::Error) -> FactsErr {
    if e.chain().any(|c| c.is::<procinfo::ErrUnsupported>()) {
        FactsErr::Unsupported
    } else {
        FactsErr::Gone
    }
}

impl Engine {
    /// hostFacts returns procinfo.Browser's facts about pid, gathered once
    /// per process (the instant path gathers them before it freezes anything,
    /// and the event-log path then uses those).
    pub(super) fn host_facts(&self, pid: u32, image: &str) -> Facts {
        let ct = self.ops.create_time(pid);
        {
            let g = self.lock();
            if let Some(h) = g.hosts.get(&pid)
                && ct != 0
                && h.ct == ct
                && h.at.elapsed() < WINDOW
            {
                return h.facts.clone();
            }
        }
        let facts = self.ops.browser(pid, image).map_err(|e| facts_err(&e));
        let mut g = self.lock();
        g.hosts.retain(|_, x| x.at.elapsed() <= WINDOW);
        g.hosts.insert(
            pid,
            HostSeen {
                facts: facts.clone(),
                ct,
                at: Instant::now(),
            },
        );
        facts
    }

    /// judgeStarter says what kind of program started the browser (see
    /// StarterKind), and its own verdict in words.
    fn judge_starter(&self, cls: &Classifier, inst: &BrowserInstance) -> (StarterKind, String) {
        let (pid, img) = (inst.starter, inst.starter_image.as_str());
        if inst.starter_gone || pid == 0 {
            return (StarterKind::Gone, String::new());
        }
        let ct = self.ops.create_time(pid);
        if ct == 0 || (inst.starter_create != 0 && ct != inst.starter_create) {
            return (StarterKind::Gone, String::new()); // exited since, or its PID was reused
        }
        if !img.contains(['\\', '/'])
            || !self.touchable(pid, img)
            || !self.ops.user_session(pid)
            || self.ops.elevated(pid)
            || self.ops.is_self(img)
        {
            return (StarterKind::Trusted, String::new());
        }
        let v = cls.r#final(img, pid, &classify::Bait::default(), &self.ops.verify(img));
        let why = v.reasons.first().cloned().unwrap_or_default();
        if v.ignored || v.tier == TIER_INFO {
            return (StarterKind::Trusted, why);
        }
        if v.tier == TIER_CRITICAL {
            return (StarterKind::Untrusted, why);
        }
        (StarterKind::Warn, why)
    }

    /// hostPlanFor reads the browser instance pid belongs to. checkWindows:
    /// ask whether it has a window on your screen (it takes up to a second, so
    /// the instant path doesn't: it decides only what the quick facts settle).
    pub(super) fn host_plan_for(
        &self,
        cls: &Classifier,
        pid: u32,
        image: &str,
        check_windows: bool,
    ) -> HostPlan {
        let inst = match self.host_facts(pid, image) {
            Err(FactsErr::Unsupported) => {
                return HostPlan {
                    unsupported: true,
                    ..Default::default()
                };
            }
            Err(FactsErr::Gone) => {
                return HostPlan {
                    gone: true,
                    ..Default::default()
                };
            }
            Ok(inst) => inst,
        };
        let (starter, starter_why) = self.judge_starter(cls, &inst);
        let mut p = HostPlan {
            starter,
            starter_why,
            visible: Vis::NotChecked,
            ..Default::default()
        };
        let quick = inst.created_suspended
            || !inst.hidden.is_empty()
            || p.starter == StarterKind::Untrusted;
        if !quick && check_windows {
            p.visible = Vis::Unknown;
            let (vis, known) = self.ops.visible_window(&inst.pids);
            if known {
                p.visible = if vis { Vis::Yes } else { Vis::No };
            }
        }
        // Switches that start it with no window count unless it does show one:
        // a browser you run in the background and then opened a window in is
        // still yours.
        let flagged = !inst.flags.is_empty() && (p.visible == Vis::No || p.visible == Vis::Unknown);
        p.stop = quick || p.visible == Vis::No || flagged;
        // Whatever created a browser suspended that then went through a fake
        // profile is the injector, even a signed runtime (python.exe).
        p.freeze_starter = p.stop
            && (p.starter == StarterKind::Untrusted
                || (inst.created_suspended && p.starter == StarterKind::Warn));
        p.inst = inst;
        p
    }

    /// starterFreezable reports whether the starter at pid (running image)
    /// may be frozen with the browser it started (see
    /// HostPlan::freeze_starter): never Windows itself, ABA, an elevated
    /// program or one in another session.
    pub(super) fn starter_freezable(&self, p: &HostPlan, pid: u32, image: &str) -> bool {
        if !p.freeze_starter || pid != p.inst.starter || image.is_empty() {
            return false;
        }
        if !self.touchable(pid, image)
            || !self.ops.user_session(pid)
            || self.ops.elevated(pid)
            || self.ops.is_self(image)
        {
            return false;
        }
        p.starter == StarterKind::Untrusted || p.starter == StarterKind::Warn
    }

    /// lockHost waits for any other decision about the browser instance to
    /// end, and returns the guard that ends this one.
    pub(super) fn lock_host(&self, inst: &BrowserInstance) -> HostGuard<'_> {
        let key = format!("{}-{:x}", inst.main, inst.main_create as u64);
        let l = {
            let mut g = self.lock();
            let e = g
                .host_locks
                .entry(key.clone())
                .or_insert_with(|| (Arc::new(HostLock::default()), 0));
            e.1 += 1;
            e.0.clone()
        };
        let mut held = l.held.lock().unwrap_or_else(|e| e.into_inner());
        while *held {
            held = l.cv.wait(held).unwrap_or_else(|e| e.into_inner());
        }
        *held = true;
        drop(held);
        HostGuard { e: self, key, l }
    }

    /// undone reports whether what ABA did about alert a has all been undone
    /// since (`aba resume`, `aba release`, `aba trust`): then the case is
    /// closed, and what that program does next is a new alert, with a new
    /// response, not a line added to one nobody is looking at any more. An
    /// alert that did nothing that stays in place (alert only) is never undone.
    pub(super) fn undone(&self, a: &SharedAlert) -> bool {
        let (acted, id) = {
            let a = lk(a);
            (
                a.did(&ACTION_FREEZE)
                    || a.did(&ACTION_BLOCK_PROGRAM)
                    || a.did(&ACTION_ISOLATE)
                    || a.did(&ACTION_DISABLE_ADAPTERS),
                a.id.clone(),
            )
        };
        if !acted {
            return false;
        }
        let mut still = false;
        let _ = self.ops.update_state(&mut |st| {
            still = still
                || st.frozen.iter().any(|f| f.alert_id == id)
                || st.blocked.iter().any(|b| b.alert_id == id)
                || st.isolation.as_ref().is_some_and(|i| i.alert_id == id);
            // errReadOnly: a look at the state that has nothing to write.
            Err(anyhow::anyhow!("read only"))
        });
        !still
    }

    /// joinHost adds hit to the alert already made about the browser
    /// instance, if there is one: one alert, and one freeze, per instance. pid
    /// is the process that made this access; it joins the incident too.
    pub(super) fn join_host(&self, inst: &BrowserInstance, pid: u32, hit: &BaitHit) -> bool {
        let (alert, serial) = {
            let g = self.lock();
            let Some(inc) = g.incidents.get(&inst.main) else {
                return false;
            };
            if !lk(&inc.alert).verdict.host
                || inc.last.elapsed() >= WINDOW
                || (inc.create_time != 0 && inc.create_time != inst.main_create)
            {
                return false;
            }
            (inc.alert.clone(), inc.serial)
        };
        let at = lk(&alert).time;
        if !old_news(hit.time, at) && self.undone(&alert) {
            self.close_incident(&alert);
            return false;
        }
        let ct = if pid != inst.main {
            self.ops.create_time(pid)
        } else {
            0
        };
        let cp = {
            let mut g = self.lock();
            let last = Instant::now();
            match g.incidents.get_mut(&inst.main) {
                Some(inc) if inc.serial == serial => inc.last = last,
                _ => return false,
            }
            if pid != inst.main {
                let inc = g.incident(alert.clone(), ct, last, false, false);
                g.incidents.insert(pid, inc);
            }
            add_hit(&mut lk(&alert), hit.clone())
        };
        if let Some(cp) = cp {
            let _ = self.ops.save_alert(&cp);
        }
        true
    }

    /// closeIncident forgets every process's incident that is alert a.
    pub(super) fn close_incident(&self, a: &SharedAlert) {
        self.lock()
            .incidents
            .retain(|_, inc| !Arc::ptr_eq(&inc.alert, a));
    }

    /// stillUnadopted looks again, a moment later, whether the browser has
    /// taken the fake profile as its own after all (you added a profile, and
    /// it reached that folder's name): then it's the genuine app at work on
    /// its own data. A browser that went to delete or overwrite the fake's
    /// files (destructive) is most likely doing just that, so it's given
    /// longer, and its making the folder a real profile on disk counts as soon
    /// as it's seen.
    pub(super) fn still_unadopted(&self, bait_id: &str, destructive: bool) -> bool {
        let (wait, long) = {
            let g = self.lock();
            (g.adopt_wait, g.take_wait)
        };
        if !destructive {
            if !wait.is_zero() {
                std::thread::sleep(wait);
            }
            return self.bait_ref(bait_id).unadopted;
        }
        let deadline = Instant::now() + long;
        loop {
            if self.taken_over(bait_id) {
                return false;
            }
            let now = Instant::now();
            if now >= deadline {
                return true;
            }
            std::thread::sleep(
                Duration::from_millis(300).min(deadline - now + Duration::from_millis(1)),
            );
        }
    }

    /// takenOver: the real browser has made the fake profile's folder a
    /// profile of its own, listed or (so far) only on disk.
    fn taken_over(&self, bait_id: &str) -> bool {
        let Some(s) = baits::by_id(bait_id) else {
            return false;
        };
        let Some(cfg) = self.lock().cfg.clone() else {
            return false;
        };
        s.inside.is_some() && (self.adopted(&s, &cfg.user) || baits::taken_over(&s, &cfg.user))
    }

    /// hostRead reports, before the reader is classified, whether oa is the
    /// genuine browser (its own program, in its own folder, signed by its
    /// maker) opening a fake profile inside it that it doesn't know: what
    /// classify calls a Host verdict. Such a read is settled by the host
    /// policy, about that browser alone, and never counts toward a sweep: not
    /// as the read that completes one, and not as an earlier one that a later
    /// read completes.
    pub(super) fn host_read(&self, oa: &Access, bait_id: &str) -> bool {
        if !embedded(bait_id) {
            return false;
        }
        let mut image = oa.image.clone();
        if let Ok(live) = self.ops.image_path(oa.pid)
            && !live.is_empty()
        {
            image = live;
        }
        let Some(cls) = self.lock().classifier.clone() else {
            return false;
        };
        let r = self.bait_ref(bait_id);
        if !r.unadopted || r.owner_signer.is_empty() || !cls.owner_candidate(&image, &r) {
            return false;
        }
        let sig = self.ops.verify(&image);
        sig.valid
            && sig
                .signer
                .to_lowercase()
                .contains(&r.owner_signer.to_lowercase())
    }

    /// tookVerdict is the verdict for the real browser taking a fake
    /// profile's folder as a profile of its own: nothing wrong, and ABA puts a
    /// new fake profile under another name (see the service's RetireDecoy).
    pub(super) fn took_verdict(&self, image: &str, bait_id: &str) -> Verdict {
        let name = alerts::browser_name(image);
        let folder = match self.lock().cfg.clone() {
            Some(cfg) => baits::profile_folder(&cfg.user, bait_id),
            None => "its folder".to_string(),
        };
        let why = format!(
            "{name} used the name of ABA's fake profile ({folder}) for a profile you added, and made that folder a real profile of its own. ABA puts a new fake profile next to your real ones, under another name: nothing for you to do. (If you didn't just add a profile in {name}, something else made it take that folder.)"
        );
        Verdict {
            tier: TIER_INFO,
            decoy_owner: true,
            host: true,
            reasons: vec![why],
            ..Default::default()
        }
    }

    /// ClaimAll claims the processes the instant path froze for a browser
    /// instance: the event log's reports of what they did join that alert,
    /// instead of freezing them again (suspensions stack).
    pub fn claim_all(&self, pids: &[u32]) {
        for &p in pids {
            self.claim(p);
        }
    }

    /// InstantRoots says what the service is to freeze (each with what it
    /// started) for an opener that `decide_instant_op_why` decided to freeze:
    /// the opener, or for a browser that isn't the one you're using, the whole
    /// instance from its main process, and what started it (instance true:
    /// then claim every process frozen, see `claim_all`).
    pub fn instant_roots(&self, pid: u32) -> (Vec<u32>, bool) {
        match self.lock().roots.remove(&pid) {
            Some(r) => (r, true),
            None => (vec![pid], false),
        }
    }

    pub(super) fn set_roots(&self, pid: u32, roots: Vec<u32>) {
        let mut g = self.lock();
        if g.roots.len() > 256 {
            g.roots.clear();
        }
        g.roots.insert(pid, roots);
    }

    /// HostSuspect returns which of pids (programs paused inside an open of
    /// path) is a genuine browser, created suspended and never run, going
    /// through the fake profile at path: the one thing a stealer running code
    /// inside a browser it started looks like. It's decided while the open is
    /// still paused, so the code never gets a byte of the file. 0 if none, or
    /// more than one.
    pub fn host_suspect(&self, path: &str, pids: &[u32]) -> u32 {
        let (bait_id, cls) = {
            let g = self.lock();
            (
                g.index.get(&paths::key(path)).cloned(),
                g.classifier.clone(),
            )
        };
        let (Some(bait_id), Some(cls)) = (bait_id, cls) else {
            return 0;
        };
        if !embedded(&bait_id) {
            return 0;
        }
        let r = self.bait_ref(&bait_id);
        if !r.unadopted {
            return 0;
        }
        let mut hit = 0;
        let mut n = 0;
        for &pid in pids {
            if pid == self.self_pid || pid <= 4 {
                continue;
            }
            let Ok(image) = self.ops.image_path(pid) else {
                continue;
            };
            if !cls.owner_candidate(&image, &r) {
                continue;
            }
            if self
                .host_facts(pid, &image)
                .is_ok_and(|inst| inst.created_suspended)
            {
                hit = pid;
                n += 1;
            }
        }
        if n != 1 {
            return 0;
        }
        hit
    }

    /// ownApps says which of pids are a genuine browser (its own program, in
    /// its own folder, signed by its maker), and whose data that is (pid ->
    /// the store ID, which is the bait's): see autopsy::Case::own. Not for a
    /// browser a stealer started: what that copy opened, it opened for the
    /// stealer. (Go returns nil for none: an empty map here.)
    pub(super) fn own_apps(&self, cls: &Classifier, pids: &[u32]) -> BTreeMap<u32, String> {
        let mut out = BTreeMap::new();
        let mut images = BTreeMap::new();
        for &p in pids {
            if let Ok(img) = self.ops.image_path(p)
                && !img.is_empty()
            {
                images.insert(p, img);
            }
        }
        for s in baits::CATALOG.iter() {
            if s.inside.is_none() {
                continue;
            }
            let r = self.bait_ref(&s.id);
            for (&p, img) in &images {
                if out.contains_key(&p)
                    || r.owner_signer.is_empty()
                    || !cls.owner_candidate(img, &r)
                {
                    continue;
                }
                let sig = self.ops.verify(img);
                if sig.valid
                    && sig
                        .signer
                        .to_lowercase()
                        .contains(&r.owner_signer.to_lowercase())
                {
                    out.insert(p, s.id.clone());
                }
            }
        }
        out
    }
}

impl super::Inner {
    /// A new incident (Go's `&incident{...}`), with its own identity.
    pub(super) fn incident(
        &mut self,
        alert: SharedAlert,
        create_time: i64,
        last: Instant,
        wrecked: bool,
        quiet: bool,
    ) -> Incident {
        self.serial += 1;
        Incident {
            alert,
            create_time,
            last,
            wrecked,
            quiet,
            serial: self.serial,
        }
    }
}
