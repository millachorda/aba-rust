//! Package engine turns bait access events into verdicts, responses and
//! alerts (Go: `internal/engine`).
//!
//! Order of operations for a new reader (speed matters: many stealers collect
//! everything first and upload once at the end):
//!
//!  1. instant verdict from path/name alone, assuming the binary is unsigned
//!  2. freeze immediately if that verdict's response includes freezing
//!  3. verify the signature, compute the final verdict
//!  4. unfreeze if the final verdict doesn't warrant it (e.g. a signed app)
//!  5. collect forensics while the process is frozen
//!  6. block / kill / isolate as configured, then alert
//!
//! The engine is the same on every operating system. It hears about bait
//! accesses from the OS's watchers (see module `detect` for the two ways they
//! report) and acts through `Ops`, which the service fills in with that OS's
//! way of freezing, blocking and notifying.
//!
//! Go shares one `*alerts.Alert` between the incidents, the autopsy and the
//! code that saves it, all under the engine's mutex: here that is a
//! `SharedAlert` (`Arc<Mutex<Alert>>`), always locked after the engine's own
//! state, never the other way round.

mod host;
#[cfg(feature = "preview")]
mod preview;
mod probe;
mod words;

#[cfg(test)]
mod bypass_test;
#[cfg(test)]
mod clipper_test;
#[cfg(test)]
mod embedded_test;
#[cfg(test)]
mod engine_test;
#[cfg(test)]
mod held_test;
#[cfg(test)]
mod host_test;
#[cfg(test)]
mod miner_test;
#[cfg(test)]
mod origin_test;
#[cfg(test)]
mod probe_test;
#[cfg(test)]
mod quiet_test;

#[cfg(feature = "preview")]
pub use preview::mine_verdict_for_preview;

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fmt::{self, Display};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use crate::alerts::{self, Alert, BaitHit};
use crate::autopsy;
use crate::baits;
use crate::classify::{self, Classifier, Verdict};
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE,
    ACTION_KILL, ACTION_LEFT_RUNNING, Action, Config, TIER_CRITICAL, TIER_INFO, TIER_WARN, Tier,
};
use crate::detect::{self, Access, Op};
use crate::provenance::Provenance;
use crate::{gofs, origin, paths, platform, procinfo};

use host::{
    ADOPT_WAIT, HostLock, HostPlan, HostSeen, TAKE_WAIT, add_hit, embedded, gone_verdict, old_news,
    same_image,
};
use words::{AS_ADMIN, DISGUISE_WHY, INSTANT_JUDGES_ADMINS};

/// Ops are the side effects the engine needs; the service provides real ones.
pub trait Ops: Send + Sync {
    fn image_path(&self, pid: u32) -> anyhow::Result<String>;
    fn create_time(&self, pid: u32) -> i64;
    fn verify(&self, path: &str) -> Provenance;
    /// What was suspended, even when it failed part way (the engine goes by
    /// the list, as Go's `frozen, _ =`).
    fn suspend_tree(&self, pid: u32) -> (Vec<u32>, Option<anyhow::Error>);
    fn resume(&self, pids: &[u32]);
    fn kill_tree(&self, pid: u32) -> anyhow::Result<()>;
    fn forensics(&self, pid: u32, p: &mut alerts::Process);
    fn block_program(&self, path: &str) -> anyhow::Result<()>;
    fn isolate(&self) -> anyhow::Result<()>;
    /// The adapters switched off, and what went wrong (Go returns both).
    fn disable_adapters(&self) -> (Vec<String>, Option<anyhow::Error>);
    fn save_alert(&self, a: &Alert) -> anyhow::Result<()>;
    /// Touched counts a bait touch for the activity log: quiet (only noted)
    /// or an alert.
    fn touched(&self, _t: DateTime<Local>, _quiet: bool) {}
    /// Runs f on the state; an error from f means nothing is written.
    fn update_state(
        &self,
        f: &mut dyn FnMut(&mut config::State) -> anyhow::Result<()>,
    ) -> anyhow::Result<()>;
    fn notify_desktop(&self, a: &Alert);
    fn notify_phone(&self, a: &Alert);
    fn retire_decoy(&self, bait_id: &str, why: &str);
    fn pending_test(&self) -> Option<TestRequest>;
    /// runs in an interactive user session (not session 0)
    fn user_session(&self, pid: u32) -> bool;
    /// the executable is ABA itself (same file hash as the service)
    fn is_self(&self, image: &str) -> bool;
    /// runs with an elevated (admin) token
    fn elevated(&self, pid: u32) -> bool;
    /// SHA-256 of a file (cached)
    fn hash(&self, image: &str) -> String;
    fn command_line(&self, pid: u32) -> String;
    /// InjectedCode looks inside a process for running code that isn't from
    /// any file on disk (a stealer injected into a legitimate program).
    fn injected_code(&self, pid: u32) -> (String, bool);
    /// SideLoaded looks for an unsigned DLL loaded from the program's own
    /// folder (a stealer riding inside a signed program) and returns its path.
    fn side_loaded(&self, pid: u32, image: &str) -> (String, bool);
    /// Hold locks frozen processes so no other program can un-freeze them.
    fn hold(&self, pids: &[u32]);
    /// Ancestors are the processes that started pid: parent first.
    fn ancestors(&self, pid: u32) -> Vec<procinfo::Ancestor>;
    /// SuspendMore freezes root and what it started, leaving out already.
    fn suspend_more(&self, root: u32, already: &[u32]) -> Vec<u32>;
    /// RunningImage lists the processes running the executable at path.
    fn running_image(&self, path: &str) -> Vec<u32>;
    fn clear_test(&self);
    fn logf(&self, args: fmt::Arguments<'_>);
    /// Autopsy looks into a caught program while it's frozen (see module
    /// autopsy): what real data it opened, what it staged, where it was
    /// sending. It takes a while, so the engine asks only once the alert is out.
    fn autopsy(&self, c: autopsy::Case) -> Option<alerts::Autopsy>;
    /// NotifyAutopsy tells the person what the autopsy found, when it found
    /// that the program read real data.
    fn notify_autopsy(&self, a: &Alert);
    /// Browser gathers the facts about the browser instance pid (running
    /// image) belongs to: see `procinfo::browser`. `procinfo::ErrGone` when it
    /// has exited, `procinfo::ErrUnsupported` where the system doesn't say.
    fn browser(&self, pid: u32, image: &str) -> anyhow::Result<procinfo::BrowserInstance>;
    /// VisibleWindow reports whether any of pids has a window on the screen
    /// of the person using it. known is false when that couldn't be found out
    /// (which never means "hidden").
    fn visible_window(&self, pids: &[u32]) -> (bool, bool);
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// TestRequest marks a reader process started by `aba test`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TestRequest {
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "nonce")]
    pub nonce: String,
    #[serde(rename = "since", with = "crate::gojson::gotime")]
    pub since: Option<DateTime<Local>>,
    /// Clipboard: `aba clipboard test`. The reader is a fake clipper, and the
    /// clipboard guards put a bait out now instead of waiting for a quiet moment.
    #[serde(rename = "clipboard", skip_serializing_if = "is_false")]
    pub clipboard: bool,
    /// Miner: `aba miners test`. The reader is a fake miner that logs in at
    /// the miner trap's fake pool.
    #[serde(rename = "miner", skip_serializing_if = "is_false")]
    pub miner: bool,
}

/// An alert shared between incidents, the autopsy and saves (Go's `*alerts.Alert`).
pub(super) type SharedAlert = Arc<Mutex<Alert>>;

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The alert's time, its lock already let go (a guard kept alive in a
/// condition would deadlock the `undone` that follows it).
fn alert_time(a: &SharedAlert) -> Option<DateTime<Local>> {
    lk(a).time
}

/// Go's `strings.EqualFold`.
pub(super) fn eq_fold(a: &str, b: &str) -> bool {
    a == b || a.to_lowercase() == b.to_lowercase()
}

/// Engine is safe for concurrent use.
pub struct Engine {
    pub ops: Arc<dyn Ops>,
    pub self_pid: u32,
    mu: Mutex<Inner>,
    /// account a process read baits as (detect::Access::user_id), as the
    /// watcher reported it. Apart from the rest: the classifier asks for it
    /// (see `user_session`).
    sids: Arc<Mutex<HashMap<u32, String>>>,
}

/// What Go's `e.mu` guards.
struct Inner {
    cfg: Option<Arc<Config>>,
    classifier: Option<Arc<Classifier>>,
    /// lower path -> bait id
    index: HashMap<String, String>,
    bait_names: HashMap<String, String>,
    incidents: HashMap<u32, Incident>,
    /// PIDs the instant path is handling
    claimed: HashMap<u32, Instant>,
    /// program|bait -> last notification, for alerts with no action
    seen: HashMap<String, Instant>,
    /// touches counted already (see touch_count)
    counted: HashSet<String>,
    /// baits each process opened recently
    touched: HashMap<u32, Sweep>,
    /// folders each process rewrote document baits in recently
    wrecked: HashMap<u32, Sweep>,
    /// instant decisions in progress
    pending: HashMap<u32, Arc<Pending>>,
    /// what a program caught in its open went on to do, until its alert is on record
    later: HashMap<u32, Vec<BaitHit>>,
    /// processes the event-log path froze
    event_frozen: HashMap<u32, Instant>,
    /// processes seen using a trick to dodge detection
    marks: HashMap<u32, Mark>,
    /// recent bait reads by anyone, for sweeps split over several processes
    team: Vec<TeamRead>,

    /// browser facts gathered per opener, before anything was frozen (see host.rs)
    hosts: HashMap<u32, HostSeen>,
    /// one decision at a time per browser instance, with how many wait on it
    host_locks: HashMap<String, (Arc<HostLock>, usize)>,
    /// what the instant path is to freeze for an opener it decided on (see instant_roots)
    roots: HashMap<u32, Vec<u32>>,
    /// how long to give a browser that may be taking a fake profile as its own (see host.rs)
    adopt_wait: Duration,
    /// the same, when it went to delete or overwrite the fake's files
    take_wait: Duration,
    /// gives each incident its identity (Go compares `*incident` pointers)
    serial: u64,
}

/// mark notes that a process did something only evasion explains.
struct Mark {
    why: String,
    create_time: i64,
    at: Instant,
}

/// teamRead is one program reading one app's bait.
#[derive(Clone, Debug)]
struct TeamRead {
    pid: u32,
    create_time: i64,
    unit: String,
    image: String,
    at: Instant,
}

/// sweep is what one process has opened lately. Stealers grab everything they
/// know (browsers, Discord, wallets…) in seconds; a real app only ever touches
/// its own data. So a process that reads several different apps' baits is a
/// stealer, whatever it is or claims to be: a trusted app with code injected
/// into it, a signed program, a Windows component.
struct Sweep {
    create_time: i64,
    baits: HashMap<String, Instant>,
}

/// sweepApps distinct baits within window make a sweep.
const SWEEP_APPS: usize = 3;

struct Incident {
    alert: SharedAlert,
    create_time: i64,
    last: Instant,
    /// wrecked: it had already gone to overwrite documents in several
    /// folders when this alert was made, so that's been judged.
    wrecked: bool,
    /// quiet: the alert was noted quietly (see quietly); if what the program
    /// goes on to do changes that, you're told then.
    quiet: bool,
    serial: u64,
}

/// An instant decision in progress (Go's channel, closed when it ends).
#[derive(Default)]
struct Pending {
    done: Mutex<bool>,
    cv: Condvar,
}

/// Ends an instant decision about a pid (Go's `func(claimed bool)` from
/// beginDecision). Dropped without `done`, it ends unclaimed.
struct Decision<'a> {
    e: &'a Engine,
    pid: u32,
    p: Arc<Pending>,
    finished: bool,
}

impl Decision<'_> {
    fn done(mut self, claimed: bool) {
        self.finish(claimed);
    }

    fn finish(&mut self, claimed: bool) {
        if self.finished {
            return;
        }
        self.finished = true;
        {
            let mut g = self.e.lock();
            if claimed {
                g.claimed.insert(self.pid, Instant::now());
            }
            if g.pending
                .get(&self.pid)
                .is_some_and(|p| Arc::ptr_eq(p, &self.p))
            {
                g.pending.remove(&self.pid);
            }
        }
        *lk(&self.p.done) = true;
        self.p.cv.notify_all();
    }
}

impl Drop for Decision<'_> {
    fn drop(&mut self) {
        self.finish(false);
    }
}

/// quietly reports whether alert a (verdict v) is only noted, with no popup
/// and no phone alert: a read by a program ABA rates as looking legitimate
/// (info), about which nothing was done. Never a test, a decoy being retired,
/// a browser going through its fake profile, a sweep, or a trick; and never
/// anything that read, wrote or deleted more than that. It's still saved, in
/// the history and counted by the sweep rules, but waits for no answer.
fn quietly(a: &Alert, v: &Verdict) -> bool {
    !a.test
        && a.kind == alerts::KIND_READ
        && v.tier == TIER_INFO
        && a.actions.is_empty()
        && !v.decoy_owner
        && !v.host
        && !v.evasion
        && v.swept.is_empty()
        && !v.ignored
}

/// aggregation window: further bait hits by the same process join one alert.
const WINDOW: Duration = Duration::from_secs(2 * 60);

/// markFor is how long an evasion mark sticks to a process.
const MARK_FOR: Duration = Duration::from_secs(30 * 60);

/// claimDedupe: several bait guards can fire in the same instant (e.g. while
/// the service re-arms them) and all point at the same opener. Only the first
/// may freeze it: Windows stacks suspensions, so a second freeze would leave it
/// suspended after the user unfreezes it once.
const CLAIM_DEDUPE: Duration = Duration::from_secs(2);

/// Go's `t.Sub(u)` in nanoseconds, saturating like Go. None is Go's zero
/// time (year 1), so anything minus it saturates.
fn sub_ns(t: DateTime<Local>, u: Option<DateTime<Local>>) -> i64 {
    match u {
        None => i64::MAX,
        Some(u) => (t - u)
            .num_nanoseconds()
            .unwrap_or(if t > u { i64::MAX } else { i64::MIN }),
    }
}

/// evasive turns v into a critical verdict because of why.
fn evasive(v: &Verdict, why: &str) -> Verdict {
    Verdict {
        tier: TIER_CRITICAL,
        evasion: true,
        swept: v.swept.clone(),
        reasons: prepend(why.to_string(), &v.reasons),
        ..Default::default()
    }
}

fn prepend(first: String, rest: &[String]) -> Vec<String> {
    let mut out = vec![first];
    out.extend(rest.iter().cloned());
    out
}

/// A `Display` for Go's `fmt.Errorf("...")` passed to AddAction.
fn err_of(r: &anyhow::Result<()>) -> Option<&dyn Display> {
    r.as_ref().err().map(|e| e as &dyn Display)
}

/// Go's `%v` of a `[]uint32`.
fn go_pids(p: &[u32]) -> String {
    let s: Vec<String> = p.iter().map(u32::to_string).collect();
    format!("[{}]", s.join(" "))
}

impl Engine {
    pub fn new(ops: Arc<dyn Ops>, self_pid: u32) -> Engine {
        Engine {
            ops,
            self_pid,
            mu: Mutex::new(Inner {
                cfg: None,
                classifier: None,
                index: HashMap::new(),
                bait_names: HashMap::new(),
                incidents: HashMap::new(),
                claimed: HashMap::new(),
                seen: HashMap::new(),
                counted: HashSet::new(),
                touched: HashMap::new(),
                wrecked: HashMap::new(),
                pending: HashMap::new(),
                later: HashMap::new(),
                event_frozen: HashMap::new(),
                marks: HashMap::new(),
                team: Vec::new(),
                hosts: HashMap::new(),
                host_locks: HashMap::new(),
                roots: HashMap::new(),
                adopt_wait: ADOPT_WAIT,
                take_wait: TAKE_WAIT,
                serial: 0,
            }),
            sids: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lk(&self.mu)
    }

    /// tell notifies you about a (desktop, and phone from your minimum tier on).
    fn tell(&self, a: &Alert) {
        self.ops.notify_desktop(a);
        let min = self
            .lock()
            .cfg
            .as_ref()
            .map_or(TIER_WARN, |c| c.phone_min_tier.clone());
        if a.test || a.tier.rank() >= min.rank() {
            self.ops.notify_phone(a);
        }
    }

    /// Configure (re)loads config and the bait index.
    pub fn configure(&self, cfg: Arc<Config>, st: &config::State) {
        let ops = self.ops.clone();
        let hash: classify::HashProbe = Box::new(move |img| ops.hash(img));
        let ops = self.ops.clone();
        let cmd: classify::CommandLineProbe = Box::new(move |pid| ops.command_line(pid));
        let (ops, sids) = (self.ops.clone(), self.sids.clone());
        let us: classify::UserSessionProbe =
            Box::new(move |pid| user_session_of(&*ops, &sids, pid));
        let classifier = Classifier {
            env: classify::default_env(),
            ignore: cfg.ignore.clone(),
            hash: Some(hash),
            command_line: Some(cmd),
            user_session: Some(us),
        };
        let mut g = self.lock();
        g.classifier = Some(Arc::new(classifier));
        g.cfg = Some(cfg);
        g.index = baits::index(st);
        g.bait_names = st
            .baits
            .iter()
            .map(|(id, b)| (id.clone(), b.name.clone()))
            .collect();
    }

    /// IsBait reports whether path is a watched bait file, and which.
    pub fn is_bait(&self, path: &str) -> Option<String> {
        self.lock().index.get(&paths::key(path)).cloned()
    }

    /// touchable: ABA never suspends or kills itself or the Windows processes
    /// that would take the desktop down with them (see
    /// classify::Classifier::protected_process, which goes by the real file,
    /// not by the name).
    fn touchable(&self, pid: u32, image: &str) -> bool {
        if pid == 0 || pid == 4 || pid == self.self_pid {
            return false;
        }
        let cls = self.lock().classifier.clone();
        cls.is_none_or(|c| !c.protected_process(image))
    }

    /// NoteEvasion records that pid did something only an attempt to dodge
    /// detection explains (e.g. opened a bait in a way that avoids being
    /// paused). Whatever it is or is signed by, its bait reads are critical
    /// from then on.
    pub fn note_evasion(&self, pid: u32, why: &str) {
        let ct = self.ops.create_time(pid);
        let mut g = self.lock();
        g.marks.retain(|_, m| m.at.elapsed() <= MARK_FOR);
        g.marks.insert(
            pid,
            Mark {
                why: why.to_string(),
                create_time: ct,
                at: Instant::now(),
            },
        );
    }

    fn evasion(&self, pid: u32) -> String {
        let (why, mct) = {
            let g = self.lock();
            match g.marks.get(&pid) {
                Some(m) if m.at.elapsed() <= MARK_FOR => (m.why.clone(), m.create_time),
                _ => return String::new(),
            }
        };
        let ct = self.ops.create_time(pid);
        if ct != 0 && mct != 0 && ct != mct {
            return String::new(); // the PID was reused by another process
        }
        why
    }

    /// ownCopy: the reader is a copy of ABA's own program. Running as
    /// administrator that's ABA's own tooling. Not elevated, it's something
    /// else using ABA's program as a disguise (started it and injected code
    /// into it): nothing in ABA reads a bait without admin rights.
    fn own_copy(&self, pid: u32, image: &str) -> (bool, bool) {
        if !self.ops.is_self(image) {
            return (false, false);
        }
        if self.ops.create_time(pid) != 0 && self.ops.elevated(pid) {
            return (true, false);
        }
        (false, true)
    }

    /// DecideInstant runs while a bait opener is paused inside Windows (see
    /// module instant). It reports whether pid should be frozen right now,
    /// before it can read. It's deliberately conservative: only ordinary
    /// programs in a user session whose verdict calls for freezing.
    /// Everything else is let through and handled by the normal audit-log
    /// path if it actually reads.
    pub fn decide_instant(&self, pid: u32, path: &str) -> bool {
        self.decide_instant_why(pid, path).0
    }

    /// DecideInstantWhy is DecideInstant plus the reason, for the service log.
    pub fn decide_instant_why(&self, pid: u32, path: &str) -> (bool, String) {
        self.decide_instant_op_why(pid, path, Op::Read)
    }

    /// DecideInstantOpWhy is DecideInstantWhy for a watcher that knows what
    /// the open asked for: to read the bait, only to change it (Op::Write) or
    /// only to delete it (Op::Delete).
    pub fn decide_instant_op_why(&self, pid: u32, path: &str, op: Op) -> (bool, String) {
        let (cfg, cls, bait) = {
            let g = self.lock();
            (
                g.cfg.clone(),
                g.classifier.clone(),
                g.index.get(&paths::key(path)).cloned(),
            )
        };
        let (Some(cfg), Some(cls), Some(bait_id)) = (cfg, cls, bait) else {
            return (false, "not a bait / ABA itself".into());
        };
        if pid == self.self_pid {
            return (false, "not a bait / ABA itself".into());
        }
        let image = match self.ops.image_path(pid) {
            Ok(i) if !i.is_empty() => i,
            _ => return (false, "can't see its executable".into()),
        };
        if !self.touchable(pid, &image) {
            return (false, format!("{image} is a protected system process"));
        }
        if self.ops.pending_test().is_some_and(|t| t.pid == pid) {
            self.claim(pid);
            return (true, format!("{image} is the `aba test` reader"));
        }
        if !cfg.instant_freeze {
            return (false, "instant freeze is off".into());
        }
        // From here on this pid is being decided: the event-log path waits for
        // the decision instead of freezing it too (hashing and the signature
        // check below can take longer than Windows takes to log the read).
        let Some(done) = self.begin_decision(pid) else {
            return (
                false,
                format!(
                    "{image} is already being handled (another bait or the event log got there first)"
                ),
            );
        };
        // Instant freeze only touches programs in a user session: services go
        // through the event-log path.
        if !self.ops.user_session(pid) {
            done.done(false);
            return (false, format!("{image} runs in session 0 (system/service)"));
        }
        // Running as administrator is no pass on Windows: real stealers get
        // there first (Umbral asks for it, Blank Grabber slips past the prompt
        // through ComputerDefaults.exe), and were caught only by the event
        // log, a second later, after their first reads. An elevated program is
        // judged by the same verdict the event log would give its read, so an
        // admin tool (signed, or trusted) isn't frozen here either. ABA's own
        // tooling (doctor, bait adoption) runs as administrator and is never
        // frozen; and as in the event log, an admin tool's reads don't count
        // towards a sweep, a team or wrecking (see sweepable).
        let elevated = self.ops.elevated(pid);
        #[allow(clippy::overly_complex_bool_expr)]
        if elevated && !INSTANT_JUDGES_ADMINS {
            done.done(false);
            return (false, format!("{image}{AS_ADMIN}"));
        }
        if elevated && self.own_copy(pid, &image).0 {
            done.done(false);
            return (false, format!("{image} is ABA's own tool{AS_ADMIN}"));
        }
        let sig = self.ops.verify(&image);
        if elevated && classify::os_vendor_signed(&sig) {
            // A part of Windows running as administrator is an admin console
            // (PowerShell, cmd) or a system tool: Windows often doesn't say
            // what an open asked for, so a cleanup deleting a bait would look
            // like a read here. The event log sees what it actually did, a
            // moment later.
            done.done(false);
            return (
                false,
                format!(
                    "{image} is part of {}{AS_ADMIN}: left to the event log",
                    platform::os_name()
                ),
            );
        }
        let mut v = cls.r#final(&image, pid, &self.bait_ref(&bait_id), &sig);
        let exempt = cls.sweep_exempt(&image, pid, Some(&sig));
        // Deleting several apps' data isn't going through it: uninstallers
        // and cleaners do that. Reading or rewriting it is.
        // (Never the genuine browser going through its fake profile: see
        // host.rs, and host_read. Nor the genuine app at home in its decoy, or
        // a genuine browser's import probe: see probe.rs.)
        let home = self.at_home(&image, &bait_id, path, &sig);
        if home && !v.decoy_owner && !v.host {
            // A bait inside the decoy it moved into (see handle).
            done.done(false);
            return (
                false,
                format!("{image} is the genuine app, at home in the decoy it moved into"),
            );
        }
        let quiet_read = v.decoy_owner || home || self.import_probe(&image, &bait_id, path, &sig);
        if op != Op::Delete && !v.host && !quiet_read {
            let swept = self.touch(pid, &bait_id, Instant::now());
            if swept.len() >= SWEEP_APPS && !exempt && !elevated {
                v = self.sweep_verdict(&v, &swept);
            }
        }
        // Going to overwrite your documents in a second folder: held here, in
        // the open, whatever it is (see wreck).
        if op == Op::Write && !exempt && !elevated && !classify::os_vendor_signed(&sig) {
            let wrecked = self.wreck(pid, &bait_id, path, Instant::now());
            if wrecked.len() >= WRECK_FOLDERS {
                v = wreck_verdict(&v, &wrecked, "write");
            }
        }
        if !v.builtin && !v.decoy_owner {
            // (Elevated copies of ABA were let through above; one that isn't
            // elevated is something using ABA's program as a disguise.)
            if self.own_copy(pid, &image).1 {
                v = evasive(&v, DISGUISE_WHY);
            } else {
                let why = self.evasion(pid);
                if !why.is_empty() && !cls.tricks_allowed(&image, pid, &bait_id, Some(&sig)) {
                    v = evasive(&v, &why);
                }
            }
        }
        if v.host && elevated {
            // A genuine browser running as administrator going through a fake
            // profile: the event log, which looks at its windows, decides.
            done.done(false);
            return (
                false,
                format!(
                    "{image} (a browser going through a fake profile){AS_ADMIN}: left to the event log"
                ),
            );
        }
        if v.host {
            // The genuine browser going through a fake profile: frozen here
            // only when the quick facts show it isn't the browser you're using
            // (see host.rs). Everything else waits for the event log, which
            // can look at its windows first.
            let p = self.host_plan_for(&cls, pid, &image, false);
            if p.unsupported {
                // the verdict stays as it was
            } else if p.gone {
                done.done(false);
                return (
                    false,
                    format!("{image} (a browser going through a fake profile) has already exited"),
                );
            } else if !p.stop {
                done.done(false);
                return (
                    false,
                    format!(
                        "{image} went through a fake profile, but may be the browser you're using: left to the event log, which checks its windows"
                    ),
                );
            } else {
                if !config::has(
                    cfg.actions_for(&TIER_CRITICAL, Local::now()),
                    &ACTION_FREEZE,
                ) {
                    done.done(false);
                    return (
                        false,
                        format!(
                            "{image} is a browser started by a stealer, but critical readers aren't frozen right now"
                        ),
                    );
                }
                let mut roots = vec![p.inst.main];
                if self.starter_freezable(&p, p.inst.starter, &p.inst.starter_image) {
                    roots.push(p.inst.starter);
                }
                let why = format!(
                    "{image} is a browser that isn't the one you're using ({}): freezing it from its main process {}, with {}",
                    p.stop_verdict(&v).reasons[0],
                    p.inst.main,
                    go_pids(&roots[1..])
                );
                self.set_roots(pid, roots);
                done.done(true);
                return (true, why);
            }
        }
        if v.ignored || v.decoy_owner {
            done.done(false);
            return (false, format!("{image} is ignored or the real app"));
        }
        if !exempt
            && !quiet_read
            && !elevated
            && v.tier != TIER_CRITICAL
            && op == Op::Read
            && let Some((units, _)) = self.join_team(pid, &bait_id, &image, Instant::now())
        {
            v = self.team_verdict(&v, &units, 0);
        }
        if op == Op::Delete && (v.tier != TIER_CRITICAL || classify::script_host(&image)) {
            // A program that looks legitimate removing a file, or a script
            // host removing one: reported (the event log names it), not frozen
            // here. See actions_for in handle, which also counts a script's
            // deletes.
            done.done(false);
            return (
                false,
                format!(
                    "{image} is {}; deleting a bait isn't stopped inside the open for it",
                    v.tier
                ),
            );
        }
        if !config::has(cfg.actions_for(&v.tier, Local::now()), &ACTION_FREEZE) {
            done.done(false);
            return (
                false,
                format!("{image} is {}; that tier doesn't freeze right now", v.tier),
            );
        }
        done.done(true);
        (true, format!("{image} is {}", v.tier))
    }

    /// beginDecision starts an instant decision about pid, or returns None
    /// if pid is already being decided, was just claimed, or was frozen by
    /// the event-log path. `Decision::done` ends the decision; claimed=true
    /// claims pid.
    ///
    /// Exactly one of the two paths may freeze a process: Windows stacks
    /// suspensions, so a double freeze leaves it suspended after one unfreeze.
    fn begin_decision(&self, pid: u32) -> Option<Decision<'_>> {
        let mut g = self.lock();
        if g.pending.contains_key(&pid) {
            return None;
        }
        if g.claimed
            .get(&pid)
            .is_some_and(|t| t.elapsed() < CLAIM_DEDUPE)
        {
            return None;
        }
        if g.event_frozen
            .get(&pid)
            .is_some_and(|t| t.elapsed() < WINDOW)
        {
            return None;
        }
        let p = Arc::new(Pending::default());
        g.pending.insert(pid, p.clone());
        Some(Decision {
            e: self,
            pid,
            p,
            finished: false,
        })
    }

    /// waitDecision waits (briefly) for an instant decision about pid in progress.
    fn wait_decision(&self, pid: u32) {
        let Some(p) = self.lock().pending.get(&pid).cloned() else {
            return;
        };
        let g = lk(&p.done);
        let _ =
            p.cv.wait_timeout_while(g, Duration::from_secs(2), |done| !*done);
    }

    /// ownFreeze is the event-log path asking to freeze pid itself: false if
    /// the instant path is deciding about it or has claimed it.
    fn own_freeze(&self, pid: u32) -> bool {
        let mut g = self.lock();
        if g.pending.contains_key(&pid) {
            return false;
        }
        if g.claimed.get(&pid).is_some_and(|t| t.elapsed() < WINDOW) {
            return false;
        }
        g.event_frozen.retain(|_, t| t.elapsed() <= WINDOW);
        g.event_frozen.insert(pid, Instant::now());
        true
    }

    /// claim marks pid as handled by the instant path, so the event-log path
    /// (which fires a moment later for the same read) doesn't freeze it a
    /// second time: Windows stacks suspensions, so a double freeze would need
    /// two unfreezes.
    fn claim(&self, pid: u32) {
        let mut g = self.lock();
        g.claimed.retain(|_, t| t.elapsed() <= WINDOW); // expired claims
        g.claimed.insert(pid, Instant::now());
    }

    /// Unclaim releases a claim (e.g. the instant freeze itself failed).
    pub fn unclaim(&self, pid: u32) {
        self.lock().claimed.remove(&pid);
    }

    /// HandleOpen raises the alert (and runs the remaining responses) for a
    /// reader that DecideInstant froze mid-open. frozen is what was suspended.
    pub fn handle_open(&self, pid: u32, path: &str, at: DateTime<Local>, frozen: &[u32]) {
        self.handle_open_op(pid, path, Op::Read, at, frozen);
    }

    /// HandleOpenOp is HandleOpen for a watcher that knows what the open
    /// asked for: to read the bait, only to change it (Op::Write) or only to
    /// delete it. (Go told an instant catch by a non-nil frozen slice; here
    /// every call is one.)
    pub fn handle_open_op(
        &self,
        pid: u32,
        path: &str,
        op: Op,
        at: DateTime<Local>,
        frozen: &[u32],
    ) {
        let oa = Access {
            pid,
            path: path.to_string(),
            op,
            time: Some(at),
            ..Default::default()
        };
        self.handle(&oa, Some(frozen.to_vec()));
    }

    fn bait_ref(&self, id: &str) -> classify::Bait {
        let mut b = classify::Bait {
            id: id.to_string(),
            ..Default::default()
        };
        if let Some(s) = baits::by_id(id) {
            b.owner_exes = s.owner_exes.clone();
            b.owner_signer = s.signer.clone();
            b.shared_sdk = s.shared_sdk;
            // (The engine's lock is let go first: adopted takes it again.)
            let cfg = self.lock().cfg.clone();
            if let Some(cfg) = cfg {
                b.owner_dirs = baits::owner_dirs(&s, &cfg.user);
                b.unadopted = s.inside.is_some() && !self.adopted(&s, &cfg.user);
            }
        }
        b
    }

    /// adopted is baits::adopted, without ever opening one of ABA's own baits
    /// to find out. Where the browser isn't installed, the file it would list
    /// its profiles in belongs to ABA's fake browser (a decoy) and is itself a
    /// bait, so nothing real has taken an embedded profile through it. And
    /// reading it can hang: an instant decision runs while the bait's oplock
    /// is held with a program paused inside its open (see module instant),
    /// and ABA's own open of that file would wait for the very oplock the
    /// decision is holding. That froze find.exe in CI for good, mid-sweep, as
    /// it went from Discord's data to the fake Brave's Local State: deciding
    /// about it asked whether a real Brave had adopted ABA's fake profile
    /// inside it (see probe.rs's browser_candidates).
    fn adopted(&self, s: &baits::Spec, u: &config::UserInfo) -> bool {
        let idx = baits::profiles_index(s, u);
        if !idx.is_empty() && self.is_bait(&idx).is_some() {
            return false;
        }
        baits::adopted(s, u)
    }

    /// HandleAccess processes one bait access that a watcher reports after
    /// the fact (on Windows, a Security 4663 event): the program isn't held.
    pub fn handle_access(&self, oa: &Access) {
        self.handle(oa, None);
    }

    fn claimed_now(&self, pid: u32) -> bool {
        self.lock()
            .claimed
            .get(&pid)
            .is_some_and(|t| t.elapsed() < WINDOW)
    }

    /// tryFreeze: the event-log path may freeze only what the instant path
    /// isn't freezing (a decision in progress is waited for).
    fn try_freeze(&self, pid: u32) -> bool {
        if self.own_freeze(pid) {
            return true;
        }
        self.wait_decision(pid);
        self.own_freeze(pid)
    }

    fn incident_alert(&self, pid: u32) -> Option<SharedAlert> {
        self.lock().incidents.get(&pid).map(|i| i.alert.clone())
    }

    /// handle processes a bait access. pre_frozen is Some when the reader was
    /// already frozen by the instant path, the moment it opened the bait.
    fn handle(&self, oa: &Access, pre_frozen: Option<Vec<u32>>) {
        let instant = pre_frozen.is_some();
        let pid = oa.pid;
        if !instant {
            self.wait_decision(pid);
            if self.claimed_now(pid) {
                match self.incident_alert(pid) {
                    Some(a) if !old_news(oa.time, alert_time(&a)) && self.undone(&a) => {
                        // Caught, then resumed by you: this is something new
                        // it did. (Not when it did it before it was caught and
                        // the word only comes now: that's the same case.)
                        self.unclaim(pid);
                        self.close_incident(&a);
                    }
                    _ => {
                        // The instant path already caught and is reporting
                        // this process. What it went on to do to the bait
                        // still belongs in that alert.
                        self.note_after(oa);
                        return;
                    }
                }
            }
        }
        let received = Local::now();
        let mut bait = self.is_bait(&oa.path);
        if oa.op == Op::Swap && oa.swap.is_some() {
            bait = Some(CLIPBOARD_BAIT.to_string());
        }
        if oa.op == Op::Mine && oa.mine.is_some() {
            bait = Some(MINER_TRAP.to_string());
        }
        let Some(bait_id) = bait else {
            return;
        };
        if pid == self.self_pid {
            return;
        }
        let access = match oa.op {
            Op::Read => "read",
            Op::Delete => "delete",
            Op::Write => "write",
            Op::Swap => "swap",
            Op::Mine => "mine",
        };
        // A trap rather than a file: the clipboard bait, the miner trap. What
        // the program did there is the whole verdict, whatever it is.
        let trap = access == "swap" || access == "mine";

        if !oa.user_id.is_empty() {
            let mut s = lk(&self.sids);
            if s.len() > 4096 {
                s.clear();
            }
            s.insert(pid, oa.user_id.clone());
        }
        let mut swept: Vec<String> = Vec::new();
        let host_open = self.host_read(oa, &bait_id);
        // (Nor the genuine app at home in its decoy, or a genuine browser's
        // import probe: see probe.rs.)
        let (unswept, home) = self.quiet_access(&oa.image, pid, &bait_id, &oa.path);
        if !home.is_empty() && home != bait_id && !trap {
            // The genuine app using a bait that lives inside its decoy (the
            // MetaMask wallet inside the fake browser it moved into). Its
            // reads of the decoy itself retire that decoy, with what's inside
            // it (see classify's DecoyOwner).
            self.ops.logf(format_args!(
                "ignored {access} of {} by {}: the genuine app, at home in its decoy {home}",
                oa.path, oa.image
            ));
            self.touch_count(oa, true);
            return;
        }
        if (access == "read" || access == "write") && !host_open && !unswept {
            swept = self.touch(pid, &bait_id, Instant::now());
            if swept.len() >= SWEEP_APPS && !self.sweepable(pid) {
                swept.clear();
            }
        }
        // Rewriting your documents in folder after folder: ransomware, or a
        // wiper. So is a script deleting them in folder after folder. (A
        // script host deleting one bait is you, at a prompt or in a script of
        // your own; an ordinary program's deletes aren't counted at all, see
        // wreck.)
        let mut scripted = false;
        if access == "delete" {
            let mut img = oa.image.clone();
            if let Ok(live) = self.ops.image_path(pid)
                && !live.is_empty()
            {
                img = live;
            }
            scripted = classify::script_host(&img);
        }
        let mut wrecked: Vec<String> = Vec::new();
        if access == "write" || scripted {
            wrecked = self.wreck(pid, &bait_id, &oa.path, Instant::now());
            if wrecked.len() >= WRECK_FOLDERS && !self.sweepable(pid) {
                wrecked.clear();
            }
        }

        // An earlier alert about it whose response has been undone since (you
        // resumed it, gave it its internet back, released it) is a closed
        // case: what it does now is a new alert, not a line in that one.
        if !instant
            && let Some(a0) = self.incident_alert(pid)
            && !old_news(oa.time, alert_time(&a0))
            && self.undone(&a0)
        {
            self.close_incident(&a0);
        }

        let (cfg, cls, hit) = {
            let mut g = self.lock();
            let (Some(cfg), Some(cls)) = (g.cfg.clone(), g.classifier.clone()) else {
                return; // (Go: a nil config; never once configured)
            };
            let name = g.bait_names.get(&bait_id).cloned().unwrap_or_default();
            let mut hit = BaitHit {
                id: bait_id.clone(),
                name,
                path: oa.path.clone(),
                access: access.to_string(),
                time: oa.time,
            };
            if access == "swap" {
                hit.name = CLIPBOARD_BAIT_NAME.to_string();
                hit.path = "the clipboard".to_string();
            }
            if access == "mine" {
                hit.name = MINER_TRAP_NAME.to_string();
                hit.path = mine_place(oa.mine.as_ref());
            }
            let drop_inc = g.incidents.get(&pid).is_some_and(|inc| {
                let a = lk(&inc.alert);
                let critical = a.tier == TIER_CRITICAL;
                // It started out looking harmless (or as the browser you're
                // using, left running) and has now read several apps' data:
                // handle it again as a sweep, with the full response.
                (!instant && swept.len() >= SWEEP_APPS && (!critical || a.verdict.keep_running))
                    // Same: now it's rewriting folder after folder. (Judged
                    // once: a program that's exempt, like OneDrive, isn't
                    // alerted about anew for every file after that. A script
                    // host's first delete made a critical alert that did
                    // nothing: that one is handled again too.)
                    || (!instant
                        && wrecked.len() >= WRECK_FOLDERS
                        && !inc.wrecked
                        && (!critical || !a.did(&ACTION_FREEZE)))
                    // same: now it's a caught clipper or miner
                    || (trap && !critical)
                    // Same: noted quietly as a read, and now it goes to change
                    // or delete a bait; or now it's the genuine browser going
                    // through its fake profile, which the host policy judges
                    // (see host.rs). Neither is a line to add to a quiet or
                    // harmless-looking alert.
                    || (!instant
                        && ((inc.quiet && access != "read")
                            || (!critical && host_open && !a.verdict.host)))
            });
            if drop_inc {
                g.incidents.remove(&pid);
            }
            // Aggregate repeat hits into the open alert, except for instant
            // catches: a new freeze always gets its own alert and its own
            // record in state (the earlier alert may already be resolved, e.g.
            // the user resumed the process).
            if !instant
                && let Some(inc) = g.incidents.get_mut(&pid)
                && inc.last.elapsed() < WINDOW
                && (inc.create_time == 0 || inc.create_time == self.ops.create_time(pid))
            {
                inc.last = Instant::now();
                let mut a = lk(&inc.alert);
                let dup = a
                    .baits
                    .iter()
                    .any(|h| eq_fold(&h.path, &hit.path) && h.access == hit.access);
                if dup {
                    return;
                }
                a.baits.push(hit);
                let quiet = inc.quiet;
                // the autopsy may be filling the alert in meanwhile (see autopsy)
                let cp = a.clone();
                drop(a);
                drop(g);
                let _ = self.ops.save_alert(&cp);
                if !cp.test {
                    self.touch_count(oa, quiet);
                }
                return;
            }
            (cfg, cls, hit)
        };

        let now = Local::now();
        let now_i = Instant::now();
        // The event names the file the program was started from. A running
        // program can rename its own file and put something else (signed,
        // innocent) at the old path, so that checking "its" signature checks
        // the wrong file. While it's alive, Windows says which file is really
        // running: go by that.
        let mut image = oa.image.clone();
        let mut started_as = String::new();
        if let Ok(live) = self.ops.image_path(pid)
            && !live.is_empty()
        {
            if image.contains('\\') && !paths::same(&paths::long(&live), &paths::long(&image)) {
                started_as = image.clone();
            }
            image = live;
        }
        let test = self.ops.pending_test().is_some_and(|t| t.pid == pid);
        let mut disguise = false;
        if !test {
            let (own, d) = self.own_copy(pid, &image);
            if own {
                return; // ABA's own tooling, running as administrator (doctor, bait adoption…)
            }
            disguise = d;
        }
        let create_time = self.ops.create_time(pid);
        let bref = self.bait_ref(&bait_id);
        let learning = cfg.learning(now) && !test;
        let actions_for = |t: &Tier| -> Vec<Action> {
            if test {
                return vec![ACTION_FREEZE]; // a test never cuts the network
            }
            if access == "delete"
                && (*t != TIER_CRITICAL || (scripted && wrecked.len() < WRECK_FOLDERS))
            {
                // A program that looks legitimate removing a file (you, in
                // Explorer; a cleaner; a sync client moving your folders), or
                // a script host removing one (you again, at a prompt): the
                // bait is put back and you're told. A program that would be
                // stopped for reading a bait is stopped for destroying it too:
                // that's a wiper, or ransomware that deletes what it has
                // encrypted a copy of.
                return Vec::new();
            }
            cfg.actions_for(t, now).to_vec()
        };

        let is_sweep = swept.len() >= SWEEP_APPS;
        let is_wreck = wrecked.len() >= WRECK_FOLDERS;

        // 1-2. Instant verdict, freeze first.
        let mut pre = cls.prelim(&image, pid, &bref);
        if is_sweep && !cls.sweep_exempt(&image, pid, None) {
            pre = self.sweep_verdict(&pre, &swept);
        }
        if let (true, Some(sw)) = (access == "swap", &oa.swap) {
            pre = swap_verdict(sw); // whatever it is: nothing legitimate does that
        }
        if access == "mine" {
            // whatever it is, whoever signed it
            pre = mine_verdict(oa.mine.as_ref(), &image, cls.system_binary(&image));
        }
        // One of your rules covers it: done, unless it used a trick to dodge
        // detection (decided further down). Only a rule an administrator made
        // for exactly that covers a trick (`aba ignore add --allow-tricks`),
        // and none covers a copy of ABA.
        let tricky = !oa.alias.is_empty() || !self.evasion(pid).is_empty();
        let mut tricks_ok = false;
        if tricky && !disguise && !image.is_empty() && cls.has_tricks_rule() {
            let s = self.ops.verify(&image);
            tricks_ok = cls.tricks_allowed(&image, pid, &bait_id, Some(&s));
        }
        let evading = disguise || (tricky && !tricks_ok);
        // (Nor if it's rewriting folder after folder: that's judged below,
        // once its signature is known, whatever rule covers it.)
        if pre.ignored && !instant && (pre.builtin || (!evading && !is_wreck)) {
            self.ops.logf(format_args!(
                "ignored {access} of {} by {image} ({})",
                oa.path,
                pre.reasons.join("; ")
            ));
            if !test {
                self.touch_count(oa, true);
            }
            return;
        }
        if evading && !pre.builtin && pre.tier != TIER_CRITICAL {
            // freeze first, like any critical reader
            pre = Verdict {
                tier: TIER_CRITICAL,
                reasons: pre.reasons.clone(),
                ..Default::default()
            };
        }
        let mut frozen: Vec<u32> = pre_frozen.unwrap_or_default();
        let mut latency_ns: i64 = 0;
        let can_touch = self.touchable(pid, &image);
        // What looks like the genuine browser going through a fake profile
        // isn't frozen before its signature is known: a browser installed in
        // your own folders looks like any unsigned program there until then,
        // and if it's the one you're using, it's never frozen at all (see
        // host.rs).
        let owner_wait =
            bref.unadopted && !is_sweep && !evading && !trap && cls.owner_candidate(&image, &bref);
        if instant {
            latency_ns = sub_ns(Local::now(), oa.time);
        } else if can_touch && !owner_wait && config::has(&actions_for(&pre.tier), &ACTION_FREEZE) {
            if !self.try_freeze(pid) {
                if self.claimed_now(pid) {
                    return; // the instant path froze it and reports it
                }
            } else {
                frozen = self.ops.suspend_tree(pid).0;
                latency_ns = sub_ns(Local::now(), oa.time);
            }
        }

        // 3-4. Signature and final verdict.
        let sig = if image.is_empty() {
            Provenance::default()
        } else {
            self.ops.verify(&image)
        };
        let mut v = cls.r#final(&image, pid, &bref, &sig);
        if is_sweep && !cls.sweep_exempt(&image, pid, Some(&sig)) {
            v = self.sweep_verdict(&v, &swept);
        }
        // Decided only now that the signature is known, and never for the
        // system's own programs: OneDrive and iCloud put your Desktop and
        // Documents back file by file, which looks the same from here. (A
        // script host's signature says nothing about the script: Windows' own
        // PowerShell deleting folder after folder is judged like any other.)
        if is_wreck
            && !cls.sweep_exempt(&image, pid, Some(&sig))
            && (scripted || !classify::os_vendor_signed(&sig))
        {
            v = wreck_verdict(&v, &wrecked, access);
        }
        if let (true, Some(sw)) = (access == "swap", &oa.swap) {
            v = swap_verdict(sw);
        }
        if access == "mine" {
            // Trust rules and signatures don't change this: a miner hides in
            // signed Windows programs (conhost.exe), and its connection to the
            // fake pool is the evidence.
            v = mine_verdict(oa.mine.as_ref(), &image, cls.system_binary(&image));
        }
        // A Windows program reading app data is how injected stealers look:
        // check whether it's running code that isn't from any file on disk.
        // (Trust rules don't skip this; Defender and Windows Search do.)
        if !test
            && !v.builtin
            && !v.decoy_owner
            && v.tier != TIER_CRITICAL
            && access == "read"
            && cls.system_binary(&image)
            && self.ops.user_session(pid)
            && !self.ops.elevated(pid)
        {
            let (detail, found) = self.ops.injected_code(pid);
            if found {
                v = Verdict {
                    tier: TIER_CRITICAL,
                    reasons: prepend(
                        format!(
                            "{} is part of {}, but {detail}",
                            gofs::base(&image),
                            platform::os_name()
                        ),
                        &v.reasons,
                    ),
                    ..Default::default()
                };
            }
        }
        // Tricks that only evasion explains make it critical whatever it is,
        // trusted from an alert or not. (Never Defender or Windows Search.)
        if !test && !v.builtin && access == "read" {
            let why = self.evasion(pid);
            if disguise {
                v = evasive(&v, DISGUISE_WHY);
            } else if tricks_ok
                || (!image.is_empty() && cls.tricks_allowed(&image, pid, &bait_id, Some(&sig)))
            {
                // an administrator allowed this program to read baits that way
            } else if !oa.alias.is_empty() {
                v = evasive(
                    &v,
                    &format!(
                        "it read this through a second name it gave the file ({}, a hard link): a trick to read a file without appearing to",
                        oa.alias
                    ),
                );
            } else if !why.is_empty() {
                v = evasive(&v, &why);
            }
            // A signed program in a folder anyone can write to, running an
            // unsigned DLL from that same folder: the stealer is the DLL
            // (sideloading). That also means it isn't "the real app reading
            // its own data".
            if !v.evasion
                && !v.by_rule
                && sig.valid
                && cls.user_writable(&image)
                && (v.decoy_owner || (!v.ignored && v.tier != TIER_CRITICAL))
            {
                let (dll, found) = self.ops.side_loaded(pid, &image);
                if found {
                    let mut reasons = vec![
                        format!(
                            "{} is signed, but it's running an unsigned DLL from its own folder ({}): that's how stealers ride inside legitimate programs",
                            gofs::base(&image),
                            gofs::base(&dll)
                        ),
                        format!("the DLL: {dll}"),
                    ];
                    reasons.extend(v.reasons.iter().cloned());
                    v = Verdict {
                        tier: TIER_CRITICAL,
                        swept: v.swept.clone(),
                        reasons,
                        ..Default::default()
                    };
                }
            }
        }
        if v.ignored {
            self.ops.resume(&frozen);
            self.ops.logf(format_args!(
                "ignored {access} of {} by {image} ({})",
                oa.path,
                v.reasons.join("; ")
            ));
            if !test {
                self.touch_count(oa, true);
            }
            return;
        }
        // A sweep split over several programs, each reading too little to
        // look like one: together they went through several apps' data.
        // (Not the genuine browser going through its fake profile: that's
        // settled by the host policy, about that browser alone. A stealer's
        // copy of it is frozen with what started it, a closed case; the
        // browser you use is cut off. Either way, its read mustn't make a
        // stranger that reads a bait later on the "last member" of a team it
        // has nothing to do with.)
        let mut teammates: Vec<TeamRead> = Vec::new();
        if !test
            && access == "read"
            && !v.decoy_owner
            && !v.builtin
            && !v.host
            && !unswept
            && self.sweepable(pid)
            && !cls.sweep_exempt(&image, pid, Some(&sig))
            && let Some((units, members)) = self.join_team(pid, &bait_id, &image, now_i)
            && v.swept.len() < SWEEP_APPS
        {
            v = self.team_verdict(&v, &units, members.len());
            teammates = members.into_iter().filter(|m| m.pid != pid).collect();
        }
        // The genuine browser went through a fake profile: which browser is
        // it? (See host.rs.) Its other processes' reads join the one alert.
        let mut host: Option<HostPlan> = None;
        // the browser instance, whatever came of it
        let mut host_inst: Option<procinfo::BrowserInstance> = None;
        let mut _host_guard = None;
        if v.host && !test {
            if let Ok(inst) = self.host_facts(pid, &image) {
                _host_guard = Some(self.lock_host(&inst));
                if !instant && self.join_host(&inst, pid, &hit) {
                    self.ops.resume(&frozen);
                    self.ops.logf(format_args!(
                        "{access} of {} by {image} (pid {pid}) joins the alert about its browser",
                        oa.path
                    ));
                    return;
                }
                host_inst = Some(inst);
            }
            let p = self.host_plan_for(&cls, pid, &image, !instant);
            if !p.unsupported {
                host = Some(p);
            }
        }
        if let Some(h) = &host {
            if h.gone {
                v = gone_verdict(&v, &image);
            } else if h.stop {
                v = h.stop_verdict(&v);
            } else if self.still_unadopted(&bait_id, access == "delete" || access == "write") {
                v = h.keep_verdict(&v);
            } else {
                // It took the folder as a profile of its own meanwhile (you
                // added one): the genuine app at work on its own data.
                v = self.took_verdict(&image, &bait_id);
                host = None;
            }
        }
        if v.decoy_owner && !v.host && embedded(&bait_id) {
            v = self.took_verdict(&image, &bait_id); // listed as its own before ABA even looked
        }
        if !started_as.is_empty() {
            v.reasons.push(format!(
                "its file was renamed after it started (it was started as {started_as})"
            ));
        }
        let mut acts = actions_for(&v.tier);
        if v.decoy_owner {
            acts.clear();
        }
        // The browser you're using is never frozen or killed; one that has
        // exited can't be, and cutting its program's internet would only cut
        // your own windows.
        let (mut would_stop, mut gone_freeze) = (false, false);
        if host.is_some() && v.keep_running {
            would_stop = config::has(&acts, &ACTION_FREEZE) || config::has(&acts, &ACTION_KILL);
            acts = without(&acts, &[ACTION_FREEZE, ACTION_KILL]);
        }
        if host.as_ref().is_some_and(|h| h.gone) {
            gone_freeze = config::has(&acts, &ACTION_FREEZE);
            acts = without(&acts, &[ACTION_FREEZE, ACTION_KILL, ACTION_BLOCK_PROGRAM]);
        }
        // A browser that isn't the one you're using is frozen from its main
        // process: all of it, whichever of its processes opened the bait.
        let mut freeze_root = pid;
        let stop_host = host.as_ref().is_some_and(|h| h.stop);
        if let (true, Some(h)) = (stop_host, &host) {
            freeze_root = h.inst.main;
        }
        if !frozen.is_empty() && !config::has(&acts, &ACTION_FREEZE) {
            self.ops.resume(&frozen);
            frozen.clear();
        } else if frozen.is_empty() && can_touch && config::has(&acts, &ACTION_FREEZE) {
            if instant || self.try_freeze(pid) {
                frozen = self.ops.suspend_tree(freeze_root).0;
                latency_ns = sub_ns(Local::now(), oa.time);
            } else if self.claimed_now(pid) {
                return; // the instant path froze it and reports it
            }
        }

        // Freeze the rest of it. A stealer is rarely one process: a loader
        // starts it, it runs copies of itself, it has helpers. Freezing only
        // the process that touched the bait leaves the others free to upload,
        // or to un-freeze it.
        let mut also: Vec<String> = Vec::new();
        // (Go's map: sorted here, so what's blocked goes in a fixed order.)
        let mut block_too: BTreeSet<String> = BTreeSet::new();
        if !frozen.is_empty() && v.tier == TIER_CRITICAL && !test {
            // Up from the browser's main process, past the browser itself (it
            // restarts itself to update): its starter by the host policy's
            // rule, then on by the usual one.
            for anc in self.ops.ancestors(freeze_root) {
                if let (true, Some(h)) = (stop_host, &host) {
                    if anc.pid != h.inst.starter && same_image(&anc.image, &h.inst.image) {
                        continue;
                    }
                    if anc.pid == h.inst.starter {
                        if !self.starter_freezable(h, anc.pid, &anc.image) {
                            break;
                        }
                        self.grow(stop_host, anc.pid, &anc.image, &mut frozen, &mut also);
                        if cls.user_writable(&anc.image) && !self.ops.verify(&anc.image).valid {
                            block_too.insert(anc.image.clone());
                        }
                        continue;
                    }
                }
                if !self.part_of_it(&cls, anc.pid, &anc.image) {
                    break;
                }
                self.grow(stop_host, anc.pid, &anc.image, &mut frozen, &mut also);
                if cls.user_writable(&anc.image) && !self.ops.verify(&anc.image).valid {
                    block_too.insert(anc.image.clone());
                }
            }
            if !sig.valid && cls.user_writable(&image) {
                // other running copies of the same unsigned file
                for p in self.ops.running_image(&image) {
                    if p != pid && !frozen.contains(&p) && self.part_of_it(&cls, p, &image) {
                        self.grow(stop_host, p, &image, &mut frozen, &mut also);
                    }
                }
            }
            // doing its work for it (Finder copying for a script)
            for &h in &oa.helpers {
                if frozen.contains(&h) {
                    continue;
                }
                if let Ok(img) = self.ops.image_path(h)
                    && self.touchable(h, &img)
                {
                    self.grow(stop_host, h, &img, &mut frozen, &mut also);
                }
            }
            // the others in a split-up sweep
            for m in &teammates {
                if frozen.contains(&m.pid)
                    || self.ops.create_time(m.pid) != m.create_time
                    || !self.touchable(m.pid, &m.image)
                    || self.is_frozen(m.pid, m.create_time)
                {
                    continue;
                }
                self.grow(stop_host, m.pid, &m.image, &mut frozen, &mut also);
                block_too.insert(m.image.clone());
            }
            block_too.remove(&image);
        }

        let mut a = Alert {
            id: alerts::new_id(now),
            time: Some(now),
            kind: alerts::KIND_READ.to_string(),
            tier: v.tier.clone(),
            verdict: v.clone(),
            learning: learning
                && v.tier != TIER_CRITICAL
                && cfg.responses.get(&v.tier).is_some_and(|r| !r.is_empty()),
            test,
            status: "open".to_string(),
            baits: vec![hit.clone()],
            process: Some(alerts::Process {
                pid,
                image: image.clone(),
                user: oa.user.clone(),
                signature: sig.clone(),
                ..Default::default()
            }),
            ..Default::default()
        };
        a.instant = instant && !frozen.is_empty();
        match access {
            "delete" => a.kind = alerts::KIND_DELETE.to_string(),
            "write" => a.kind = alerts::KIND_WRITE.to_string(),
            "swap" => a.kind = alerts::KIND_CLIPPER.to_string(),
            "mine" => {
                a.kind = alerts::KIND_MINER.to_string();
                if let Some(m) = &oa.mine {
                    a.mine = Some(alerts::Mine {
                        pool: m.pool.clone(),
                        wallet: m.wallet.clone(),
                        agent: m.agent.clone(),
                    });
                }
            }
            _ => {}
        }
        if test {
            a.kind = alerts::KIND_TEST.to_string();
        }
        if config::has(&acts, &ACTION_FREEZE) {
            if !frozen.is_empty() {
                let mut detail = format!("{} process(es) frozen", frozen.len());
                if stop_host {
                    // (config::Action::done reads "frozen: …" as what was frozen.)
                    detail += &format!(
                        ": that whole {} (from its main process, pid {freeze_root})",
                        alerts::browser_name(&image)
                    );
                    if !also.is_empty() {
                        detail += &format!(" and what started it: {}", also.join(", "));
                    }
                    if instant {
                        detail += ", the moment it opened the bait";
                    }
                } else {
                    if instant {
                        detail += " the moment it opened the bait";
                    }
                    if !also.is_empty() {
                        detail += &format!("; with it: {}", also.join(", "));
                    }
                }
                a.add_action(ACTION_FREEZE, None, &detail);
            } else if !can_touch {
                a.add_action(ACTION_FREEZE, Some(&"refused"), "protected system process");
            } else {
                a.add_action(ACTION_FREEZE, Some(&"could not suspend"), "");
            }
        }
        if gone_freeze {
            a.add_action(ACTION_FREEZE, Some(&"it had already exited"), "");
        }
        if latency_ns > 0 {
            a.latency_ms = latency_ns / 1_000_000;
        }
        a.delivery_ms = sub_ns(received, oa.time) / 1_000_000;

        // 5. Forensics while frozen.
        if let Some(p) = a.process.as_mut() {
            self.ops.forensics(pid, p);
            if host.as_ref().is_some_and(|h| h.gone) {
                p.exited = true;
            }
        }

        // 6. Remaining responses.
        let (mut blocked, mut isolated, mut kill_after) = (false, false, false);
        let mut adapters: Vec<String> = Vec::new();
        let mut also_blocked: Vec<String> = Vec::new();
        for act in acts.clone() {
            if act == ACTION_BLOCK_PROGRAM {
                if stop_host {
                    // Not the browser's program: that would cut your own
                    // windows of it, and the stealer's copy is frozen. What
                    // started it is.
                    let mut did = Vec::new();
                    for img in &block_too {
                        if self.ops.block_program(img).is_ok() {
                            also_blocked.push(img.clone());
                            did.push(img.clone());
                        }
                    }
                    if !did.is_empty() {
                        did.sort();
                        a.add_action(
                            act,
                            None,
                            &format!("{}{}", config::STARTER_BLOCKED, did.join(", ")),
                        );
                    }
                    continue;
                }
                if image.is_empty() {
                    a.add_action(act, Some(&"unknown executable"), "");
                    continue;
                }
                let err = self.ops.block_program(&image);
                a.add_action(act, err_of(&err), &image);
                blocked = err.is_ok();
                for img in &block_too {
                    if self.ops.block_program(img).is_ok() {
                        also_blocked.push(img.clone());
                    }
                }
            } else if act == ACTION_KILL {
                if !can_touch {
                    a.add_action(act, Some(&"refused"), "protected system process");
                    continue;
                }
                if !frozen.is_empty() && wants_autopsy(&a, &v, &frozen) {
                    // Ended once the autopsy has saved the evidence: killing
                    // it now would destroy what it collected and where it was
                    // sending.
                    kill_after = true;
                    a.add_action(act, None, "once the evidence was saved");
                    continue;
                }
                let mut err = self.ops.kill_tree(freeze_root);
                if let (true, Some(h)) = (stop_host, &host)
                    && h.freeze_starter
                    && frozen.contains(&h.inst.starter)
                {
                    let err2 = self.ops.kill_tree(h.inst.starter);
                    if err.is_ok() {
                        err = err2;
                    }
                }
                a.add_action(act, err_of(&err), "");
                if err.is_ok() {
                    frozen.clear();
                }
            } else if act == ACTION_ISOLATE {
                let err = self.ops.isolate();
                a.add_action(act, err_of(&err), "");
                isolated = err.is_ok();
            } else if act == ACTION_DISABLE_ADAPTERS {
                let (names, err) = self.ops.disable_adapters();
                a.add_action(
                    act,
                    err.as_ref().map(|e| e as &dyn Display),
                    &names.join(", "),
                );
                adapters = names;
            }
        }

        if v.keep_running {
            let name = alerts::browser_name(&image);
            let mut detail = format!("it's the {name} you're using");
            if blocked {
                detail += &format!("; the internet of every {name} window is cut instead");
            }
            if would_stop {
                a.add_action(ACTION_LEFT_RUNNING, None, &detail);
            }
        }
        describe(&mut a, &v);
        if let (true, Some(h)) = (stop_host, &host) {
            // "Possible stealer: a Chrome started suspended by ghost.exe opened your bait"
            a.title = a.title.replacen(
                &format!(" inside {}: a copy of it", alerts::browser_name(&image)),
                &format!(": {}", h.which()),
                1,
            );
        }
        if v.decoy_owner {
            a.kind = alerts::KIND_DECOY_RETIRED.to_string();
        }
        if v.keep_running {
            let name = alerts::browser_name(&image);
            if blocked {
                a.summary += &format!(
                    ". ABA left it running, since it's the browser you're using, and cut the internet of every {name} window instead"
                );
            } else {
                a.summary += ". ABA left it running: it's the browser you're using";
            }
        }

        let quiet = quietly(&a, &v);
        if quiet {
            a.status = alerts::STATUS_NOTED.to_string();
        }
        let _ = self.ops.update_state(&mut |st| {
            for &p in &frozen {
                let ct = self.ops.create_time(p);
                let img = self.ops.image_path(p).unwrap_or_default();
                st.frozen.push(config::FrozenProcess {
                    pid: p,
                    create_time: ct,
                    image: img,
                    alert_id: a.id.clone(),
                    since: Some(now),
                });
            }
            if blocked && !st.is_blocked(&image) {
                st.blocked.push(config::BlockedProgram {
                    path: image.clone(),
                    alert_id: a.id.clone(),
                    since: Some(now),
                });
            }
            for img in &also_blocked {
                if !st.is_blocked(img) {
                    st.blocked.push(config::BlockedProgram {
                        path: img.clone(),
                        alert_id: a.id.clone(),
                        since: Some(now),
                    });
                }
            }
            if isolated && st.isolation.is_none() {
                st.isolation = Some(config::Isolation {
                    since: Some(now),
                    alert_id: a.id.clone(),
                    method: "wfp".into(),
                });
            }
            if !adapters.is_empty() {
                append_unique(&mut st.disabled_adapters, &adapters);
                if st.isolation.is_none() {
                    st.isolation = Some(config::Isolation {
                        since: Some(now),
                        alert_id: a.id.clone(),
                        method: "adapters".into(),
                    });
                }
            }
            Ok(())
        });
        if let Err(e) = self.ops.save_alert(&a) {
            self.ops.logf(format_args!("save alert: {e:#}"));
        }
        if !test {
            self.touch_count(oa, quiet);
        }
        // Lock them frozen (after they're on record, so the hold is never orphaned).
        if !frozen.is_empty() && !test {
            self.ops.hold(&frozen);
        }

        // The alert is the whole browser instance's, and its starter's: what
        // any of them does next joins it (see join_host, note_after).
        let mut members: BTreeMap<u32, i64> = BTreeMap::from([(pid, create_time)]);
        if let Some(inst) = &host_inst {
            for &p in &inst.pids {
                members.entry(p).or_insert_with(|| self.ops.create_time(p));
            }
            members.insert(inst.main, inst.main_create);
            for &p in &frozen {
                members.entry(p).or_insert_with(|| self.ops.create_time(p));
            }
        }
        let shared: SharedAlert = Arc::new(Mutex::new(a));
        let (after, loud) = {
            let mut g = self.lock();
            let last = Instant::now();
            for (&p, &ct) in &members {
                let inc = g.incident(shared.clone(), ct, last, is_wreck, quiet);
                g.incidents.insert(p, inc);
            }
            g.incidents.retain(|_, inc| inc.last.elapsed() <= WINDOW);
            // What the event log said it did to the bait while this alert was
            // being made.
            let mut after: Option<Alert> = None;
            for p in members.keys() {
                for h in g.later.remove(p).unwrap_or_default() {
                    if let Some(cp) = did(&mut lk(&shared), h) {
                        after = Some(cp);
                    }
                }
            }
            // a quiet read that turned out to be more meanwhile
            let mut loud = false;
            if let Some(after) = after.as_mut()
                && quiet
                && after.kind != alerts::KIND_READ
            {
                loud = true;
                lk(&shared).status = "open".into();
                after.status = "open".into();
                for inc in g.incidents.values_mut() {
                    if Arc::ptr_eq(&inc.alert, &shared) {
                        inc.quiet = false;
                    }
                }
            }
            (after, loud)
        };
        if let Some(after) = &after {
            let _ = self.ops.save_alert(after);
            if loud {
                self.tell(after);
                return;
            }
        }
        // From here on, Go reads the alert it shares; a copy says the same.
        let a = lk(&shared).clone();
        if quiet {
            // It's in the history (`aba alerts`), where it can be trusted
            // from; nobody is interrupted for a program that looks legitimate.
            // (Only someone who asked for every alert on their phone,
            // "Everything" in setup, still gets it there.)
            self.ops.logf(format_args!(
                "alert {}: {image} read {bait_id}, which looks legitimate: noted quietly, no popup",
                a.id
            ));
            if cfg.phone_min_tier == TIER_INFO {
                self.ops.notify_phone(&a);
            }
            return;
        }

        if v.decoy_owner && !test && self.repeat(&image, &bait_id, now_i) {
            // You've been told the decoy goes. It waits for the app to close
            // (see the service's RetireDecoy), and the app reads it again
            // meanwhile: asked once more, not told again.
            self.ops.logf(format_args!(
                "alert {}: repeat of {image} reading its own decoy {bait_id}, not notified again",
                a.id
            ));
            self.ops.retire_decoy(&bait_id, &a.summary);
            return;
        }
        // Script hosts and runtimes are never quieted: the next script could
        // be a different one. Neither are critical alerts.
        if !test
            && a.actions.is_empty()
            && !v.decoy_owner
            && v.tier != TIER_CRITICAL
            && !classify::script_host(&image)
            && self.repeat(&image, &bait_id, now_i)
        {
            // Same program, same bait, nothing done about it: it's in the
            // history, but don't pop up on every launch of an app you haven't
            // marked yet.
            self.ops.logf(format_args!(
                "alert {}: repeat of {image} reading {bait_id}, not notified again",
                a.id
            ));
            return;
        }
        self.ops.notify_desktop(&a);
        if test || v.tier.rank() >= cfg.phone_min_tier.rank() {
            self.ops.notify_phone(&a);
        }
        if v.decoy_owner {
            self.ops.retire_decoy(&bait_id, &a.summary);
        }
        if test {
            // Now, not after the autopsy, which takes a second or two: `aba
            // test` has its alert already, and the next test's request may
            // arrive meanwhile. Clearing later would wipe that one.
            self.ops.clear_test();
        }
        // 7. The autopsy, now that the alert is out: what had it already taken?
        if wants_autopsy(&a, &v, &frozen) {
            let proc_ = a.process.clone().unwrap_or_default();
            let mut c = autopsy::Case {
                alert_id: a.id.clone(),
                test,
                pid,
                image: image.clone(),
                tree: proc_.tree_pids.clone(),
                frozen: frozen.clone(),
                bait_at: oa.time,
                conns: proc_.connections.clone(),
                blocked: a.did(&ACTION_BLOCK_PROGRAM),
                ..Default::default()
            };
            if let Some(sw) = &oa.swap {
                c.wallet = sw.replacement.clone();
            }
            if let Some(m) = &oa.mine {
                c.wallet = m.wallet.clone();
                c.wallet_note = "the wallet it mines for".into();
            }
            let mut procs = vec![pid];
            procs.extend(&frozen);
            procs.extend(&proc_.tree_pids);
            if host.is_none() && !test {
                // A genuine browser frozen for something else (a sweep): its
                // opens of its own data are the browser at work.
                c.own = self.own_apps(&cls, &procs);
            } else if let (true, Some(h)) = (stop_host, &host)
                && !h.inst.created_suspended
            {
                // A browser that had been running as one when something in it
                // went through the fake profile: its opens of its own data
                // can't be told apart from that code's. ("Can't tell", not
                // "read".) One created suspended never ran as a browser:
                // everything it opened, it opened for the stealer.
                c.running = self.own_apps(&cls, &procs);
            }
            let mut kill = Vec::new();
            if kill_after {
                kill.push(freeze_root);
                if let (true, Some(h)) = (stop_host, &host)
                    && h.freeze_starter
                    && frozen.contains(&h.inst.starter)
                {
                    kill.push(h.inst.starter);
                }
            }
            if test {
                run_autopsy(&*self.ops, &shared, c, &[]); // before the test reader is ended below
            } else {
                let (ops, shared) = (self.ops.clone(), shared.clone());
                std::thread::spawn(move || run_autopsy(&*ops, &shared, c, &kill));
            }
        }
        if test {
            let _ = self.ops.kill_tree(pid);
            // The test reader is gone: don't leave it on the frozen list.
            let _ = self.ops.update_state(&mut |st| {
                st.frozen.retain(|f| f.alert_id != a.id);
                Ok(())
            });
        }
        self.ops.logf(format_args!(
            "alert {}: {} [{}] actions={} latency={}ms (delivery {}ms)",
            a.id,
            a.title,
            a.tier,
            a.actions.len(),
            a.latency_ms,
            a.delivery_ms
        ));
    }

    /// Freezes root (running img) with a critical reader, and says so in also.
    fn grow(
        &self,
        stop_host: bool,
        root: u32,
        img: &str,
        frozen: &mut Vec<u32>,
        also: &mut Vec<String>,
    ) {
        if stop_host && frozen.contains(&root) {
            // The instant path froze it already, with the browser.
            also.push(format!("{} (pid {root})", gofs::base(img)));
            return;
        }
        let more = self.ops.suspend_more(root, frozen);
        if !more.is_empty() {
            frozen.extend(more);
            also.push(format!("{} (pid {root})", gofs::base(img)));
        }
    }

    /// noteAfter records what a program already caught inside its open of a
    /// bait went on to do to it. Windows doesn't always say what an open
    /// asked for, so a program caught there is reported as having opened the
    /// bait. The event log, a moment later, says when it overwrote or deleted
    /// it: then the alert says so, because that's ransomware or a wiper, not a
    /// stealer.
    fn note_after(&self, oa: &Access) {
        let access = match oa.op {
            // Another bait it (or another process of the browser instance
            // it's part of) read: listed in the same alert.
            Op::Read => "read",
            Op::Write => "write",
            Op::Delete => "delete",
            _ => return,
        };
        let Some(bait_id) = self.is_bait(&oa.path) else {
            return;
        };
        if !self
            .quiet_access(&oa.image, oa.pid, &bait_id, &oa.path)
            .1
            .is_empty()
        {
            // The genuine app writing its own folder, the decoy it moved
            // into: not ransomware (see probe.rs).
            return;
        }
        let (cp, loud) = {
            let mut g = self.lock();
            let hit = BaitHit {
                id: bait_id.clone(),
                name: g.bait_names.get(&bait_id).cloned().unwrap_or_default(),
                path: oa.path.clone(),
                access: access.to_string(),
                time: oa.time,
            };
            let Some(inc) = g.incidents.get(&oa.pid) else {
                // Its alert isn't on record yet: kept for when it is (see handle).
                if g.later.len() > 256 {
                    g.later.clear();
                }
                let l = g.later.entry(oa.pid).or_default();
                if l.len() < 16 {
                    l.push(hit);
                }
                return;
            };
            let (alert, inc_quiet) = (inc.alert.clone(), inc.quiet);
            let (was, cp) = {
                let mut a = lk(&alert);
                let was = a.kind.clone();
                (was, did(&mut a, hit))
            };
            let Some(mut cp) = cp else {
                return;
            };
            let mut loud = false;
            if inc_quiet && cp.kind != alerts::KIND_READ {
                // Noted quietly as a read; it went on to overwrite or delete
                // the bait: that you hear about.
                loud = true;
                lk(&alert).status = "open".into();
                cp.status = "open".into();
                for x in g.incidents.values_mut() {
                    if Arc::ptr_eq(&x.alert, &alert) {
                        x.quiet = false;
                    }
                }
            }
            // You were told about a stealer, and it's ransomware or a wiper:
            // what to do about it differs, so you're told again (the popup you
            // saw and the alert on record say the same thing).
            loud = loud || cp.kind != was;
            (cp, loud)
        };
        let _ = self.ops.save_alert(&cp);
        if loud {
            self.tell(&cp);
        }
    }

    /// partOfIt reports whether a process related to a critical reader (the
    /// program that started it, another copy of it) should be frozen with
    /// it: it would be critical itself if it had read the bait. A terminal
    /// you typed the command into is; Explorer, a signed launcher or anything
    /// elevated isn't.
    fn part_of_it(&self, cls: &Classifier, pid: u32, image: &str) -> bool {
        if image.is_empty()
            || !self.touchable(pid, image)
            || !self.ops.user_session(pid)
            || self.ops.elevated(pid)
            || self.ops.is_self(image)
        {
            return false;
        }
        let v = cls.r#final(
            image,
            pid,
            &classify::Bait::default(),
            &self.ops.verify(image),
        );
        !v.ignored && v.tier == TIER_CRITICAL
    }

    /// isFrozen reports whether pid is already on record as frozen (freezing
    /// it again would stack a second suspension).
    fn is_frozen(&self, pid: u32, create_time: i64) -> bool {
        let mut found = false;
        let _ = self.ops.update_state(&mut |st| {
            found = found
                || st
                    .frozen
                    .iter()
                    .any(|f| f.pid == pid && f.create_time == create_time);
            Ok(())
        });
        found
    }

    /// joinTeam records that pid read baitID and, when the programs that read
    /// baits lately went through sweepApps different apps' data between them
    /// (and there's more than one of them), returns those apps and programs.
    /// One program doing that alone is an ordinary sweep (see touch).
    fn join_team(
        &self,
        pid: u32,
        bait_id: &str,
        image: &str,
        now: Instant,
    ) -> Option<(Vec<String>, Vec<TeamRead>)> {
        let ct = self.ops.create_time(pid);
        let unit = sweep_unit(bait_id);
        let mut g = self.lock();
        g.team
            .retain(|r| now.saturating_duration_since(r.at) < WINDOW);
        let known = g.team.iter().any(|r| {
            r.pid == pid && r.unit == unit && (r.create_time == ct || ct == 0 || r.create_time == 0)
        });
        if !known {
            g.team.push(TeamRead {
                pid,
                create_time: ct,
                unit,
                image: image.to_string(),
                at: now,
            });
        }
        let mut units: Vec<String> = Vec::new();
        let mut members: Vec<TeamRead> = Vec::new();
        for r in &g.team {
            if !units.contains(&r.unit) {
                units.push(r.unit.clone());
            }
            if !members.iter().any(|m| m.pid == r.pid) {
                members.push(r.clone());
            }
        }
        if units.len() < SWEEP_APPS || members.len() < 2 {
            return None;
        }
        units.sort();
        Some((units, members))
    }

    /// teamVerdict is the critical verdict for a reader that's part of a
    /// sweep split over several programs.
    fn team_verdict(&self, v: &Verdict, units: &[String], programs: usize) -> Verdict {
        let names = self.unit_names(units);
        let who = if programs > 1 {
            format!("{programs} programs")
        } else {
            "Several programs".to_string()
        };
        let why = format!(
            "{who} together read the data of {} different apps within {} minutes ({}), this one among them: a stealer splitting its work up so that no single program looks like one",
            units.len(),
            WINDOW.as_secs() / 60,
            names.join(", ")
        );
        Verdict {
            tier: TIER_CRITICAL,
            swept: units.to_vec(),
            evasion: v.evasion,
            reasons: prepend(why, &v.reasons),
            ..Default::default()
        }
    }

    /// touchCount counts oa once: Windows reports one open several times.
    fn touch_count(&self, oa: &Access, quiet: bool) {
        let t = oa.time.unwrap_or_else(Local::now);
        let key = format!("{}|{}|{}", oa.pid, oa.path.to_lowercase(), t.timestamp());
        {
            let mut g = self.lock();
            if g.counted.len() > 4096 {
                g.counted.clear();
            }
            if !g.counted.insert(key) {
                return;
            }
        }
        self.ops.touched(t, quiet);
    }

    /// touch records that pid opened baitID and returns every sweep unit (see
    /// sweep_unit) it opened within the window, this one included.
    fn touch(&self, pid: u32, bait_id: &str, now: Instant) -> Vec<String> {
        let ct = self.ops.create_time(pid);
        let mut g = self.lock();
        record(&mut g.touched, pid, ct, sweep_unit(bait_id), now)
    }

    /// SweepSuspect returns which of pids (programs paused inside an open of
    /// path) would complete a sweep by opening it: the one that already read
    /// two other apps' data within the window. Instant freeze normally
    /// identifies the opener by letting the open go through and seeing who
    /// wakes, so a quick sweeper got the third app's data (and could even
    /// exit) before it was frozen. With a suspect known, it's decided while
    /// the open is still paused. 0 if none, or more than one.
    pub fn sweep_suspect(&self, path: &str, pids: &[u32]) -> u32 {
        let now = Instant::now();
        let (hit, hit_ct, n) = {
            let g = self.lock();
            let Some(bait_id) = g.index.get(&paths::key(path)) else {
                return 0;
            };
            let unit = sweep_unit(bait_id);
            let (mut hit, mut hit_ct, mut n) = (0u32, 0i64, 0);
            for &pid in pids {
                let Some(sw) = g.touched.get(&pid) else {
                    continue;
                };
                if pid == self.self_pid {
                    continue;
                }
                let others = sw
                    .baits
                    .iter()
                    .filter(|(u, t)| **u != unit && now.saturating_duration_since(**t) < WINDOW)
                    .count();
                if others + 1 >= SWEEP_APPS {
                    (hit, hit_ct) = (pid, sw.create_time);
                    n += 1;
                }
            }
            (hit, hit_ct, n)
        };
        if n != 1 {
            return 0;
        }
        let ct = self.ops.create_time(hit);
        if ct != 0 && hit_ct != 0 && ct != hit_ct {
            return 0; // the PID was reused by another process
        }
        if !self.sweepable(hit) {
            return 0; // an admin tool or a service: its reads aren't a sweep
        }
        hit
    }

    /// sweepable: a sweep only counts for ordinary programs in a user
    /// session. Services and admin tools (backup, antivirus) are out of reach
    /// of a user-level stealer, and `aba test` is a test.
    fn sweepable(&self, pid: u32) -> bool {
        if self.ops.pending_test().is_some_and(|t| t.pid == pid) {
            return false;
        }
        if !self.user_session(pid) {
            return false;
        }
        // Once it has exited its elevation can't be checked; it's judged by
        // what it read.
        self.ops.create_time(pid) == 0 || !self.ops.elevated(pid)
    }

    /// userSession reports whether pid is an ordinary user's program rather
    /// than a Windows service. While it runs, its session says so. A fast
    /// reader (or a stealer that grabs everything and quits) may be gone by
    /// the time the audit event arrives; then the account it read as, from
    /// that event, says so.
    fn user_session(&self, pid: u32) -> bool {
        user_session_of(&*self.ops, &self.sids, pid)
    }

    fn unit_names(&self, units: &[String]) -> Vec<String> {
        let g = self.lock();
        units
            .iter()
            .map(|id| {
                if id == FILES_UNIT {
                    return "your password/recovery files".to_string();
                }
                match g.bait_names.get(id) {
                    Some(n) if !n.is_empty() => n.clone(),
                    _ => id.clone(),
                }
            })
            .collect()
    }

    /// wreck records that pid opened the document bait at path to change it,
    /// and returns the folders it has done that in within the window. Only
    /// your documents count (the files in your Desktop, Documents and home
    /// folder): that's where ransomware goes, and nothing legitimate rewrites
    /// files it didn't make in one folder after another. An app's own data
    /// doesn't count: the app, a cleaner or a sync client rewrites that all
    /// the time. Deletes are only counted for a script host (see handle): you
    /// delete files in several folders in Explorer, and a sync client moves
    /// them, all the time.
    fn wreck(&self, pid: u32, bait_id: &str, path: &str, now: Instant) -> Vec<String> {
        if sweep_unit(bait_id) != FILES_UNIT {
            return Vec::new();
        }
        let ct = self.ops.create_time(pid);
        let dir = gofs::dir(path).to_lowercase();
        let mut g = self.lock();
        record(&mut g.wrecked, pid, ct, dir, now)
    }

    /// sweepVerdict turns a verdict into a critical one: the reader went
    /// through several apps' data.
    fn sweep_verdict(&self, v: &Verdict, swept: &[String]) -> Verdict {
        let names = self.unit_names(swept);
        let why = format!(
            "it read the data of {} different apps within {} minutes ({}): stealers sweep everything, real apps only touch their own",
            swept.len(),
            WINDOW.as_secs() / 60,
            names.join(", ")
        );
        Verdict {
            tier: TIER_CRITICAL,
            swept: swept.to_vec(),
            reasons: prepend(why, &v.reasons),
            ..Default::default()
        }
    }

    fn repeat(&self, image: &str, bait_id: &str, now: Instant) -> bool {
        let key = format!("{}|{bait_id}", image.to_lowercase());
        let mut g = self.lock();
        if let Some(last) = g.seen.get(&key)
            && now.saturating_duration_since(*last) < REPEAT_WINDOW
        {
            return true;
        }
        g.seen.insert(key, now);
        false
    }

    /// SystemAlert raises an alert not tied to a reader (tamper, missing
    /// bait, retirement).
    pub fn system_alert(
        &self,
        kind: &str,
        tier: Tier,
        title: &str,
        summary: &str,
        hits: Vec<BaitHit>,
    ) -> Alert {
        let now = Local::now();
        let a = Alert {
            id: alerts::new_id(now),
            time: Some(now),
            kind: kind.to_string(),
            tier: tier.clone(),
            title: title.to_string(),
            summary: summary.to_string(),
            baits: hits,
            status: "open".to_string(),
            verdict: Verdict {
                tier: tier.clone(),
                reasons: vec![summary.to_string()],
                ..Default::default()
            },
            ..Default::default()
        };
        let _ = self.ops.save_alert(&a);
        self.ops.notify_desktop(&a);
        let min = self
            .lock()
            .cfg
            .as_ref()
            .map_or(TIER_WARN, |c| c.phone_min_tier.clone());
        if tier.rank() >= min.rank() {
            self.ops.notify_phone(&a);
        }
        a
    }
}

/// Records key for pid in a sweep map (touched or wrecked), forgetting stale
/// processes, and returns every key it has within the window, sorted.
fn record(
    m: &mut HashMap<u32, Sweep>,
    pid: u32,
    ct: i64,
    key: String,
    now: Instant,
) -> Vec<String> {
    m.retain(|_, sw| {
        sw.baits
            .values()
            .any(|t| now.saturating_duration_since(*t) < WINDOW)
    });
    // A different process that reuses the PID starts afresh. (ct is 0 once
    // the process has exited: its late audit events still count.)
    let sw = m.entry(pid).or_insert_with(|| Sweep {
        create_time: ct,
        baits: HashMap::new(),
    });
    if ct != 0 && sw.create_time != 0 && sw.create_time != ct {
        *sw = Sweep {
            create_time: ct,
            baits: HashMap::new(),
        };
    }
    if sw.create_time == 0 {
        sw.create_time = ct;
    }
    sw.baits.insert(key, now);
    let mut ids: Vec<String> = sw
        .baits
        .iter()
        .filter(|(_, t)| now.saturating_duration_since(**t) < WINDOW)
        .map(|(k, _)| k.clone())
        .collect();
    ids.sort();
    ids
}

fn user_session_of(ops: &dyn Ops, sids: &Mutex<HashMap<u32, String>>, pid: u32) -> bool {
    if ops.user_session(pid) {
        return true;
    }
    if ops.create_time(pid) != 0 {
        return false; // running, in session 0
    }
    let sid = lk(sids).get(&pid).cloned().unwrap_or_default();
    !sid.is_empty() && !procinfo::service_account(&sid)
}

/// did adds to alert a what its program went on to do to a bait (hit: a
/// write or a delete), and returns a copy to save. An alert about a read
/// becomes one about what was done to the file.
fn did(a: &mut Alert, hit: BaitHit) -> Option<Alert> {
    if hit.access == "read" {
        return add_hit(a, hit);
    }
    if a.baits
        .iter()
        .any(|h| eq_fold(&h.path, &hit.path) && h.access == hit.access)
    {
        return None;
    }
    let delete = hit.access == "delete";
    a.baits.push(hit);
    if a.kind == alerts::KIND_READ && !a.test {
        let (mut what, mut to, mut threat) =
            ("overwrote".to_string(), "overwrite", "Possible ransomware");
        a.kind = alerts::KIND_WRITE.to_string();
        if delete {
            (what, to, threat) = (
                "deleted".to_string(),
                "delete",
                "Possible wiper or ransomware",
            );
            a.kind = alerts::KIND_DELETE.to_string();
        }
        if a.instant {
            // Frozen inside that open: the event log says what it asked for,
            // it never got to do it (the same words as describe's).
            what = format!("went to {to}");
        }
        if a.tier == TIER_CRITICAL {
            a.title = format!("{threat}: {} {what} your bait", a.exe_name());
        } else {
            a.title = format!("{} {what} a bait", a.exe_name());
        }
        a.verdict.reasons.push(format!(
            "it went on to {to} the bait: that's what ransomware and wipers do to a file, not what a stealer does"
        ));
    }
    Some(a.clone())
}

/// wantsAutopsy: a program caught as a stealer or clipper (or `aba test`'s),
/// or anything frozen, gets looked into. A warning about a program that's
/// still running free doesn't: it's no verdict that it stole anything.
///
/// Nor does the browser you're using that was left running
/// (classify::Verdict::keep_running): it reads your real cookies and
/// passwords all day, so the autopsy would announce a theft that is only
/// your browser at work.
fn wants_autopsy(a: &Alert, v: &Verdict, frozen: &[u32]) -> bool {
    if a.process.is_none() || v.decoy_owner || v.ignored || v.keep_running {
        return false;
    }
    if ![
        alerts::KIND_READ,
        alerts::KIND_WRITE,
        alerts::KIND_DELETE,
        alerts::KIND_CLIPPER,
        alerts::KIND_MINER,
        alerts::KIND_TEST,
    ]
    .contains(&a.kind.as_str())
    {
        return false;
    }
    v.tier == TIER_CRITICAL || !frozen.is_empty() || a.test
}

/// autopsy runs the autopsy of a's program and adds what it found to a.
/// kill are processes to end (with what they started) once it's done: the
/// configured response waited for the evidence.
fn run_autopsy(ops: &dyn Ops, a: &SharedAlert, c: autopsy::Case, kill: &[u32]) {
    let (id, test) = (c.alert_id.clone(), c.test);
    let r = catch_unwind(AssertUnwindSafe(|| {
        let Some(res) = ops.autopsy(c) else {
            return;
        };
        let read = res.answer == alerts::ANSWER_READ;
        let cp = {
            let mut a = lk(a);
            a.autopsy = Some(res);
            a.clone()
        };
        if let Err(e) = ops.save_alert(&cp) {
            ops.logf(format_args!("save alert {} with its autopsy: {e:#}", cp.id));
        }
        if read && !test {
            ops.notify_autopsy(&cp);
        }
    }));
    if let Err(p) = r {
        let msg = p
            .downcast_ref::<&str>()
            .map(|s| s.to_string())
            .or_else(|| p.downcast_ref::<String>().cloned())
            .unwrap_or_default();
        ops.logf(format_args!("PANIC in the autopsy of {id}: {msg}"));
    }
    for &k in kill {
        if let Err(e) = ops.kill_tree(k) {
            ops.logf(format_args!(
                "alert {id}: ending pid {k} after the autopsy: {e:#}"
            ));
        }
    }
}

/// filesUnit stands for all the plain-file baits together (passwords.txt on
/// the Desktop, in Documents…).
const FILES_UNIT: &str = "files";

/// sweepUnit is what a bait counts as in a sweep. Plain files in your folders
/// all count as one: OneDrive, a backup or zipping up Documents legitimately
/// reads them all. Each app's data (a browser, Discord, a wallet) counts on
/// its own: nothing but a backup of AppData or a stealer goes through those.
fn sweep_unit(bait_id: &str) -> String {
    match baits::by_id(bait_id) {
        Some(s) if s.kind == baits::KIND_FILE => FILES_UNIT.to_string(),
        _ => bait_id.to_string(),
    }
}

/// wreckFolders is how many different folders a program must rewrite baits
/// in, within the window, to be stopped as ransomware whatever it is.
const WRECK_FOLDERS: usize = 2;

/// wreckVerdict turns a verdict into a critical one: the program rewrote
/// files of yours in several folders (access "write"), or a script deleted
/// them there ("delete").
fn wreck_verdict(v: &Verdict, dirs: &[String], access: &str) -> Verdict {
    let names: Vec<String> = dirs.iter().map(|d| gofs::base(d)).collect();
    let (did, moral) = if access == "delete" {
        (
            "deleted",
            "a wiper, or ransomware removing what it has encrypted a copy of, goes through everything it finds",
        )
    } else {
        (
            "went to overwrite",
            "ransomware and wipers rewrite everything they find, real programs only change what you open in them",
        )
    };
    let why = format!(
        "it {did} files of yours in {} different folders within {} minutes ({}): {moral}",
        dirs.len(),
        WINDOW.as_secs() / 60,
        names.join(", ")
    );
    Verdict {
        tier: TIER_CRITICAL,
        reasons: prepend(why, &v.reasons),
        ..Default::default()
    }
}

/// repeatWindow is how long a no-action alert for the same program and bait
/// stays quiet after its first notification.
const REPEAT_WINDOW: Duration = Duration::from_secs(12 * 60 * 60);

fn describe(a: &mut Alert, v: &Verdict) {
    let exe = a.exe_name();
    let (mut what, threat) = match a.kind.as_str() {
        alerts::KIND_DELETE => ("deleted", "Possible wiper or ransomware"),
        alerts::KIND_WRITE => ("changed", "Possible ransomware"),
        _ => ("read", "Possible stealer"),
    };
    if a.instant {
        // Caught inside the open: what it asked to do, not what it did.
        what = match a.kind.as_str() {
            alerts::KIND_DELETE => "went to delete",
            alerts::KIND_WRITE => "went to overwrite",
            _ => "opened",
        };
    }
    let first_access = a.baits.first().map(|b| b.access.as_str()).unwrap_or("");
    a.title = if a.test && first_access == "swap" {
        format!("Test detection: {exe} was caught swapping a wallet address on the clipboard")
    } else if a.kind == alerts::KIND_CLIPPER {
        format!("Clipper caught: {exe} swapped a wallet address on your clipboard")
    } else if a.test && first_access == "mine" {
        format!("Test detection: {exe} was caught trying to mine at ABA's fake pool")
    } else if a.kind == alerts::KIND_MINER {
        format!(
            "Crypto miner caught: {exe} tried to mine on your {}",
            platform::PC
        )
    } else if a.test && a.instant {
        format!("Test detection: {exe} was frozen the moment it opened a bait")
    } else if a.test {
        format!("Test detection: {exe} read a bait")
    } else if v.decoy_owner && v.host {
        format!(
            "{} made a fake profile's folder its own: ABA moved the fake profile",
            alerts::browser_name(&exe)
        )
    } else if v.decoy_owner {
        format!("{exe} is installed: retiring its decoy")
    } else if v.keep_running {
        let mut t = format!(
            "Something inside your {} {what} a bait",
            alerts::browser_name(&exe)
        );
        if a.did(&ACTION_BLOCK_PROGRAM) {
            t += ": its internet is cut";
        }
        t
    } else if v.host && v.tier == TIER_CRITICAL {
        // (The browser itself is named by what gave it away: see handle.)
        if a.process.as_ref().is_some_and(|p| p.exited) {
            format!(
                "{threat} inside {}: a copy of it that exited at once {what} your bait",
                alerts::browser_name(&exe)
            )
        } else {
            format!(
                "{threat} inside {}: a copy of it {what} your bait",
                alerts::browser_name(&exe)
            )
        }
    } else if v.tier == TIER_CRITICAL {
        format!("{threat}: {exe} {what} your bait")
    } else if v.tier == TIER_WARN {
        format!("{exe} {what} a bait")
    } else {
        format!("{exe} {what} a bait (looks legitimate)")
    };
    if let Some(r) = v.reasons.first() {
        a.summary = r.clone();
    }
    if a.instant {
        a.summary = format!(
            "Caught the moment it opened the bait (instant freeze). {}",
            a.summary
        );
    }
}

/// ClipboardBait is the bait ID of the fake wallet address ABA puts on the
/// clipboard (module clipbait). It's not a file, so it's never in the index.
pub const CLIPBOARD_BAIT: &str = "clipboard";

const CLIPBOARD_BAIT_NAME: &str = "Clipboard (a fake wallet address)";

/// swapVerdict: a program replaced ABA's fake wallet address with another
/// address. Nothing legitimate does that, whatever it is and whoever signed
/// it, so it's critical; no rule makes it otherwise.
fn swap_verdict(sw: &detect::Swap) -> Verdict {
    let why = if sw.replacement.is_empty() {
        "it wiped the wallet address ABA put on the clipboard the moment it appeared, and did it again each time: a clipper that tried to swap in its own address"
    } else {
        "it replaced the wallet address ABA put on the clipboard with a different one: that's a clipper, malware that makes whatever you paste into your wallet send the money to the attacker"
    };
    let mut reasons = vec![why.to_string()];
    if !sw.how.is_empty() {
        reasons.push(format!("how ABA knows it was this program: {}", sw.how));
    }
    if !sw.replacement.is_empty() {
        reasons.push(format!(
            "the address it swapped in (the attacker's): {}",
            sw.replacement
        ));
    }
    if sw.keyed {
        reasons.push(format!("the bait address: {} (a real one, whose key ABA holds: anything sent to it isn't lost, see `aba clipboard key`)", sw.bait));
    } else {
        reasons.push(format!(
            "the bait address: {} (invalid on purpose: no wallet accepts it)",
            sw.bait
        ));
    }
    Verdict {
        tier: TIER_CRITICAL,
        reasons,
        ..Default::default()
    }
}

/// MinerTrap is the bait ID of the miner trap's fake mining pool (module
/// minertrap). Like the clipboard bait, it's not a file.
pub const MINER_TRAP: &str = "miners";

/// Go: "Mining pool (ABA's fake one on this " + platform.PC + ")".
pub const MINER_TRAP_NAME: &str = "Mining pool (ABA's fake one on this PC)";

/// MinePlace is the pool a miner wanted, for the alert: "pool.example.org:443".
pub fn mine_place(m: Option<&detect::Mine>) -> String {
    let Some(m) = m else {
        return "a mining pool".into();
    };
    match (m.pool.is_empty(), m.port != 0) {
        (true, true) => format!("a mining pool (port {})", m.port),
        (true, false) => "a mining pool".into(),
        (false, true) => format!("{}:{}", m.pool, m.port),
        (false, false) => m.pool.clone(),
    }
}

/// mineVerdict: a program logged in to mine at the fake pool the miner trap
/// runs on this PC. Only a miner does that, so it's critical, whatever the
/// program is and whoever signed it; no rule makes it otherwise. (Someone who
/// mines on purpose is told how to turn the trap off.)
fn mine_verdict(m: Option<&detect::Mine>, image: &str, system: bool) -> Verdict {
    let none = detect::Mine::default();
    let m = m.unwrap_or(&none);
    let pc = platform::PC;
    let pool = if m.pool.is_empty() {
        "a mining pool".to_string()
    } else {
        format!("a mining pool ({})", m.pool)
    };
    let mut reasons = vec![format!(
        "it tried to mine cryptocurrency on this {pc}: it connected to {pool}, which ABA's miner trap points at a fake one on this {pc}, and logged in to mine. Hidden miners use your {pc} to make money for someone else"
    )];
    if system && !image.is_empty() {
        let name = gofs::base(image);
        let os = platform::os_name();
        let own = if os.ends_with('s') {
            format!("{os}'")
        } else {
            format!("{os}'s")
        };
        reasons.push(format!("{name} is part of {os}, and {own} own programs never mine: something is running a miner inside it (malware does that to hide)"));
    }
    if !m.wallet.is_empty() {
        reasons.push(format!("the wallet it mines for: {}", m.wallet));
    }
    if !m.agent.is_empty() {
        reasons.push(format!("the miner says it is: {}", m.agent));
    }
    if !m.pass.is_empty() && m.pass != "x" {
        reasons.push(format!("the password it gave the pool: {}", m.pass));
    }
    if !m.pool.is_empty() && m.pool_sure {
        let enc = if m.tls { ", encrypted" } else { "" };
        reasons.push(format!(
            "the pool it asked for: {} (port {}{enc})",
            m.pool, m.port
        ));
    } else if !m.pool.is_empty() {
        reasons.push(format!(
            "the pool it most likely wanted: {}, looked up just before (port {})",
            m.pool, m.port
        ));
    }
    reasons.push(format!(
        "whatever started it may still be on this {pc} and start it again: run a full antivirus scan"
    ));
    reasons.push(format!("nothing reached the real pool, and ABA sent nothing anywhere: the pool it reached is ABA's fake one, on this {pc}"));
    if !m.wallet.is_empty() {
        reasons.push(
            "you can report the wallet to the pool: pools block wallets that malware mines for"
                .into(),
        );
    }
    reasons.push("mining on purpose? Then this is your own miner, caught by ABA's miner trap: turn the trap off with `aba miners off`, then let the program go (answer this alert \"It's mine\", or `aba resume` with its number)".into());
    Verdict {
        tier: TIER_CRITICAL,
        reasons,
        ..Default::default()
    }
}

/// without is acts minus drop.
fn without(acts: &[Action], drop: &[Action]) -> Vec<Action> {
    acts.iter()
        .filter(|a| !config::has(drop, a))
        .cloned()
        .collect()
}

fn append_unique(xs: &mut Vec<String>, add: &[String]) {
    for a in add {
        if !xs.iter().any(|x| eq_fold(x, a)) {
            xs.push(a.clone());
        }
    }
}

/// ProcessDetails is the default Forensics implementation.
pub fn process_details(pid: u32, p: &mut alerts::Process) {
    if !procinfo::alive(pid, 0) {
        p.exited = true;
    }
    p.command_line = procinfo::command_line(pid).unwrap_or_default();
    p.dir = procinfo::working_dir(pid);
    if let Ok(snap) = procinfo::snapshot() {
        p.parents = procinfo::parent_chain(&snap, pid, 4);
        p.tree_pids = procinfo::tree(&snap, pid);
    }
    let pids = if p.tree_pids.is_empty() {
        vec![pid]
    } else {
        p.tree_pids.clone()
    };
    p.connections = procinfo::connections(&pids).unwrap_or_default();
    if !p.image.is_empty() {
        p.sha256 = procinfo::file_sha256(&p.image).unwrap_or_default();
    }
    let files = origin_candidates(p);
    let refs: Vec<&str> = files.iter().map(String::as_str).collect();
    p.origin = origin::find(&refs);
}

/// originCandidates are the files whose download mark says where this came
/// from: the script a runtime runs, the program itself, then what started it
/// (a downloaded installer that unpacked the stealer into Temp).
fn origin_candidates(p: &alerts::Process) -> Vec<String> {
    let mut files = Vec::new();
    if classify::script_host(&p.image) {
        let (s, _) = classify::dropped_script(&p.command_line);
        if !s.is_empty() {
            files.push(s);
        }
    }
    files.push(p.image.clone());
    for par in &p.parents {
        if !par.exited && !par.image.is_empty() {
            files.push(par.image.clone());
        }
    }
    files
}
