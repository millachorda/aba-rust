//! Package service is the always-on SYSTEM service: it hears about bait
//! accesses, runs the response engine, and keeps baits healthy (Go:
//! `internal/service`).
//!
//! This file, health.rs and updater.rs are the same on every operating system:
//! loading the configuration, running the engine and giving it its Ops, the
//! health check, phone alerts, updates. service_windows.rs has what isn't: how
//! the program runs as a service there, and how it notices a bait being opened
//! (which it reports through the main loop's channel, or `decide_open` while
//! the opener is held: see module detect).
//!
//! Go's goroutines are threads here, and its `context.Context` is a [`Flag`]
//! (an `AtomicBool` with a condition variable, so waits wake at once). The
//! engine holds its Ops (`SvcOps`) strongly and the server holds the engine,
//! so `SvcOps` and every callback handed to a watcher hold the server weakly.

mod browser_windows;
mod clipboard_windows;
mod closed_run;
mod health;
mod miners_windows;
mod netshield_run;
mod profiles;
mod recorder;
mod retire;
mod service_windows;
mod undo_run;
mod updater;

#[cfg(test)]
mod retire_test;
#[cfg(test)]
mod service_test;

pub use service_windows::run;

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::fs;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, sync_channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::thread;
use std::time::{Duration, Instant, UNIX_EPOCH};

use anyhow::Context;
use chrono::{DateTime, Local};

use crate::alerts::{self, Alert};
use crate::config::{self, Config, Secrets};
use crate::detect::{Access, Op};
use crate::engine::{self, Engine, Ops, TestRequest};
use crate::logx::Logger;
use crate::notify::{self, DialCache};
use crate::provenance::{self, Provenance};
use crate::{autopsy, baits, gofs, gojson, instant, logf, netguard, netrec, paths, procinfo};
use crate::{evtlog, recorder as rec, session, svcctl};

static VERSION: OnceLock<String> = OnceLock::new();

/// Go: `service.Version = Version` (the CLI sets it once, before `run`).
pub fn set_version(v: &str) {
    let _ = VERSION.set(v.to_string());
}

/// Go's `service.Version`: "dev" until `set_version`.
pub fn version() -> &'static str {
    VERSION.get().map_or("dev", String::as_str)
}

fn lk<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// A one-way flag others can wait on: Go's `context` (cancelled) and its
/// `close(ch)` latches (`listening`, `ready`).
#[derive(Default)]
pub(crate) struct Flag {
    on: AtomicBool,
    mu: Mutex<()>,
    cv: Condvar,
}

impl Flag {
    fn set(&self) {
        let _g = lk(&self.mu);
        self.on.store(true, Ordering::SeqCst);
        self.cv.notify_all();
    }

    fn is_set(&self) -> bool {
        self.on.load(Ordering::SeqCst)
    }

    /// For the APIs that take Go's ctx as an `&AtomicBool`.
    fn atomic(&self) -> &AtomicBool {
        &self.on
    }

    /// Waits up to d for the flag; reports whether it's set. Go's
    /// `sleep(ctx, d)` and `select { case <-ch: case <-time.After(d): }`.
    fn wait(&self, d: Duration) -> bool {
        let end = Instant::now() + d;
        let mut g = lk(&self.mu);
        while !self.is_set() {
            let now = Instant::now();
            if now >= end {
                return false;
            }
            g = self
                .cv
                .wait_timeout(g, end - now)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
        true
    }
}

/// What the main loop hears.
enum Msg {
    /// A bait access a watcher reports after the fact (see module detect).
    Access(Box<Access>),
    /// Look at the context (it was cancelled) and at the CLI's signals.
    Wake,
}

/// What the service keeps under `mu` (Go's fields guarded by `s.mu`).
#[derive(Default)]
struct Inner {
    cfg: Option<Arc<Config>>,
    secrets: Option<Secrets>,
    dial: Option<Arc<DialCache>>,
    /// warnings raised lately, so each is raised once
    said: HashMap<String, Instant>,
    /// retire_later: decoys to retire once their genuine app has closed (bait
    /// ID -> why). Their files are the app's open profile meanwhile.
    retire_later: HashMap<String, String>,
    w: service_windows::Watchers,
}

pub(crate) struct Server {
    me: Weak<Server>,
    log: Arc<Logger>,
    eng: Engine,
    mu: Mutex<Inner>,
    pub_mu: Mutex<()>,
    cli_exe: String,
    self_exe: String,
    /// bait accesses and CLI signals for the main loop (Go: s.accesses, ctl)
    tx: SyncSender<Msg>,
    /// what the CLI told the service, not yet handled (Go: ctl, 4 slots)
    ctl: Mutex<Vec<svcctl::Signal>>,
    rx: Mutex<Option<Receiver<Msg>>>,
    /// set once bait accesses are being heard (the event-log subscription is live)
    listening: Flag,
    /// set when the service is protecting (reported to the operating system)
    ready: Flag,

    // Windows' way of noticing bait opens: service_windows.rs.
    watch: Arc<instant::Watcher>,
    sub: Mutex<Option<Arc<evtlog::Subscription>>>,

    // The flight recorder: recorder.rs.
    rec: Arc<rec::Recorder>,
    /// one sync at a time; when the stores were last found fully watched
    rec_mu: Mutex<Option<DateTime<Local>>>,
    /// why the recorder can't watch anything at all ("" if it can). Always ""
    /// on Windows: only the macOS and Linux watchers can fail to start.
    rec_why: String,
    net_rec: Arc<netrec::Record>,
    net: Mutex<Option<(Arc<Flag>, thread::JoinHandle<()>)>>,

    // Go's package globals.
    hash_cache: Mutex<HashMap<String, String>>,
    self_hash: OnceLock<(String, String)>,
    clip_guards: Mutex<HashMap<u32, clipboard_windows::ClipGuard>>,
    miners: Mutex<miners_windows::Miners>,
    miners_fetching: AtomicBool,
    /// one catch at a time through the engine, so repeats join one alert
    miners_caught: Mutex<()>,
    moving: Mutex<()>,
}

fn new_server(echo: bool) -> Arc<Server> {
    let _ = fs::create_dir_all(paths::data_dir());
    let exe = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut cli_exe = gofs::j(&[&gofs::dir(&exe), paths::CLI_EXE]);
    if fs::metadata(&cli_exe).is_err() {
        cli_exe = exe.clone(); // dev builds: one binary
    }
    let log = Arc::new(Logger::new(&paths::log_file(), echo));
    let (tx, rx) = sync_channel(1024);
    let s = Arc::new_cyclic(|w: &Weak<Server>| Server {
        me: w.clone(),
        eng: Engine::new(
            Arc::new(SvcOps {
                s: w.clone(),
                log: log.clone(),
            }),
            std::process::id(),
        ),
        watch: Arc::new(service_windows::new_watcher(w, &log)),
        log,
        mu: Mutex::default(),
        pub_mu: Mutex::new(()),
        cli_exe,
        self_exe: exe,
        tx,
        rx: Mutex::new(Some(rx)),
        ctl: Mutex::new(Vec::new()),
        listening: Flag::default(),
        ready: Flag::default(),
        sub: Mutex::new(None),
        rec: Arc::new(rec::Recorder::new()),
        rec_mu: Mutex::new(None),
        rec_why: String::new(),
        net_rec: Arc::new(netrec::Record::new()),
        net: Mutex::new(None),
        hash_cache: Mutex::default(),
        self_hash: OnceLock::new(),
        clip_guards: Mutex::default(),
        miners: Mutex::default(),
        miners_fetching: AtomicBool::new(false),
        miners_caught: Mutex::new(()),
        moving: Mutex::new(()),
    });
    let l = s.log.clone();
    *config::SLOW_LOCK.write().unwrap_or_else(|e| e.into_inner()) =
        Some(Box::new(move |d: Duration, caller: &str| {
            let d = Duration::from_millis(d.as_millis() as u64);
            logf!(l, "state lock held {d:?} by {caller}");
        }));
    s
}

/// Go's `%v` of an error that may be nil.
fn go_err(r: &anyhow::Result<()>) -> String {
    match r {
        Ok(()) => "<nil>".into(),
        Err(e) => format!("{e:#}"),
    }
}

/// Go's `%v` of a `[]uint32`.
fn go_pids(p: &[u32]) -> String {
    let s: Vec<String> = p.iter().map(u32::to_string).collect();
    format!("[{}]", s.join(" "))
}

/// Go's "Jan 2 15:04".
fn jan2(t: DateTime<Local>) -> String {
    t.format("%b %-d %H:%M").to_string()
}

/// FNV-1a, 32 bits (Go's hash/fnv New32a).
fn fnv32a(b: &[u8]) -> u32 {
    b.iter().fold(0x811c_9dc5u32, |h, &c| {
        (h ^ u32::from(c)).wrapping_mul(0x0100_0193)
    })
}

/// once's rule: the warning named key is due if it wasn't said within every.
fn said_once(
    said: &mut HashMap<String, Instant>,
    key: &str,
    every: Duration,
    now: Instant,
) -> bool {
    if let Some(t) = said.get(key)
        && now.duration_since(*t) < every
    {
        return false;
    }
    said.insert(key.to_string(), now);
    true
}

/// The text of a caught panic.
fn panic_text(p: &(dyn std::any::Any + Send)) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".into())
}

impl Server {
    fn cfg(&self) -> Option<Arc<Config>> {
        lk(&self.mu).cfg.clone()
    }

    fn reload(self: &Arc<Self>) -> anyhow::Result<()> {
        let cfg = Arc::new(config::load_config()?);
        let sec = config::load_secrets().unwrap_or_else(|e| {
            logf!(self.log, "secrets: {e:#}");
            Secrets::default()
        });
        let st = config::load_state()?;
        {
            let mut g = lk(&self.mu);
            g.cfg = Some(cfg.clone());
            g.secrets = Some(sec);
            if g.dial.is_none() {
                g.dial = Some(notify::new_dial_cache(st.dial_cache.clone()));
            }
        }
        self.eng.configure(cfg.clone(), &st);
        let mut guarded = Vec::new();
        if cfg.instant_freeze {
            for bs in st.baits.values() {
                if bs.status == "retired" {
                    continue;
                }
                guarded.extend(bs.files.iter().filter(|f| f.audit).map(|f| f.path.clone()));
            }
        }
        self.guard(&guarded);
        self.clipboard_bait(cfg.clipboard_bait);
        self.miner_trap(cfg.miner_trap);
        self.net_shield(&cfg);
        self.baits_changed(&st);
        self.sync_recorder(&st);
        Ok(())
    }

    /// run is the service itself, until ctx is set. What the CLI tells it
    /// (see svcctl::Signal) comes in through `signal`.
    fn run(self: &Arc<Self>, ctx: &Arc<Flag>) -> anyhow::Result<()> {
        logf!(
            self.log,
            "ABA service {} starting (pid {})",
            version(),
            std::process::id()
        );
        let rx = lk(&self.rx)
            .take()
            .context("the service is already running")?;
        self.prepare();
        if let Err(e) = config::lock_data_dir() {
            logf!(self.log, "restricting the data folder: {e:#}");
        }
        self.reload().context("load config")?;
        let _ = config::update_state(|st| {
            st.service_version = version().to_string();
            st.heartbeat = Some(Local::now());
            Ok(())
        });
        self.rehold();
        closed_run::start_activity(&self.log);
        // Start listening for bait access BEFORE anything slow (the startup
        // health check takes seconds): otherwise reads right after a restart
        // or reconfigure were missed. The service only reports "running" once
        // this is live.
        self.start_watching(ctx);
        if !self.listening.wait(Duration::from_secs(10)) {
            logf!(
                self.log,
                "event log subscription not ready after 10 s; continuing"
            );
        }
        self.mark_ready();
        self.safe("startup health check", || self.health_check(true));

        // Per-PID workers: events from one process are handled in order (so
        // they aggregate into one alert) while different processes don't wait
        // on each other.
        const WORKERS: u32 = 8;
        let queues: Vec<SyncSender<Access>> = (0..WORKERS)
            .map(|_| {
                let (q, r) = sync_channel::<Access>(256);
                let s = self.clone();
                thread::spawn(move || {
                    for mut oa in r {
                        let res = catch_unwind(AssertUnwindSafe(|| {
                            if oa.path.is_empty() && !s.resolve(&mut oa) {
                                return;
                            }
                            s.eng.handle_access(&oa);
                        }));
                        if let Err(p) = res {
                            logf!(s.log, "PANIC handling event: {}", panic_text(&*p));
                        }
                    }
                });
                q
            })
            .collect();

        const HEALTH: Duration = Duration::from_secs(5 * 60);
        const BEAT: Duration = Duration::from_secs(60);
        const DIAL_REFRESH: Duration = Duration::from_secs(30 * 60);
        let now = Instant::now();
        let (mut health, mut beat, mut dial) = (now + HEALTH, now + BEAT, now + DIAL_REFRESH);
        self.refresh_dial(ctx);
        {
            let (s, c) = (self.clone(), ctx.clone());
            thread::spawn(move || s.update_loop(&c));
        }
        {
            let (s, c) = (self.clone(), ctx.clone());
            thread::spawn(move || s.undo_loop(&c));
        }
        {
            // On its own: it runs schtasks, which can take seconds.
            let s = self.clone();
            thread::spawn(move || s.safe("watchdog", || s.ensure_watchdog()));
        }

        loop {
            if ctx.is_set() {
                self.save_progress();
                closed_run::save_activity();
                self.stop_watching();
                self.clipboard_bait(false); // the guards put the clipboard back as they go
                self.miner_trap_stop();
                self.net_shield_stop();
                self.net_off("the service stopped");
                // Let go of every hold properly (what's frozen stays
                // suspended): a hold that's simply dropped kills its process.
                procinfo::drop_holds(Local::now() + chrono::Duration::hours(1), |_| false);
                logf!(self.log, "service stopping");
                return Ok(());
            }
            let signals = std::mem::take(&mut *lk(&self.ctl));
            for c in signals {
                self.handle_signal(c);
            }
            let now = Instant::now();
            if now >= health {
                health = now + HEALTH;
                self.safe("health check", || self.health_check(false));
                self.safe("learning check", || self.learning_check());
                self.safe("weekly summary", || self.weekly_check());
            }
            if now >= beat {
                beat = now + BEAT;
                self.save_progress();
                self.safe("activity", closed_run::save_activity);
                self.safe("holds", || self.reconcile_holds());
                self.safe("clipboard bait", || {
                    // people log on and off
                    let on = self.cfg().is_some_and(|c| c.clipboard_bait);
                    self.clipboard_bait(on);
                });
                self.safe("miner trap", || {
                    // repairs the redirect if something removed it
                    let on = self.cfg().is_some_and(|c| c.miner_trap);
                    self.miner_trap(on);
                });
                self.safe("netshield", || {
                    if let Some(cfg) = self.cfg() {
                        self.net_shield(&cfg);
                    }
                    self.save_shield_stats();
                });
                self.publish();
            }
            if now >= dial {
                dial = now + DIAL_REFRESH;
                self.refresh_dial(ctx);
            }
            let next = health.min(beat).min(dial);
            let msg = match rx.recv_timeout(next.saturating_duration_since(Instant::now())) {
                Ok(m) => m,
                Err(RecvTimeoutError::Timeout) => continue,
                Err(RecvTimeoutError::Disconnected) => return Ok(()), // the server holds a sender
            };
            if let Msg::Access(mut oa) = msg {
                if !self.admit_audited(&mut oa) {
                    continue;
                }
                let i = fnv32a(oa.pid.to_string().as_bytes()) % WORKERS;
                let _ = queues[i as usize].send(*oa);
            }
        }
    }

    /// Handles what the CLI told the service.
    fn handle_signal(self: &Arc<Self>, c: svcctl::Signal) {
        // `aba clipboard test` asks for a bait now, the same way. That's all
        // it asks for: the health check opens every bait to look at it,
        // which takes instant freeze off each for a moment.
        if c == svcctl::Signal::CheckNow && pending_test().is_some_and(|t| t.clipboard) {
            self.safe("clipboard test", || self.clipboard_bait_now());
            return;
        }
        if c == svcctl::Signal::Reload {
            match self.reload() {
                Err(e) => logf!(self.log, "reload: {e:#}"),
                Ok(()) => logf!(self.log, "configuration reloaded"),
            }
        }
        self.safe("health check", || self.health_check(false));
    }

    /// Hands the main loop a signal from the CLI; dropped if it's busy (Go's
    /// `select { case ctl <- sig: default: }`).
    fn signal(&self, sig: svcctl::Signal) {
        {
            let mut ctl = lk(&self.ctl);
            if ctl.len() >= 4 {
                return;
            }
            ctl.push(sig);
        }
        self.wake();
    }

    /// Wakes the main loop to look at its context.
    fn wake(&self) {
        let _ = self.tx.try_send(Msg::Wake);
    }

    fn refresh_dial(&self, ctx: &Flag) {
        let (sec, dial) = {
            let g = lk(&self.mu);
            (g.secrets.clone(), g.dial.clone())
        };
        let (Some(sec), Some(dial)) = (sec, dial) else {
            return;
        };
        if !sec.phone.enabled() {
            return;
        }
        if config::load_state().is_ok_and(|st| st.isolation.is_some()) {
            return; // DNS is blocked; keep the cache we have
        }
        dial.refresh(
            ctx.atomic(),
            &notify::new_sender(sec.phone, dial.clone()).hosts(),
        );
        let snap = dial.snapshot();
        let _ = config::update_state(|st| {
            st.dial_cache = snap;
            Ok(())
        });
    }

    /// publish refreshes the status file anyone may read (see config::Public).
    fn publish(&self) {
        let Some(cfg) = self.cfg() else {
            return;
        };
        let _g = lk(&self.pub_mu);
        let st = config::load_state().ok();
        let (total, open) = alerts::counts();
        if let Err(e) = config::save_public(&config::make_public(
            &cfg,
            st.as_ref(),
            version(),
            total,
            open,
        )) {
            logf!(self.log, "status file: {e:#}");
        }
    }

    /// once reports whether the warning named key is due: true at most once per every.
    fn once(&self, key: &str, every: Duration) -> bool {
        said_once(&mut lk(&self.mu).said, key, every, Instant::now())
    }

    // ---- holds (see procinfo::hold) ----

    /// rehold puts the processes on record as frozen back under a hold after
    /// a service restart (the old holds were let go when the service stopped).
    fn rehold(&self) {
        let Ok(st) = config::load_state() else {
            return;
        };
        for f in &st.frozen {
            if procinfo::alive(f.pid, f.create_time)
                && let Err(e) = procinfo::hold(f.pid, f.create_time)
            {
                logf!(self.log, "hold pid {}: {e:#}", f.pid);
            }
        }
    }

    /// reconcile_holds lets go of holds on processes that are no longer on
    /// record as frozen: resumed or killed by you through the CLI, or gone.
    fn reconcile_holds(&self) {
        if procinfo::held() == 0 {
            return;
        }
        let as_of = Local::now();
        let Ok(st) = config::load_state() else {
            return;
        };
        let keep: HashSet<String> = st
            .frozen
            .iter()
            .map(|f| procinfo::hold_name(f.pid, f.create_time))
            .collect();
        let before = procinfo::held();
        procinfo::drop_holds(as_of, |name| keep.contains(name));
        let n = before.saturating_sub(procinfo::held());
        if n > 0 {
            logf!(self.log, "let go of {n} hold(s) no longer on record");
        }
    }

    // ---- engine::Ops, the parts that need the server ----

    fn save_alert(self: &Arc<Self>, a: &Alert) -> anyhow::Result<()> {
        // Saved again later (the autopsy, more of what it did): keep what you
        // answered through the CLI meanwhile (see alerts::merge).
        let r = alerts::save_from_service(a);
        self.go("status file", |s| s.publish());
        let a2 = a.clone();
        self.go("undo", move |s| s.undo_on_alert(&a2));
        r
    }

    fn hold(self: &Arc<Self>, pids: &[u32]) {
        for &p in pids {
            let Ok(ct) = procinfo::create_time(p) else {
                continue;
            };
            if let Err(e) = procinfo::hold(p, ct) {
                // The plain suspension still stands; it just isn't tamper-proof.
                logf!(self.log, "hold pid {p}: {e:#}");
            }
        }
        // A frozen program that owns the clipboard makes every copy wait for it.
        let pids = pids.to_vec();
        self.go("clipboard", move |s| s.free_clipboard(&pids));
    }

    fn suspend_more(&self, root: u32, already: &[u32]) -> Vec<u32> {
        let skip: HashSet<u32> = already.iter().copied().collect();
        let ok = |pid: u32| {
            procinfo::image_path(pid)
                .is_ok_and(|img| !self.is_self(&img) && !procinfo::elevated(pid))
        };
        procinfo::suspend_tree_except(root, &skip, Some(&ok))
    }

    fn notify_desktop(&self, a: &Alert) {
        // The alert goes to the popup over a pipe: alert files are admin-only now.
        let env = notify::Envelope {
            alert: Some(a.clone()),
            ..Default::default()
        };
        let b = match gojson::marshal(&env) {
            Ok(b) => b,
            Err(e) => {
                logf!(self.log, "desktop notify: {e:#}");
                return;
            }
        };
        match session::launch_with_input(&self.cli_exe, Some(b.as_bytes()), &["notify"]) {
            (_, Some(e)) => logf!(self.log, "desktop notify: {e:#}"),
            (0, None) => logf!(
                self.log,
                "desktop notify: nobody logged in; alert {} kept in history",
                a.id
            ),
            _ => {}
        }
    }

    fn notify_phone(&self, a: &Alert) {
        let (sec, dial) = {
            let g = lk(&self.mu);
            (g.secrets.clone(), g.dial.clone())
        };
        let Some(sec) = sec.filter(|s| s.phone.enabled()) else {
            return;
        };
        let msg = notify::from_alert(a);
        let (id, log) = (a.id.clone(), self.log.clone());
        thread::spawn(move || match send_phone(sec.phone, dial, msg) {
            Ok(()) => logf!(log, "phone alert sent for {id}"),
            Err(e) => logf!(log, "phone alert failed for {id}: {e:#}"),
        });
    }

    /// may_retire reports whether a decoy may be retired now, given how many
    /// were retired within RETIRE_LIMIT already; if not, it says so loudly.
    fn may_retire(&self, recent: usize, id: &str, name: &str) -> bool {
        if recent == 0 {
            return true;
        }
        if self.once(&format!("retire|{id}"), RETIRE_LIMIT) {
            self.eng.system_alert(
                alerts::KIND_TAMPER,
                config::TIER_CRITICAL,
                &format!("Kept a decoy that something tried to get retired: {name}"),
                &format!(
                    "A second app in one day looks installed, which would make ABA remove its fake {name} data. That's how you'd clear baits out of the way before stealing, so ABA kept this one. If you really installed it, remove the decoy yourself with `aba configure`."
                ),
                Vec::new(),
            );
        }
        false
    }

    fn retire_decoy(self: &Arc<Self>, id: &str, why: &str) {
        let Ok(st) = config::load_state() else {
            return;
        };
        let cfg = self.cfg();
        if let Some(cfg) = &cfg
            && st.baits.contains_key(id)
            && baits::spec_by_id(cfg, id).is_some_and(|s| s.inside.is_some())
        {
            // A fake profile the real browser took for one you added: it gets
            // a new folder, it isn't retired.
            self.move_crowded_profiles(cfg.clone());
            return;
        }
        if let Some(spec) = retire::spec_of(cfg.as_deref(), id)
            && st.baits.contains_key(id)
            && retire::app_running(&spec)
        {
            // The real app moved into the decoy and has its files open: taking
            // them away now leaves it with a broken profile (Brave said
            // "Profile error occurred"). Retired once it has closed (see
            // health_check).
            let first = {
                let mut g = lk(&self.mu);
                let first = g.retire_later.get(id).is_none_or(String::is_empty);
                g.retire_later.insert(id.to_string(), why.to_string());
                first
            };
            if first {
                logf!(
                    self.log,
                    "decoy {id}: its real app is running with it open; retiring it once the app has closed"
                );
            }
            return;
        }
        lk(&self.mu).retire_later.remove(id);
        let Some(bs) = st.baits.get(id) else {
            return;
        };
        if !self.may_retire(baits::recently_retired(&st, RETIRE_LIMIT), id, &bs.name) {
            return;
        }
        self.guard(&[]); // let go of every bait while files are removed; reload re-arms the rest
        let r = config::update_state(|st| {
            let u = self.cfg().map(|c| c.user.clone()).unwrap_or_default();
            baits::retire(st, &u, id, why);
            Ok(())
        });
        if let Err(e) = r {
            logf!(self.log, "retire {id}: {e:#}");
        }
        let _ = self.reload();
    }

    /// decide_open is for a watcher that has pid held inside its open of the
    /// bait at path (or has just identified it there): freeze it if it
    /// deserves it. It reports whether it did; the alert is then raised
    /// asynchronously.
    fn decide_open(self: &Arc<Self>, path: &str, at: DateTime<Local>, pid: u32) -> bool {
        self.decide_open_op(path, Op::Read, at, pid)
    }

    /// decide_open_op is decide_open for a watcher that knows what the open
    /// asked for: to read the bait (Op::Read), only to change it (Op::Write),
    /// or only to delete it (Op::Delete).
    fn decide_open_op(self: &Arc<Self>, path: &str, op: Op, at: DateTime<Local>, pid: u32) -> bool {
        let (ok, why) = self.eng.decide_instant_op_why(pid, path, op);
        if !ok {
            logf!(self.log, "instant: pid {pid} let through: {why}");
            return false;
        }
        // Usually the opener and what it started; for a browser a stealer
        // started, that whole browser and the stealer (see engine's host.rs).
        let (roots, instance) = self.eng.instant_roots(pid);
        let (mut frozen, err) = procinfo::suspend_tree(roots[0]);
        for &r in &roots[1..] {
            let more = self.suspend_more(r, &frozen);
            frozen.extend(more);
        }
        if let Some(e) = &err
            && frozen.is_empty()
        {
            self.eng.unclaim(pid);
            logf!(self.log, "instant freeze of pid {pid} failed: {e:#}");
            return false;
        }
        if instance {
            self.eng.claim_all(&frozen);
            logf!(self.log, "instant: {why}");
        }
        let img = procinfo::image_path(pid).unwrap_or_default();
        let how = match op {
            Op::Write => " to change it",
            Op::Delete => " to delete it",
            _ => "",
        };
        logf!(
            self.log,
            "instant freeze: {img} (pid {pid}) opened {path}{how}; frozen {} ms after the open",
            (Local::now() - at).num_milliseconds()
        );
        let path = path.to_string();
        self.go("instant-freeze alert", move |s| {
            s.eng.handle_open_op(pid, &path, op, at, &frozen)
        });
        true
    }

    /// is_self reports whether image is a copy of ABA's own executable, by
    /// SHA-256. (A path check isn't enough: the CLI may run from Downloads or
    /// a build folder.) The installed CLI counts too.
    fn is_self(&self, image: &str) -> bool {
        let (me, cli) = self.self_hash.get_or_init(|| {
            (
                procinfo::file_sha256(&self.self_exe).unwrap_or_default(),
                procinfo::file_sha256(&self.cli_exe).unwrap_or_default(),
            )
        });
        if image.is_empty() {
            return false;
        }
        let h = self.hash(image);
        !h.is_empty() && (h == *me || h == *cli)
    }

    /// hash returns a file's SHA-256, cached by path, size and modification time.
    fn hash(&self, image: &str) -> String {
        if image.is_empty() {
            return String::new();
        }
        let mut key = image.to_lowercase();
        if let Ok(m) = fs::metadata(image) {
            let mt = m
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or(0, |d| d.as_nanos());
            key += &format!("|{}|{mt}", m.len());
        }
        if let Some(id) = paths::file_id(image) {
            key += &format!("|{id}");
        }
        if let Some(h) = lk(&self.hash_cache).get(&key) {
            return h.clone();
        }
        let h = procinfo::file_sha256(image).unwrap_or_default();
        lk(&self.hash_cache).insert(key, h.clone());
        h
    }

    fn mark_ready(&self) {
        self.ready.set();
    }

    /// safe runs f and, if it panics, logs the panic instead of crashing the
    /// service (which would drop the alert or response in progress).
    fn safe(&self, name: &str, f: impl FnOnce()) {
        if let Err(p) = catch_unwind(AssertUnwindSafe(f)) {
            logf!(self.log, "PANIC in {name}: {}", panic_text(&*p));
        }
    }

    /// Go's `go s.safe(name, fn)`.
    fn go(self: &Arc<Self>, name: &'static str, f: impl FnOnce(&Arc<Server>) + Send + 'static) {
        let s = self.clone();
        thread::spawn(move || s.safe(name, || f(&s)));
    }
}

/// RETIRE_LIMIT: more than one decoy "turning out to be installed" within a
/// day isn't someone setting up their PC, it's something clearing ABA's baits
/// out of its way (running the genuine apps is enough to make that happen).
const RETIRE_LIMIT: Duration = Duration::from_secs(24 * 60 * 60);

fn pending_test() -> Option<TestRequest> {
    let b = fs::read(paths::test_file()).ok()?;
    let tr: TestRequest = serde_json::from_slice(&b).ok()?;
    let since = tr.since?;
    if Local::now() - since > chrono::Duration::minutes(2) {
        return None;
    }
    Some(tr)
}

/// The engine's Ops. It holds the server weakly: the server owns the engine,
/// which owns this.
struct SvcOps {
    s: Weak<Server>,
    log: Arc<Logger>,
}

impl SvcOps {
    fn s(&self) -> Option<Arc<Server>> {
        self.s.upgrade()
    }
}

impl Ops for SvcOps {
    fn image_path(&self, pid: u32) -> anyhow::Result<String> {
        procinfo::image_path(pid)
    }
    fn create_time(&self, pid: u32) -> i64 {
        procinfo::create_time(pid).unwrap_or(0)
    }
    fn verify(&self, path: &str) -> Provenance {
        provenance::verify(path)
    }
    /// suspend_tree freezes pid and what it started, and says in the log why
    /// it couldn't, if it couldn't.
    fn suspend_tree(&self, pid: u32) -> (Vec<u32>, Option<anyhow::Error>) {
        let (frozen, err) = procinfo::suspend_tree(pid);
        if let Some(e) = &err {
            logf!(
                self.log,
                "freezing pid {pid}: {e:#} ({} frozen)",
                frozen.len()
            );
        }
        (frozen, err)
    }
    fn resume(&self, pids: &[u32]) {
        for &p in pids {
            let _ = procinfo::resume(p);
        }
    }
    fn kill_tree(&self, pid: u32) -> anyhow::Result<()> {
        procinfo::kill_tree(pid)
    }
    fn forensics(&self, pid: u32, p: &mut alerts::Process) {
        engine::process_details(pid, p);
    }
    fn block_program(&self, path: &str) -> anyhow::Result<()> {
        netguard::block_program(path)
    }
    fn isolate(&self) -> anyhow::Result<()> {
        let s = self.s().context("the service is stopping")?;
        netguard::isolate(&s.self_exe)
    }
    fn disable_adapters(&self) -> (Vec<String>, Option<anyhow::Error>) {
        let (v, r) = netguard::disable_adapters();
        (v, r.err())
    }
    fn save_alert(&self, a: &Alert) -> anyhow::Result<()> {
        match self.s() {
            Some(s) => s.save_alert(a),
            None => alerts::save_from_service(a),
        }
    }
    fn touched(&self, t: DateTime<Local>, quiet: bool) {
        closed_run::touched(t, quiet);
    }
    fn update_state(
        &self,
        f: &mut dyn FnMut(&mut config::State) -> anyhow::Result<()>,
    ) -> anyhow::Result<()> {
        config::update_state(f)
    }
    fn notify_desktop(&self, a: &Alert) {
        if let Some(s) = self.s() {
            s.notify_desktop(a);
        }
    }
    fn notify_phone(&self, a: &Alert) {
        if let Some(s) = self.s() {
            s.notify_phone(a);
        }
    }
    fn retire_decoy(&self, bait_id: &str, why: &str) {
        if let Some(s) = self.s() {
            s.retire_decoy(bait_id, why);
        }
    }
    fn pending_test(&self) -> Option<TestRequest> {
        pending_test()
    }
    fn user_session(&self, pid: u32) -> bool {
        procinfo::user_session(pid)
    }
    fn is_self(&self, image: &str) -> bool {
        self.s().is_some_and(|s| s.is_self(image))
    }
    fn elevated(&self, pid: u32) -> bool {
        procinfo::elevated(pid)
    }
    fn hash(&self, image: &str) -> String {
        self.s().map(|s| s.hash(image)).unwrap_or_default()
    }
    fn command_line(&self, pid: u32) -> String {
        procinfo::command_line(pid).unwrap_or_default()
    }
    fn injected_code(&self, pid: u32) -> (String, bool) {
        procinfo::injected_code(pid)
    }
    fn side_loaded(&self, pid: u32, image: &str) -> (String, bool) {
        procinfo::side_loaded(pid, image, |p| provenance::verify(p).valid)
    }
    fn hold(&self, pids: &[u32]) {
        if let Some(s) = self.s() {
            s.hold(pids);
        }
    }
    fn ancestors(&self, pid: u32) -> Vec<procinfo::Ancestor> {
        procinfo::ancestors(pid, 6)
    }
    fn suspend_more(&self, root: u32, already: &[u32]) -> Vec<u32> {
        self.s()
            .map(|s| s.suspend_more(root, already))
            .unwrap_or_default()
    }
    fn running_image(&self, path: &str) -> Vec<u32> {
        procinfo::running_image(path)
    }
    fn clear_test(&self) {
        let _ = fs::remove_file(paths::test_file());
    }
    fn logf(&self, args: fmt::Arguments<'_>) {
        self.log.printf(args);
    }
    fn autopsy(&self, c: autopsy::Case) -> Option<alerts::Autopsy> {
        self.s()?.autopsy(c)
    }
    fn notify_autopsy(&self, a: &Alert) {
        if let Some(s) = self.s() {
            s.notify_autopsy(a);
        }
    }
    fn browser(&self, pid: u32, image: &str) -> anyhow::Result<procinfo::BrowserInstance> {
        procinfo::browser(pid, image)
    }
    fn visible_window(&self, pids: &[u32]) -> (bool, bool) {
        self.s().map_or((false, false), |s| s.visible_window(pids))
    }
}

/// send_phone sends m, trying three times.
fn send_phone(
    phone: config::PhoneConfig,
    dial: Option<Arc<notify::DialCache>>,
    m: notify::Message,
) -> anyhow::Result<()> {
    let snd = notify::new_sender(phone, dial);
    let mut res = Ok(());
    for i in 0..3 {
        res =
            crate::httpx::with_deadline(None, Duration::from_secs(30), |c| snd.send(c, m.clone()));
        if res.is_ok() {
            break;
        }
        thread::sleep(Duration::from_secs(2 << i));
    }
    res
}
