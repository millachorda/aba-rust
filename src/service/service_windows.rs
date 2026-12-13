//! The service on Windows: run by the service control manager, and hearing
//! about bait opens two ways. Module instant holds an oplock on every bait, so
//! Windows pauses whoever opens one and the service can freeze it right there;
//! the Security event log reports every read a moment later, as the backup.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::windows::process::CommandExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::process::Command;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex, Weak};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use windows::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SERVICE_DOES_NOT_EXIST, NO_ERROR, WIN32_ERROR,
};
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerExW, SERVICE_ACCEPT_PARAMCHANGE, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_CONTROL_INTERROGATE, SERVICE_CONTROL_PARAMCHANGE,
    SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_RUNNING, SERVICE_START_PENDING,
    SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
};
use windows::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};
use windows::core::{HSTRING, PWSTR};

use super::{Flag, Msg, Server, lk, new_server, version};
use crate::alerts::{self, BaitHit};
use crate::config::{self, TIER_WARN};
use crate::detect::{Access, Op};
use crate::logx::Logger;
use crate::{baits, evtlog, gofs, instant, logf, paths, procinfo, recorder, svcctl, winsec};

/// Run runs as a Windows service, or in the foreground when console is true.
pub fn run(console: bool) -> anyhow::Result<()> {
    if console {
        let s = new_server(true);
        return s.run(&Arc::new(Flag::default()));
    }
    // A service has no console: without this, a crash (a panic) leaves no
    // trace at all.
    let _ = fs::create_dir_all(paths::data_dir());
    crash_output();
    let mut name: Vec<u16> = paths::SERVICE_NAME.encode_utf16().chain([0]).collect();
    let table = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: PWSTR(name.as_mut_ptr()),
            lpServiceProc: Some(service_main),
        },
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table and the name it points to outlive the call, which
    // returns once the service has stopped.
    unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) }?;
    Ok(())
}

/// Go's `debug.SetCrashOutput` on `crash.log`: every panic is appended there
/// with its stack (also the ones `safe` catches, which the service log only
/// names).
fn crash_output() {
    let p = gofs::j(&[&paths::data_dir(), "crash.log"]);
    let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&p) else {
        return;
    };
    let _ = writeln!(
        f,
        "--- service {} started {} (pid {})",
        version(),
        Local::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
        std::process::id()
    );
    let f = Mutex::new(f);
    let prev = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let bt = std::backtrace::Backtrace::force_capture();
        let _ = writeln!(lk(&f), "{info}\n{bt}");
        prev(info);
    }));
}

/// What the control handler and the service's own thread tell `execute`.
enum Req {
    Control(u32),
    /// `Server::run` returned (its result is in `execute`'s slot).
    Done,
}

/// The handler has no context to carry: the channel to `execute` is here.
static REQUESTS: Mutex<Option<Sender<Req>>> = Mutex::new(None);

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut PWSTR) {
    let (tx, rx) = mpsc::channel();
    *lk(&REQUESTS) = Some(tx);
    // SAFETY: handler is a valid HandlerEx for the life of the process.
    let h = match unsafe {
        RegisterServiceCtrlHandlerExW(&HSTRING::from(paths::SERVICE_NAME), Some(handler), None)
    } {
        Ok(h) => h,
        Err(_) => return,
    };
    let set = |state: SERVICE_STATUS_CURRENT_STATE, accepts: u32, exit: u32| {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accepts,
            dwWin32ExitCode: exit,
            ..Default::default()
        };
        // SAFETY: h is this service's status handle.
        let _ = unsafe { SetServiceStatus(h, &st) };
    };
    let code = execute(&rx, &set);
    // A non-zero exit code makes the service control manager's recovery
    // restart the service (Go: `return false, 1`).
    set(SERVICE_STOPPED, 0, code);
}

unsafe extern "system" fn handler(
    control: u32,
    _event: u32,
    _data: *mut c_void,
    _ctx: *mut c_void,
) -> u32 {
    // Interrogate: the control manager already has the last status set.
    if control != SERVICE_CONTROL_INTERROGATE
        && let Some(tx) = lk(&REQUESTS).as_ref()
    {
        let _ = tx.send(Req::Control(control));
    }
    NO_ERROR.0
}

/// Go's `handler.Execute`: returns the exit code.
fn execute(req: &Receiver<Req>, set: &dyn Fn(SERVICE_STATUS_CURRENT_STATE, u32, u32)) -> u32 {
    const ACCEPTS: u32 = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PARAMCHANGE;
    set(SERVICE_START_PENDING, 0, 0);
    let ctx = Arc::new(Flag::default());
    let s = new_server(false);
    let result: Arc<Mutex<Option<anyhow::Result<()>>>> = Arc::default();
    {
        let (s, ctx, result) = (s.clone(), ctx.clone(), result.clone());
        let done = lk(&REQUESTS).clone();
        thread::spawn(move || {
            // A panic here would leave a service that says it's running
            // and protects nothing: it's an error, and the service exits.
            let r = catch_unwind(AssertUnwindSafe(|| s.run(&ctx)))
                .unwrap_or_else(|p| Err(anyhow::anyhow!("panic: {}", super::panic_text(&*p))));
            *lk(&result) = Some(r);
            s.ready.set(); // stops the wait below
            if let Some(d) = done {
                let _ = d.send(Req::Done);
            }
        });
    }
    // Report "running" only once bait access is actually being watched, so
    // `aba install` returns when protection is live, not before.
    s.ready.wait(Duration::from_secs(25));
    if let Some(r) = lk(&result).take() {
        if let Err(e) = r {
            logf!(s.log, "service failed to start: {e:#}");
            return 1;
        }
        return 0;
    }
    set(SERVICE_RUNNING, ACCEPTS, 0);
    loop {
        match req.recv() {
            Ok(Req::Control(SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN)) => {
                set(SERVICE_STOP_PENDING, 0, 0);
                ctx.set();
                s.wake();
                let end = Instant::now() + Duration::from_secs(15);
                while let Ok(r) = req.recv_timeout(end.saturating_duration_since(Instant::now())) {
                    if matches!(r, Req::Done) {
                        break;
                    }
                }
                // Whatever the service was in the middle of: never exit with
                // holds in place. A hold that's dropped, not released, kills
                // its process.
                procinfo::drop_holds(Local::now() + chrono::Duration::hours(1), |_| false);
                return 0;
            }
            Ok(Req::Control(c @ (SERVICE_CONTROL_PARAMCHANGE | svcctl::CONTROL_CHECK_NOW))) => {
                s.signal(if c == SERVICE_CONTROL_PARAMCHANGE {
                    svcctl::Signal::Reload
                } else {
                    svcctl::Signal::CheckNow
                });
            }
            Ok(Req::Control(svcctl::CONTROL_RELEASED)) => {
                // Right away, not when the main loop gets to it: someone is
                // waiting for their program to run again.
                s.go("holds", |s| s.reconcile_holds());
            }
            Ok(Req::Control(_)) => {}
            Ok(Req::Done) | Err(_) => {
                if let Some(Err(e)) = lk(&result).take() {
                    logf!(s.log, "service stopped with error: {e:#}");
                    ctx.set();
                    return 1; // non-zero exit -> SCM recovery restarts us
                }
                return 0;
            }
        }
    }
}

/// What the service keeps for noticing bait opens on Windows (under `mu`).
#[derive(Default)]
pub(super) struct Watchers {
    /// file identity -> bait path (to recognise a bait under another name)
    bait_ids: HashMap<String, String>,
    /// audited paths that turned out not to be baits
    not_bait: HashMap<String, Instant>,
    /// what instant freeze last saw each program open
    opens: HashMap<u32, OpenSeen>,
    /// The flight recorder's folders (see watch_stores): lower-case path ->
    /// path, those found too busy to audit (and since when), and how many
    /// opens each has logged this hour.
    rec_dirs: BTreeMap<String, String>,
    rec_busy: HashMap<String, DateTime<Local>>,
    rec_count: HashMap<String, RecCounter>,
}

/// rec_counter counts one folder's audited opens in the current hour.
struct RecCounter {
    hour: Instant,
    n: usize,
}

/// open_seen is a bait the instant path saw a program open.
struct OpenSeen {
    bait: String,
    at: Instant,
}

/// Go's `initWatchers`: the instant watcher, its callbacks holding the server weakly.
pub(super) fn new_watcher(w: &Weak<Server>, log: &Arc<Logger>) -> instant::Watcher {
    let mut iw = instant::Watcher::default();
    iw.self_pid = std::process::id();
    let s = w.clone();
    iw.on_open = Some(Box::new(move |path, at, intent, pids| {
        if let Some(s) = s.upgrade() {
            s.on_open(path, at, intent, pids);
        }
    }));
    let s = w.clone();
    iw.on_ghost = Some(Box::new(move |path, at, intent, pids, ahead| {
        if let Some(s) = s.upgrade() {
            s.on_ghost(path, at, intent, pids, ahead);
        }
    }));
    let s = w.clone();
    iw.on_blocked = Some(Box::new(move |path, pids| {
        if let Some(s) = s.upgrade() {
            s.on_blocked(path, pids);
        }
    }));
    let s = w.clone();
    iw.suspect = Some(Box::new(move |path, pids| {
        s.upgrade().map_or(0, |s| s.suspect(path, pids))
    }));
    let l = log.clone();
    iw.logf = Some(Box::new(move |a| l.printf(a)));
    iw
}

/// Whether e, or what it wraps, is the Win32 error code.
fn is_win32(e: &anyhow::Error, code: WIN32_ERROR) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<windows::core::Error>()
            .is_some_and(|w| w.code() == code.to_hresult())
            || c.downcast_ref::<std::io::Error>()
                .is_some_and(|io| io.raw_os_error() == Some(code.0 as i32))
    })
}

/// settle is how long the autopsy waits for Windows to log the moments before
/// the freeze: the Security log delivers events a few milliseconds to about a
/// second after they happen.
pub(super) const SETTLE: Duration = Duration::from_millis(1500);

/// REC_BUDGET is how many opens one folder may log in an hour before ABA
/// stops auditing it: the Security log is small by default, and ABA's bait
/// events live there too. A folder a program works in all day isn't worth that.
const REC_BUDGET: usize = 600;

const GHOST_WHY: &str = "it opened the bait in a way that keeps Windows from pausing it, which only makes sense to slip past instant freeze";

const HOUR: Duration = Duration::from_secs(60 * 60);

/// op_of is what an open's intent means to the engine.
pub(super) fn op_of(i: instant::Intent) -> Op {
    match i {
        instant::Intent::Write => Op::Write,
        instant::Intent::Delete => Op::Delete,
        _ => Op::Read,
    }
}

/// detach lets a program this service starts outlive it, in the background.
pub(super) fn detach(cmd: &mut Command) {
    // (Go also set HideWindow: a detached process has no console window to hide.)
    cmd.creation_flags(CREATE_NEW_PROCESS_GROUP.0 | DETACHED_PROCESS.0);
}

impl Server {
    /// suspect names, among the programs paused inside an open of a bait, one
    /// already known to be a stealer, so it's stopped before the open goes
    /// through: one that has been sweeping other apps' data, or a genuine
    /// browser created suspended going through a fake profile (code a
    /// stealer put into it).
    fn suspect(&self, path: &str, pids: &[u32]) -> u32 {
        match self.eng.sweep_suspect(path, pids) {
            0 => self.eng.host_suspect(path, pids),
            p => p,
        }
    }

    /// prepare gets the process ready to protect, before anything else runs.
    pub(super) fn prepare(&self) {
        // Debug: inspect and freeze any process. Backup: open a bait whatever
        // its permissions were changed to. Restore: hand planted files to
        // their owner.
        for p in [
            winsec::SE_DEBUG_PRIVILEGE,
            "SeBackupPrivilege",
            "SeRestorePrivilege",
        ] {
            if let Err(e) = winsec::enable_privilege(p) {
                logf!(self.log, "{p}: {e:#}");
            }
        }
        // Installs made by older versions let any program send the service
        // commands and said what it's for in its description: put that right.
        match svcctl::harden() {
            Err(e) => {
                if !is_win32(&e, ERROR_SERVICE_DOES_NOT_EXIST) {
                    // run in the foreground, not installed
                    logf!(self.log, "service permissions: {e:#}");
                }
            }
            Ok(true) => logf!(
                self.log,
                "service permissions tightened: only administrators can send it commands now"
            ),
            Ok(false) => {}
        }
    }

    /// guard sets which bait files are held for instant freeze (empty: let go
    /// of them all, e.g. while files are being removed).
    pub(super) fn guard(&self, files: &[String]) {
        self.watch.sync(files);
    }

    /// guard_counts reports how many bait files are guarded right now, and
    /// how many should be.
    pub(super) fn guard_counts(&self) -> (usize, usize) {
        (self.watch.armed(), self.watch.count())
    }

    /// baits_changed is told whenever the set of bait files may have changed.
    pub(super) fn baits_changed(&self, st: &config::State) {
        self.index_bait_files(st);
    }

    /// save_progress notes how far the service has read, so a restart resumes there.
    pub(super) fn save_progress(&self) {
        self.save_bookmark();
    }

    /// Stops the instant guards and the event-log subscription (Go: Stop,
    /// and the deferred cancel of the subscription's context).
    pub(super) fn stop_watching(&self) {
        self.watch.stop();
        if let Some(sub) = lk(&self.sub).clone() {
            sub.cancel();
        }
    }

    /// resolve settles which bait an access without one was about (see late_alias).
    pub(super) fn resolve(&self, oa: &mut Access) -> bool {
        self.late_alias(oa)
    }

    /// start_watching starts listening to the Security log for bait accesses
    /// and hands them to the main loop. (The oplock guards are armed by guard.)
    pub(super) fn start_watching(self: &Arc<Self>, ctx: &Arc<Flag>) {
        let (s, c) = (self.clone(), ctx.clone());
        thread::spawn(move || s.subscribe_loop(&c));
    }

    /// heard takes one event from the Security log: if it may be about a
    /// bait, on to the main loop with it. (Go handed events over a channel
    /// to a goroutine; here the subscription's thread runs this itself, so
    /// the bookmark only moves past an event once it's handed on.)
    fn heard(self: &Arc<Self>, x: &str) {
        let Ok(ev) = evtlog::parse(x) else {
            return;
        };
        let Some(oa) = ev.as_object_access() else {
            return;
        };
        // An open of a real store's file, for the flight recorder: it goes
        // there and nowhere else (never to the bait path, which would take it
        // for a bait under another name and wait to find out which).
        if self.record_audit(&oa) {
            return;
        }
        // Whether it's about a bait is decided on the main loop (see
        // admit_audited), not here: this runs alongside it, and would judge
        // an access to a bait added a moment ago against the list from before
        // the reload. (An access that neither reads nor deletes goes on too:
        // the engine drops it.) Blocks while the main loop is busy; fails
        // once it has stopped.
        let (a, _) = oa.access();
        let _ = self.tx.send(Msg::Access(Box::new(a)));
    }

    /// record_audit hands an audited open in one of the flight recorder's
    /// folders to the recorder. It reports whether the event was one (and so
    /// dealt with).
    fn record_audit(self: &Arc<Self>, oa: &evtlog::ObjectAccess) -> bool {
        let dir = gofs::dir(&oa.object_name).to_lowercase();
        if !lk(&self.mu).w.rec_dirs.contains_key(&dir) {
            return false;
        }
        if self.eng.is_bait(&oa.object_name).is_some() {
            return false; // a bait in the same folder has its own rule (none inherited)
        }
        if oa.process_id == std::process::id() {
            return true; // ABA's own autopsy comparing a copy with the real file
        }
        let now = Instant::now();
        let busy = {
            let mut g = lk(&self.mu);
            let c =
                g.w.rec_count
                    .entry(dir.clone())
                    .or_insert(RecCounter { hour: now, n: 0 });
            if now.duration_since(c.hour) > HOUR {
                *c = RecCounter { hour: now, n: 0 };
            }
            c.n += 1;
            c.n == REC_BUDGET
        };
        if busy {
            let who = oa.process_name.clone();
            self.go("recorder budget", move |s| s.too_busy(&dir, &who));
        }
        if !winsec::access_mask_is_read(oa.access_mask) {
            return true;
        }
        let mut op = recorder::Open {
            at: oa.time,
            path: oa.object_name.clone(),
            pid: oa.process_id,
            image: oa.process_name.clone(),
            ..Default::default()
        };
        // The event has no start time: if the process is still there and was
        // already running then, that's the one; the recorder judges the rest.
        if let Ok(t) = procinfo::started_at(oa.process_id)
            && oa.time.is_some_and(|at| t <= at)
        {
            op.start = Some(t);
            op.ppid = procinfo::parent_pid(oa.process_id);
        }
        self.rec.note(op);
        true
    }

    /// too_busy stops auditing a folder that logged REC_BUDGET opens within
    /// an hour, and says so in what the recorder knows about its store.
    fn too_busy(&self, dir: &str, who: &str) {
        let path = {
            let mut g = lk(&self.mu);
            g.w.rec_busy.insert(dir.to_string(), Local::now());
            g.w.rec_dirs.remove(dir).unwrap_or_default()
        };
        if let Err(e) = winsec::clear_recorder_audit(&path) {
            logf!(
                self.log,
                "flight recorder: taking the audit rule off {path}: {e:#}"
            );
        }
        logf!(
            self.log,
            "flight recorder: {path} logged {REC_BUDGET} opens within an hour (by {who}, among others); not watched for a day"
        );
        for st in self.rec.stores() {
            if paths::under(&path, &st.root) || paths::same(&path, &st.root) {
                self.rec.not_watching(
                    &st.id,
                    Local::now(),
                    &format!(
                        "Windows was logging too many opens of it ({} opens it all the time), so ABA stopped watching {path} for a day, to keep the Security log for the baits",
                        gofs::base(who)
                    ),
                );
            }
        }
    }

    /// watch_stores puts the flight recorder's audit rule on every folder the
    /// real stores' files are in (see winsec::set_recorder_audit), takes it
    /// off folders that are no longer one, and checks the rest still have it.
    /// A rule found gone, or a new folder, means opens since the last check
    /// may have been missed. What's armed is on record, for uninstalling.
    pub(super) fn watch_stores(
        &self,
        stores: &[baits::Store],
    ) -> (HashMap<String, String>, HashMap<String, String>) {
        let (mut why, mut gap) = (HashMap::new(), HashMap::<String, String>::new());
        let mut want = BTreeMap::new();
        let mut owner: HashMap<String, Vec<String>> = HashMap::new();
        let now = Local::now();
        for st in stores {
            for d in st.dirs() {
                let k = d.to_lowercase();
                let busy = lk(&self.mu).w.rec_busy.get(&k).copied();
                if let Some(t) = busy
                    && now - t < chrono::Duration::hours(24)
                {
                    why.insert(
                        st.id.clone(),
                        format!(
                            "Windows was logging too many opens of {d}, so ABA isn't watching it until {}",
                            super::jan2(t + chrono::Duration::hours(24))
                        ),
                    );
                    continue;
                }
                want.insert(k.clone(), d);
                owner.entry(k).or_default().push(st.id.clone());
            }
        }
        let before = config::load_state()
            .map(|st| st.recorder_dirs)
            .unwrap_or_default();
        for d in &before {
            if !want.contains_key(&d.to_lowercase())
                && let Err(e) = winsec::clear_recorder_audit(d)
                && !is_win32(&e, ERROR_FILE_NOT_FOUND)
                && !is_win32(&e, ERROR_PATH_NOT_FOUND)
            {
                logf!(
                    self.log,
                    "flight recorder: taking the audit rule off {d}: {e:#}"
                );
            }
        }
        let prev = lk(&self.mu).w.rec_dirs.clone();
        let mut armed = BTreeMap::new();
        for (k, d) in want {
            let ids = owner.get(&k).cloned().unwrap_or_default();
            let mut r = winsec::has_recorder_audit(&d);
            if let Ok(false) = r {
                if prev.contains_key(&k) {
                    for id in &ids {
                        gap.insert(
                            id.clone(),
                            format!(
                                "the audit rule on {d} was gone (taken off, or the folder made anew), and was put back"
                            ),
                        );
                    }
                } else if !prev.is_empty() {
                    for id in &ids {
                        gap.entry(id.clone()).or_insert_with(|| {
                            format!("a new folder of it appeared ({d}), which ABA only watches from its next check")
                        });
                    }
                }
                r = winsec::set_recorder_audit(&d).map(|()| true);
            }
            if let Err(e) = r {
                for id in &ids {
                    why.entry(id.clone()).or_insert_with(|| {
                        format!("ABA couldn't put its audit rule on {d} ({e:#})")
                    });
                }
                continue;
            }
            armed.insert(k, d);
        }
        let list: Vec<String> = armed.values().cloned().collect();
        lk(&self.mu).w.rec_dirs = armed;
        let _ = config::update_state(|st| {
            st.recorder_dirs = list;
            Ok(())
        });
        (why, gap)
    }

    /// admit_audited says whether an audited access is about a bait, and
    /// names the bait when the program reached it under another name. It is
    /// the service's admit: the main loop calls it, after any reload that
    /// came first.
    pub(super) fn admit_audited(&self, a: &mut Access) -> bool {
        if self.eng.is_bait(&a.path).is_some() {
            return true;
        }
        let (bait, gone) = self.bait_for(&a.path);
        if !bait.is_empty() {
            logf!(
                self.log,
                "bait {bait} was opened under another name: {}",
                a.path
            );
            a.alias = std::mem::replace(&mut a.path, bait);
        } else if gone && a.op == Op::Read {
            a.alias = std::mem::take(&mut a.path); // resolved by its worker: see late_alias
        } else {
            return false;
        }
        true
    }

    /// index_bait_files notes each bait file's identity on disk, so a bait
    /// opened under another name (a hard link) is still recognised: see bait_for.
    fn index_bait_files(&self, st: &config::State) {
        let mut ids = HashMap::new();
        for bs in st.baits.values() {
            if bs.status == "retired" {
                continue;
            }
            for f in bs.files.iter().filter(|f| f.audit) {
                if let Some(id) = paths::file_id(&f.path) {
                    ids.insert(id, f.path.clone());
                }
            }
        }
        let mut g = lk(&self.mu);
        g.w.bait_ids = ids;
        g.w.not_bait = HashMap::new();
    }

    /// bait_for recognises a bait behind an audited path that isn't a bait's own.
    ///
    /// Windows logs the name a file was opened by. A hard link is a second
    /// name for the same file: anything running as you can make one to a
    /// bait, read the bait through it, and the event shows a path ABA has
    /// never heard of. The audit rule and the file are the same though, so
    /// the file's identity gives it away. (Hardly anything else on a PC has
    /// audit rules, so this runs rarely.)
    ///
    /// gone reports that there's no file at path (any more): see late_alias.
    fn bait_for(&self, path: &str) -> (String, bool) {
        let key = path.to_lowercase();
        {
            let g = lk(&self.mu);
            if g.w
                .not_bait
                .get(&key)
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
            {
                return (String::new(), false);
            }
            if g.w.bait_ids.is_empty() || path.len() < 3 {
                return (String::new(), false);
            }
        }
        let Some(id) = paths::file_id(path) else {
            return (String::new(), true);
        };
        let mut g = lk(&self.mu);
        if let Some(bait) = g.w.bait_ids.get(&id).filter(|b| !b.is_empty()) {
            return (bait.clone(), false);
        }
        if g.w.not_bait.len() > 4096 {
            g.w.not_bait = HashMap::new();
        }
        g.w.not_bait.insert(key, Instant::now());
        (String::new(), false)
    }

    /// saw_open notes that the instant path saw pid open a bait.
    fn saw_open(&self, pid: u32, bait: &str) {
        let mut g = lk(&self.mu);
        g.w.opens
            .retain(|_, o| o.at.elapsed() <= Duration::from_secs(60));
        g.w.opens.insert(
            pid,
            OpenSeen {
                bait: bait.to_string(),
                at: Instant::now(),
            },
        );
    }

    /// late_alias handles an audit event for a file that no longer exists.
    ///
    /// The second name a stealer gives a bait (see bait_for) can be deleted
    /// again right after the read, before the event gets here: then there's
    /// no file left to identify. But the read itself went through the bait's
    /// oplock, so the instant path saw that same program open that bait a
    /// moment earlier. An audited read by it, under a name that has since
    /// vanished, is that read.
    fn late_alias(&self, oa: &mut Access) -> bool {
        for _ in 0..8 {
            // the instant path may be a moment behind the event
            let seen = lk(&self.mu)
                .w
                .opens
                .get(&oa.pid)
                .filter(|o| o.at.elapsed() < Duration::from_secs(10))
                .map(|o| o.bait.clone());
            if let Some(bait) = seen {
                logf!(
                    self.log,
                    "bait {bait} was read under a name that's gone again: {}",
                    oa.alias
                );
                oa.path = bait;
                return true;
            }
            thread::sleep(Duration::from_millis(100));
        }
        false
    }

    fn subscribe_loop(self: &Arc<Self>, ctx: &Flag) {
        while !ctx.is_set() {
            let bm = config::load_state()
                .map(|st| st.bookmark)
                .unwrap_or_default();
            let sub = match evtlog::subscribe("Security", evtlog::BAIT_QUERY, &bm) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    logf!(self.log, "subscribe: {e:#} (retrying)");
                    ctx.wait(Duration::from_secs(5));
                    continue;
                }
            };
            *lk(&self.sub) = Some(sub.clone());
            if ctx.is_set() {
                // Stopped while subscribing: stop_watching may have looked
                // before the subscription was there to cancel.
                *lk(&self.sub) = None;
                return;
            }
            logf!(
                self.log,
                "watching Security log for bait access (resume={})",
                !bm.is_empty()
            );
            self.listening.set();
            let r = sub.run(|x| self.safe("event", || self.heard(x)));
            self.save_bookmark();
            *lk(&self.sub) = None;
            drop(sub);
            if !ctx.is_set() {
                logf!(
                    self.log,
                    "subscription ended: {} (resubscribing)",
                    super::go_err(&r)
                );
                ctx.wait(Duration::from_secs(2));
            }
        }
    }

    fn save_bookmark(&self) {
        let Some(sub) = lk(&self.sub).clone() else {
            return;
        };
        let bm = sub.bookmark_xml();
        let _ = config::update_state(|st| {
            if !bm.is_empty() && bm.contains("RecordId") {
                st.bookmark = bm;
            }
            st.heartbeat = Some(Local::now());
            Ok(())
        });
    }

    /// detection_health checks what Windows needs switched on for bait reads
    /// to be noticed at all: the system audit policy.
    pub(super) fn detection_health(&self, startup: bool, add: &mut dyn FnMut(&str, bool, &str)) {
        match winsec::ensure_file_system_audit() {
            Err(e) => add("File auditing", false, &format!("{e:#}")),
            Ok(changed) => {
                add("File auditing", true, "on");
                if changed && !startup {
                    self.eng.system_alert(
                        alerts::KIND_AUDIT_DISABLED,
                        TIER_WARN,
                        "File auditing was switched off",
                        "Something turned off Windows file auditing, which blinds ABA. It has been turned back on. Malware with admin rights does this; so do some 'optimizer' tools.",
                        Vec::new(),
                    );
                }
            }
        }
    }

    /// on_open gets the program(s) that just opened a bait, identified
    /// precisely by module instant. Freeze what deserves it; the alert is
    /// raised asynchronously.
    fn on_open(
        self: &Arc<Self>,
        path: &str,
        at: DateTime<Local>,
        intent: instant::Intent,
        pids: &[u32],
    ) {
        for &pid in pids {
            self.saw_open(pid, path);
            self.decide_open_op(path, op_of(intent), at, pid);
        }
    }

    /// on_ghost gets programs that opened a bait while refusing to be paused
    /// (see module instant). That's evasion in itself: marked, then decided
    /// like any opener. One that isn't frozen here (alert-only setup, a
    /// service) still gets an alert, even if it never goes on to read: it may
    /// only have been probing for which files are guarded.
    fn on_ghost(
        self: &Arc<Self>,
        path: &str,
        at: DateTime<Local>,
        intent: instant::Intent,
        pids: &[u32],
        _ahead: bool,
    ) {
        for &pid in pids {
            self.saw_open(pid, path);
            if intent != instant::Intent::Read {
                // An open to change or delete the bait that wasn't paused:
                // backup and sync tools open files that way too, so it's no
                // sign of evasion. It's decided like any opener; if it's let
                // through, the event log reports what it does.
                self.decide_open_op(path, op_of(intent), at, pid);
                continue;
            }
            self.eng.note_evasion(pid, GHOST_WHY);
            if self.decide_open(path, at, pid) {
                continue;
            }
            let path = path.to_string();
            self.go("ghost open alert", move |s| {
                s.eng.handle_access(&Access {
                    pid,
                    path,
                    op: Op::Read,
                    time: Some(at),
                    ..Default::default()
                })
            });
        }
    }

    /// on_blocked: some program keeps a bait open, so it can't be guarded.
    fn on_blocked(self: &Arc<Self>, path: &str, pids: &[u32]) {
        let st = config::load_state().ok();
        let mut who = Vec::new();
        for &pid in pids {
            let ct = procinfo::create_time(pid).unwrap_or(0);
            let frozen = st.as_ref().is_some_and(|st| {
                st.frozen
                    .iter()
                    .any(|f| f.pid == pid && f.create_time == ct)
            });
            if frozen {
                continue; // something ABA froze while it had the bait open: expected
            }
            let img = procinfo::image_path(pid).unwrap_or_default();
            who.push(format!("{img} (pid {pid})"));
        }
        if who.is_empty() {
            return;
        }
        if self.took_profile(path, st.as_ref()) {
            // The real browser made that fake profile's folder its own (for a
            // profile you added) and has its files open: nothing's wrong, and
            // the fake profile is moved (see move_profiles).
            logf!(
                self.log,
                "instant: {path} is held open by the browser that made its folder a profile: moving the fake profile"
            );
            self.go("move fake profile", |s| {
                if let Some(cfg) = s.cfg() {
                    s.move_crowded_profiles(cfg);
                }
            });
            return;
        }
        if self.retiring_for(path, pids) {
            // The real app moved into this decoy and has its files open: the
            // decoy goes once it has closed (see retire_decoy).
            logf!(
                self.log,
                "instant: {path} is held open by its real app; the decoy goes once the app has closed"
            );
            return;
        }
        if !self.once(&format!("blocked|{}", path.to_lowercase()), HOUR) {
            return;
        }
        let mut name = gofs::base(path);
        if let Some(id) = self.eng.is_bait(path)
            && let Some(bs) = st.as_ref().and_then(|st| st.baits.get(&id))
        {
            name = bs.name.clone();
        }
        self.eng.system_alert(
            alerts::KIND_TAMPER,
            TIER_WARN,
            &format!("A bait is being held open: {name}"),
            &format!(
                "{} keeps this bait open, so ABA can't guard it for instant freeze. Reading it is still caught through Windows' event log, a moment later. Holding a bait open like this is one way to weaken ABA.",
                who.join(", ")
            ),
            vec![BaitHit {
                name,
                path: path.to_string(),
                access: "held open".into(),
                time: Some(Local::now()),
                ..Default::default()
            }],
        );
    }
}
