//! Catches a bait reader the moment it opens a bait.
//!
//! How it works, without a kernel driver:
//!
//!  1. ABA holds an exclusive opportunistic lock (oplock) on every bait file.
//!  2. When another program opens the bait, Windows pauses that program inside
//!     its "open file" call and tells ABA immediately (an oplock break).
//!  3. Windows doesn't say who opened it, so ABA notes the threads whose kernel
//!     wait began at that moment and are still stuck a few ms later.
//!  4. ABA lets go. The opener wakes at that exact instant; an innocent thread
//!     that happened to get stuck at the same time (e.g. reading a pipe) does
//!     not. Whoever woke is the opener, identified precisely.
//!  5. The service applies the usual verdict and freezes it a few ms after it
//!     opened the bait, without waiting for the event log (0.2-1 s).
//!
//! (An earlier version froze candidates *before* releasing, so the reader got 0
//! bytes, but CI showed that can freeze an innocent bystander. Precision wins.)
//!
//! A program can ask Windows not to pause it (FILE_COMPLETE_IF_OPLOCKED): its
//! open returns at once, so no thread is ever stuck and step 3 finds nobody.
//! That open does leave a handle behind, though, and Windows will say which
//! programs hold a file open. So when nobody wakes, whoever newly holds the
//! bait is the opener ("ghost open"). It can't read through that handle until
//! ABA lets go, and asking not to be paused is itself a sign of evasion.
//!
//! The regular audit-log detection keeps running as a backup in case the
//! opener couldn't be pinpointed.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use windows::Wdk::Storage::FileSystem::{
    FileProcessIdsUsingFileInformation, NtQueryInformationFile,
};
use windows::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, GENERIC_READ, HANDLE, WAIT_OBJECT_0,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
};
use windows::Win32::System::IO::{DeviceIoControl, IO_STATUS_BLOCK, OVERLAPPED};
use windows::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ,
    OPLOCK_LEVEL_CACHE_WRITE, REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER,
    REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER,
    REQUEST_OPLOCK_OUTPUT_FLAG_MODES_PROVIDED,
};
use windows::Win32::System::Threading::{
    CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects, WaitForSingleObject,
};
use windows::core::{HSTRING, PCWSTR};

use crate::procinfo;

#[cfg(test)]
mod tests;

// ---- oplock guard on one file ----

/// Read | handle | write caching: any other open breaks it.
const OPLOCK_RWH: u32 =
    OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE | OPLOCK_LEVEL_CACHE_WRITE;

/// What the kernel writes to while the oplock request is pending: kept at a
/// fixed address (boxed) for as long as the request may still complete.
#[derive(Default)]
struct Io {
    ov: OVERLAPPED,
    inp: REQUEST_OPLOCK_INPUT_BUFFER,
    out: REQUEST_OPLOCK_OUTPUT_BUFFER,
}

/// Holds an oplock on one file. Its event fires when someone opens it.
pub struct Guard {
    pub path: String,
    h: HANDLE,
    event: HANDLE,
    // Kept alive (and in place) while the request is pending in the kernel.
    io: Option<Box<Io>>,
    pending: bool,
    // Programs that already held the file open when the guard was armed
    // (attribute-only handles don't break an oplock): never the opener.
    before: HashSet<u32>,
}

/// Go: `ErrNotGranted`. Another handle is open right now; try again later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotGranted;

impl fmt::Display for NotGranted {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("oplock not granted (file is open elsewhere)")
    }
}

impl std::error::Error for NotGranted {}

/// Opens path and requests an exclusive oplock. The open asks for read
/// access but never reads, so it doesn't produce an audit event.
pub fn arm(path: &str) -> anyhow::Result<Guard> {
    // Backup semantics: with the backup privilege (the service has it) the open
    // succeeds whatever the file's permissions say, so a program running as you
    // can't lock ABA out of a bait by rewriting them.
    // SAFETY: plain Win32 call with a valid path string.
    let h = unsafe {
        CreateFileW(
            &HSTRING::from(path),
            GENERIC_READ.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_OVERLAPPED | FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )?
    };
    // SAFETY: plain Win32 call.
    let ev = match unsafe { CreateEventW(None, true, false, PCWSTR::null()) } {
        Ok(ev) => ev,
        Err(e) => {
            // SAFETY: h is ours and closed once.
            unsafe {
                let _ = CloseHandle(h);
            }
            return Err(e.into());
        }
    };
    let mut io = Box::new(Io {
        ov: OVERLAPPED {
            hEvent: ev,
            ..Default::default()
        },
        inp: REQUEST_OPLOCK_INPUT_BUFFER {
            StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
            StructureLength: size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
            RequestedOplockLevel: OPLOCK_RWH,
            Flags: REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
        },
        out: REQUEST_OPLOCK_OUTPUT_BUFFER::default(),
    });
    let io_ptr: *mut Io = &mut *io;
    // SAFETY: the buffers and OVERLAPPED live in io, which the Guard keeps in
    // place until the request has completed (see Drop).
    let r = unsafe {
        DeviceIoControl(
            h,
            FSCTL_REQUEST_OPLOCK,
            Some((&raw const (*io_ptr).inp).cast()),
            size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
            Some((&raw mut (*io_ptr).out).cast()),
            size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
            None,
            Some(&raw mut (*io_ptr).ov),
        )
    };
    let mut g = Guard {
        path: path.to_string(),
        h,
        event: ev,
        io: Some(io),
        pending: false,
        before: HashSet::new(),
    };
    match r {
        Err(e) if e.code() == ERROR_IO_PENDING.to_hresult() => g.pending = true,
        // Completed immediately (or failed): not held.
        _ => return Err(NotGranted.into()),
    }
    g.before = g.users().into_iter().collect();
    Ok(g)
}

/// The programs (PIDs) that have the file open through h, other than h itself.
fn users_of(h: HANDLE) -> Vec<u32> {
    if h.is_invalid() {
        return Vec::new();
    }
    // FILE_PROCESS_IDS_USING_FILE_INFORMATION: a count, then ULONG_PTR pids.
    let mut buf = vec![0u64; 1 + 64];
    for _ in 0..3 {
        let mut iosb = IO_STATUS_BLOCK::default();
        // SAFETY: buf holds len*8 bytes, 8-byte aligned.
        let r = unsafe {
            NtQueryInformationFile(
                h,
                &mut iosb,
                buf.as_mut_ptr().cast(),
                (buf.len() * 8) as u32,
                FileProcessIdsUsingFileInformation,
            )
        };
        const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xC0000004;
        const STATUS_BUFFER_OVERFLOW: u32 = 0x80000005;
        let r = r.0 as u32;
        if r == STATUS_INFO_LENGTH_MISMATCH || r == STATUS_BUFFER_OVERFLOW {
            buf = vec![0u64; buf.len() * 8];
            continue;
        }
        if r != 0 {
            return Vec::new();
        }
        let n = (buf[0] & 0xFFFF_FFFF) as usize;
        return buf[1..].iter().take(n).map(|&p| p as u32).collect();
    }
    Vec::new()
}

fn new_users_of(h: HANDLE, before: &HashSet<u32>, self_pid: u32) -> Vec<u32> {
    let out: BTreeSet<u32> = users_of(h)
        .into_iter()
        .filter(|&pid| pid != self_pid && pid > 4 && !before.contains(&pid))
        .collect();
    out.into_iter().collect()
}

impl Guard {
    /// The programs (PIDs) that have the file open right now, other than
    /// through this guard. It's what Explorer's "file is open in…" uses. A
    /// program paused inside its open isn't listed yet; one whose open already
    /// returned is.
    pub fn users(&self) -> Vec<u32> {
        users_of(self.h)
    }

    /// The programs holding the file open now that weren't when the guard was
    /// armed, leaving out self_pid (ABA).
    pub fn new_users(&self, self_pid: u32) -> Vec<u32> {
        new_users_of(self.h, &self.before, self_pid)
    }

    /// Signalled when another program opens the file.
    pub fn event(&self) -> HANDLE {
        self.event
    }

    /// Lets go: the paused opener's open completes.
    pub fn release(&mut self) {
        if !self.h.is_invalid() {
            // SAFETY: the handle is ours and closed once.
            unsafe {
                let _ = CloseHandle(self.h);
            }
            self.h = HANDLE::default();
        }
        if !self.event.is_invalid() {
            if self.pending {
                // Closing the file completes the request; wait for the kernel
                // to be done writing to io before it can be freed.
                // SAFETY: the event is ours.
                if unsafe { WaitForSingleObject(self.event, 1000) } != WAIT_OBJECT_0 {
                    // shortcut: never seen; leaking a few bytes beats a use-after-free.
                    if let Some(io) = self.io.take() {
                        Box::leak(io);
                    }
                }
                self.pending = false;
            }
            // SAFETY: the event is ours and closed once.
            unsafe {
                let _ = CloseHandle(self.event);
            }
            self.event = HANDLE::default();
        }
    }

    /// The access the opener asked for, when Windows says.
    pub fn opener_access(&self) -> (u32, bool) {
        match &self.io {
            Some(io) if io.out.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_MODES_PROVIDED != 0 => {
                (io.out.AccessMode, true)
            }
            _ => (0, false),
        }
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.release();
    }
}

// ---- finding the opener ----

/// A thread currently blocked in a kernel ("Executive") wait.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Thread {
    pub pid: u32,
    pub tid: u32,
    /// Tick count when the wait began.
    pub wait_time: u32,
    pub ctx_switches: u32,
}

/// Threads in an Executive wait, excluding PIDs 0, 4 and skip.
pub fn stuck_threads(skip: u32) -> anyhow::Result<Vec<Thread>> {
    let keep = |pid: u32| pid > 4 && pid != skip;
    let ps = procinfo::system_processes(Some(&keep))?;
    Ok(ps
        .iter()
        .flat_map(|p| &p.threads)
        .filter(|t| {
            t.state == procinfo::THREAD_WAITING && t.wait_reason == procinfo::WAIT_EXECUTIVE
        })
        .map(|t| Thread {
            pid: t.pid,
            tid: t.tid,
            wait_time: t.wait_time,
            ctx_switches: t.ctx_switches,
        })
        .collect())
}

/// KUSER_SHARED_DATA.TickCount (low part), same clock as WaitTime.
const SHARED_TICK_ADDR: usize = 0x7FFE_0320;

/// The kernel tick count (~15.6 ms per tick).
pub fn tick() -> u32 {
    // SAFETY: KUSER_SHARED_DATA is mapped read-only at this fixed address in
    // every Windows process.
    unsafe { std::ptr::read_volatile(SHARED_TICK_ADDR as *const u32) }
}

fn same_wait(a: &Thread, b: &Thread) -> bool {
    a.wait_time == b.wait_time && a.ctx_switches == b.ctx_switches
}

/// Threads that got stuck at tick0 (the break) and are still stuck after
/// settle. The opener is always among them, but so may be an innocent thread
/// that happened to start a long wait (e.g. a pipe read) at the same moment,
/// which is why [`woke`] is used to tell them apart.
pub fn find_stuck(tick0: u32, skip: u32, settle: Duration) -> Vec<Thread> {
    std::thread::sleep(settle / 3);
    let Ok(s1) = stuck_threads(skip) else {
        return Vec::new();
    };
    std::thread::sleep(settle - settle / 3);
    let Ok(s2) = stuck_threads(skip) else {
        return Vec::new();
    };
    let later: HashMap<(u32, u32), Thread> = s2.into_iter().map(|t| ((t.pid, t.tid), t)).collect();
    s1.into_iter()
        .filter(|t| {
            // Started waiting well before or after the open: not it.
            !(t.wait_time.wrapping_add(3) < tick0 || t.wait_time > tick0.wrapping_add(2))
        })
        // Still stuck in the very same wait.
        .filter(|t| {
            later
                .get(&(t.pid, t.tid))
                .is_some_and(|t2| same_wait(t, t2))
        })
        .collect()
}

/// The PIDs of stuck threads that left their wait right after we released
/// the oplock: the opener wakes at that exact moment, while innocent threads
/// stuck on something else keep waiting.
pub fn woke(stuck: &[Thread], skip: u32, after: Duration) -> Vec<u32> {
    if stuck.is_empty() {
        return Vec::new();
    }
    std::thread::sleep(after);
    let Ok(now) = stuck_threads(skip) else {
        return Vec::new();
    };
    let still: HashMap<(u32, u32), Thread> = now.into_iter().map(|t| ((t.pid, t.tid), t)).collect();
    let pids: BTreeSet<u32> = stuck
        .iter()
        // Still in the same wait: not the opener.
        .filter(|t| !still.get(&(t.pid, t.tid)).is_some_and(|n| same_wait(t, n)))
        .map(|t| t.pid)
        .collect();
    pids.into_iter().collect()
}

fn self_in(stuck: &[Thread], self_pid: u32) -> bool {
    self_pid != 0 && stuck.iter().any(|t| t.pid == self_pid)
}

// ---- watcher over all baits ----

/// `on_open(path, at, intent, pids)`.
pub type OnOpenFn = dyn Fn(&str, DateTime<Local>, Intent, &[u32]) + Send + Sync;
/// `on_ghost(path, at, intent, pids, ahead)`.
pub type OnGhostFn = dyn Fn(&str, DateTime<Local>, Intent, &[u32], bool) + Send + Sync;
/// `on_other(path, access)`.
pub type OnOtherFn = dyn Fn(&str, u32) + Send + Sync;
/// `on_blocked(path, pids)`.
pub type OnBlockedFn = dyn Fn(&str, &[u32]) + Send + Sync;
/// `suspect(path, pids) -> pid or 0`.
pub type SuspectFn = dyn Fn(&str, &[u32]) -> u32 + Send + Sync;
/// Go's `Logf(format, args...)`.
pub type LogfFn = dyn Fn(fmt::Arguments<'_>) + Send + Sync;

/// A Win32 event handle, shared between the watcher and one guard thread.
#[derive(Clone, Copy)]
struct Event(HANDLE);
// SAFETY: a kernel handle value is usable from any thread.
unsafe impl Send for Event {}

#[derive(Default)]
struct State {
    /// path -> stop event
    active: HashMap<String, Event>,
    /// paths whose oplock is held right now
    armed: HashSet<String>,
    threads: Vec<JoinHandle<()>>,
}

/// Keeps a guard on every bait and reports openers while they're paused.
///
/// Set the fields, then wrap it in an `Arc`: the guard threads share it.
#[derive(Default)]
pub struct Watcher {
    /// Gets the program(s) that opened the bait, identified by waking up
    /// exactly when ABA let go. It runs a few ms after the open.
    /// intent is what the open asked for (see [`Intent`]).
    pub on_open: Option<Box<OnOpenFn>>,
    /// Gets the program(s) that opened the bait without letting Windows
    /// pause them (see the module comment): found by who holds the file, not by
    /// who woke. When ahead is true it runs before ABA lets go, so they haven't
    /// read through that handle yet.
    pub on_ghost: Option<Box<OnGhostFn>>,
    /// Runs for opens that neither read the contents nor change or delete the
    /// file (security checks, attributes).
    pub on_other: Option<Box<OnOtherFn>>,
    /// Runs when a bait can't be guarded because some program keeps it open
    /// (pids), which switches instant freeze off for that file.
    pub on_blocked: Option<Box<OnBlockedFn>>,
    /// (Optional) picks, among programs paused inside an open, one already
    /// known to be a suspect (sweeping, or a browser created suspended): it's
    /// reported before the open is let go.
    pub suspect: Option<Box<SuspectFn>>,
    pub logf: Option<Box<LogfFn>>,
    /// Go: `Self`, ABA's own PID.
    pub self_pid: u32,
    pub settle: Duration,

    state: Mutex<State>,
}

/// How many seconds a bait must stay un-guardable before `on_blocked`.
static BLOCKED_AFTER: AtomicU64 = AtomicU64::new(10);

fn blocked_after() -> Duration {
    Duration::from_secs(BLOCKED_AFTER.load(Ordering::Relaxed))
}

impl Watcher {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Guards exactly the given paths (arming new ones, releasing removed ones).
    pub fn sync(self: &Arc<Self>, paths: &[String]) {
        let mut st = self.lock();
        st.threads.retain(|t| !t.is_finished());
        let want: HashSet<&str> = paths.iter().map(String::as_str).collect();
        for p in paths {
            if st.active.contains_key(p) {
                continue;
            }
            // SAFETY: plain Win32 call.
            let Ok(stop) = (unsafe { CreateEventW(None, true, false, PCWSTR::null()) }) else {
                continue;
            };
            let stop = Event(stop);
            st.active.insert(p.clone(), stop);
            let (w, path) = (Arc::clone(self), p.clone());
            st.threads
                .push(std::thread::spawn(move || w.guard(&path, stop)));
        }
        st.active.retain(|p, stop| {
            if want.contains(p.as_str()) {
                return true;
            }
            // SAFETY: the guard thread closes it only after it's set.
            unsafe {
                let _ = SetEvent(stop.0);
            }
            false
        });
    }

    /// Lets go of the given paths right away (e.g. before deleting them).
    pub fn release(&self, paths: &[String]) {
        let mut st = self.lock();
        for p in paths {
            if let Some(stop) = st.active.remove(p) {
                // SAFETY: the guard thread closes it only after it's set.
                unsafe {
                    let _ = SetEvent(stop.0);
                }
            }
        }
    }

    /// Releases every guard and waits for them to finish.
    pub fn stop(self: &Arc<Self>) {
        self.sync(&[]);
        let threads = std::mem::take(&mut self.lock().threads);
        for t in threads {
            let _ = t.join();
        }
    }

    /// Count of paths that should be guarded.
    pub fn count(&self) -> usize {
        self.lock().active.len()
    }

    /// How many of them are actually held right now. (A guard is briefly down
    /// after each open; one that stays down means something keeps the file
    /// open, see `on_blocked`.)
    pub fn armed(&self) -> usize {
        let st = self.lock();
        st.active.keys().filter(|p| st.armed.contains(*p)).count()
    }

    fn set_armed(&self, path: &str, on: bool) {
        let mut st = self.lock();
        if on {
            st.armed.insert(path.to_string());
        } else {
            st.armed.remove(path);
        }
    }

    fn logf(&self, args: fmt::Arguments<'_>) {
        if let Some(l) = &self.logf {
            l(args);
        }
    }

    fn guard(&self, path: &str, stop: Event) {
        let stop = stop.0;
        let settle = if self.settle.is_zero() {
            Duration::from_millis(60)
        } else {
            self.settle
        };
        // SAFETY: stop stays open until this function returns.
        let stopped = |d: Duration| unsafe { WaitForSingleObject(stop, d.as_millis() as u32) } == WAIT_OBJECT_0;
        let mut fails = 0;
        let mut busy_since = Instant::now();
        let mut reported = false;
        loop {
            let mut g = match arm(path) {
                Ok(g) => g,
                Err(err) => {
                    fails += 1;
                    if fails == 1 {
                        busy_since = Instant::now();
                        reported = false;
                    }
                    // Busy or missing: retry quietly. But a bait that stays busy
                    // is one some program is holding open, which keeps the guard
                    // off it.
                    if !reported
                        && busy_since.elapsed() >= blocked_after()
                        && err.is::<NotGranted>()
                        && let Some(cb) = &self.on_blocked
                    {
                        reported = true;
                        let pids: Vec<u32> = holders(path)
                            .into_iter()
                            .filter(|&p| p != self.self_pid)
                            .collect();
                        if !pids.is_empty() {
                            self.logf(format_args!(
                                "instant: {path} can't be guarded: held open by {pids:?}"
                            ));
                            self.guarded("on_blocked", || cb(path, &pids));
                        }
                    }
                    // Whoever has it open usually lets go within moments (a
                    // reader that was just let through, or just killed), and until
                    // the guard is back an open of this bait isn't paused: look
                    // again quickly at first.
                    let wait = if busy_since.elapsed() < Duration::from_secs(5) {
                        Duration::from_millis(100)
                    } else {
                        Duration::from_secs(1)
                    };
                    if stopped(wait) {
                        break;
                    }
                    continue;
                }
            };
            fails = 0;
            self.set_armed(path, true);
            // SAFETY: both handles are open.
            let r = unsafe { WaitForMultipleObjects(&[g.event(), stop], false, INFINITE) };
            self.set_armed(path, false);
            if r != WAIT_OBJECT_0 {
                g.release();
                break;
            }
            let (tick0, at) = (tick(), Local::now());
            // Only opens that can read the contents, change them or delete the
            // file count. Windows reports the requested access for some opens
            // (e.g. delete) but not for plain reads, so "unknown" is treated as
            // a possible read.
            let (access, known) = g.opener_access();
            let intent = intent_of(access, known);
            if known && !wants_contents(access) && !wants_change(access) {
                if let Some(cb) = &self.on_other {
                    self.guarded("on_other", || cb(path, access));
                }
                g.release();
                if stopped(Duration::from_millis(150)) {
                    break;
                }
                continue;
            }
            // Whoever holds the bait open at this instant, and didn't before:
            // only a program that asked not to be paused has a handle already.
            // (Asking Windows takes tens of ms, so it runs alongside the wait
            // below.)
            let (h, before, self_pid) = (g.h.0 as usize, &g.before, self.self_pid);
            let (stuck, holders) = std::thread::scope(|s| {
                let hc = s.spawn(move || new_users_of(HANDLE(h as *mut _), before, self_pid));
                // ABA's own threads are included on purpose: when ABA itself
                // reads a bait (health check, repair), its stuck thread is the
                // opener. Leaving it out made any program that happened to wake
                // at that instant look like the opener, and get frozen for a
                // read it never made.
                let stuck = find_stuck(tick0, 0, settle);
                (stuck, hc.join().unwrap_or_default())
            });
            let own = self_in(&stuck, self.self_pid);
            // A ghost open is certain when nobody is paused at all, or when the
            // one program holding the bait is itself stuck (in its read: the
            // open already returned). Reported before letting go, so it hasn't
            // read yet.
            if !own
                && !holders.is_empty()
                && (stuck.is_empty()
                    || (holders.len() == 1 && stuck_pids(&stuck).contains(&holders[0])))
            {
                self.logf(format_args!(
                    "instant: {path} opened by {holders:?} without being paused (ghost open)"
                ));
                self.ghost(path, at, intent, &holders, true);
                g.release();
                if stopped(Duration::from_millis(150)) {
                    break;
                }
                continue;
            }
            // A program already known to be a suspect (sweeping other apps'
            // data, a browser created suspended going through a fake profile)
            // is decided while the open is still paused, so it never gets this
            // file.
            if let Some(suspect) = &self.suspect
                && !own
            {
                let p = self
                    .guarded("suspect", || suspect(path, &stuck_pids(&stuck)))
                    .unwrap_or(0);
                if p != 0 {
                    self.logf(format_args!(
                        "instant: {path} opened while pid {p} (a known suspect) was paused in it"
                    ));
                    self.report(path, at, intent, &[p]);
                    g.release();
                    if stopped(Duration::from_millis(150)) {
                        break;
                    }
                    continue;
                }
            }
            g.release();
            let mut pids = woke(&stuck, 0, Duration::from_millis(3));
            if own {
                pids.clear(); // our own read
            } else if pids.len() > 1 {
                // More than one program woke at that instant: don't guess. The
                // event-log path still catches whichever one actually reads.
                self.logf(format_args!("instant: {path} opened, but {pids:?} all woke at once; leaving it to the event log"));
                pids.clear();
            } else if pids.len() == 1 && !holders.contains(&pids[0]) {
                self.logf(format_args!("instant: {path} opened by pid {}", pids[0]));
            } else if !holders.is_empty() {
                // Either the program that woke already held the bait (its open
                // had returned; it was waiting in a read), or threads were stuck
                // but none woke when ABA let go, so none was the opener: it's
                // whoever holds the file.
                self.logf(format_args!(
                    "instant: {path} opened by {holders:?} without being paused (ghost open)"
                ));
                self.ghost(path, at, intent, &holders, false);
                pids.clear();
            }
            self.report(path, at, intent, &pids);
            // Give the opener time to finish before re-arming (a trusted
            // reader may still hold the file; arm just retries until it's free).
            if stopped(Duration::from_millis(150)) {
                break;
            }
        }
        // SAFETY: this thread owns stop once it's been set.
        unsafe {
            let _ = CloseHandle(stop);
        }
    }

    /// Runs a callback, logging a panic instead of letting it end this
    /// guard's thread (which would leave the bait unguarded). Go crashed the
    /// whole service there instead; see PORT-STATUS.md.
    fn guarded<T>(&self, what: &str, f: impl FnOnce() -> T) -> Option<T> {
        match catch_unwind(AssertUnwindSafe(f)) {
            Ok(v) => Some(v),
            Err(p) => {
                self.logf(format_args!(
                    "instant {what} handler panicked: {}",
                    panic_text(&p)
                ));
                None
            }
        }
    }

    fn report(&self, path: &str, at: DateTime<Local>, intent: Intent, pids: &[u32]) {
        let Some(cb) = &self.on_open else { return };
        if let Err(p) = catch_unwind(AssertUnwindSafe(|| cb(path, at, intent, pids))) {
            self.logf(format_args!(
                "instant freeze handler panicked: {}",
                panic_text(&p)
            ));
        }
    }

    fn ghost(&self, path: &str, at: DateTime<Local>, intent: Intent, pids: &[u32], ahead: bool) {
        let Some(cb) = &self.on_ghost else { return };
        if let Err(p) = catch_unwind(AssertUnwindSafe(|| cb(path, at, intent, pids, ahead))) {
            self.logf(format_args!(
                "instant freeze handler panicked: {}",
                panic_text(&p)
            ));
        }
    }
}

fn panic_text(p: &Box<dyn std::any::Any + Send>) -> String {
    p.downcast_ref::<&str>()
        .map(|s| s.to_string())
        .or_else(|| p.downcast_ref::<String>().cloned())
        .unwrap_or_else(|| "panic".to_string())
}

/// The programs that have path open, without disturbing them (the open asks
/// only for attributes, which breaks no oplock and reads nothing).
pub fn holders(path: &str) -> Vec<u32> {
    // SAFETY: plain Win32 call with a valid path string.
    let Ok(h) = (unsafe {
        CreateFileW(
            &HSTRING::from(path),
            FILE_READ_ATTRIBUTES.0,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            None,
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            None,
        )
    }) else {
        return Vec::new();
    };
    let out = users_of(h);
    // SAFETY: h is ours and closed once.
    unsafe {
        let _ = CloseHandle(h);
    }
    out
}

fn stuck_pids(stuck: &[Thread]) -> Vec<u32> {
    let mut out: Vec<u32> = Vec::new();
    for t in stuck {
        if !out.contains(&t.pid) {
            out.push(t.pid);
        }
    }
    out
}

/// What an open of a bait asked for.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub enum Intent {
    /// It can read the contents (or Windows didn't say what it asked for,
    /// which is how plain reads arrive).
    #[default]
    Read,
    /// It can change the contents and can't read them: an overwrite.
    Write,
    /// It can only delete or rename the file.
    Delete,
}

impl fmt::Display for Intent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Intent::Read => "read",
            Intent::Write => "write",
            Intent::Delete => "delete",
        })
    }
}

const FILE_WRITE_DATA: u32 = 0x00000002;
const FILE_APPEND_DATA: u32 = 0x00000004;
const ACCESS_DELETE: u32 = 0x00010000;
const GENERIC_WRITE: u32 = 0x40000000;

fn intent_of(access: u32, known: bool) -> Intent {
    if !known || wants_contents(access) {
        Intent::Read
    } else if access & (FILE_WRITE_DATA | FILE_APPEND_DATA | GENERIC_WRITE) != 0 {
        Intent::Write
    } else if access & ACCESS_DELETE != 0 {
        Intent::Delete
    } else {
        Intent::Read
    }
}

/// Whether an access mask can change the file's data or delete the file:
/// what ransomware and wipers ask for. (Changing attributes or permissions
/// doesn't count: backup and sync tools do that all day.)
pub fn wants_change(access: u32) -> bool {
    access & (FILE_WRITE_DATA | FILE_APPEND_DATA | ACCESS_DELETE | GENERIC_WRITE) != 0
}

/// Whether an access mask can read the file's data.
pub fn wants_contents(access: u32) -> bool {
    const FILE_READ_DATA: u32 = 0x00000001;
    const FILE_EXECUTE: u32 = 0x00000020;
    const MAXIMUM_ALLOWED: u32 = 0x02000000;
    const GENERIC_ALL: u32 = 0x10000000;
    const GENERIC_EXECUTE: u32 = 0x20000000;
    const GENERIC_READ: u32 = 0x80000000;
    access
        & (FILE_READ_DATA
            | FILE_EXECUTE
            | MAXIMUM_ALLOWED
            | GENERIC_ALL
            | GENERIC_EXECUTE
            | GENERIC_READ)
        != 0
}
