//! The clipboard side, on Windows (Go: `guard_windows.go`).
//!
//! A Guard owns a hidden message-only window on its own thread. A cycle saves
//! what's on the clipboard, puts a bait on it and watches for a few seconds;
//! if a clipper swaps it, the cycle works out which program did (identify) and
//! leaves that program paused, and `finish` puts the person's clipboard back.
//!
//! Whatever the clipboard had is only ever saved when it can be put back
//! exactly (plain text, and the formats browsers and editors put next to it);
//! anything else (files, pictures, Office objects) means no bait this time.

use std::collections::HashSet;
use std::fmt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::DataExchange::{
    CloseClipboard, CountClipboardFormats, EmptyClipboard, EnumClipboardFormats, GetClipboardData,
    GetClipboardFormatNameW, GetClipboardOwner, GetClipboardSequenceNumber, GetOpenClipboardWindow,
    OpenClipboard, RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{
    GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalSize, GlobalUnlock,
};
use windows::Win32::System::SystemInformation::GetTickCount;
use windows::Win32::System::Threading::{CreateEventW, SetEvent};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
use windows::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetWindowThreadProcessId,
    HWND_MESSAGE, MSG, MsgWaitForMultipleObjects, PM_REMOVE, PeekMessageW, QS_ALLINPUT,
    RegisterClassExW, WINDOW_EX_STYLE, WINDOW_STYLE, WNDCLASSEXW,
};
use windows::core::{HSTRING, PCWSTR, w};

use super::{COINS, Coin, lookalike, looks};
use crate::procinfo;
use crate::session::Helper;

pub(super) const CF_TEXT: u32 = 1;
pub(super) const CF_OEMTEXT: u32 = 7;
pub(super) const CF_UNICODETEXT: u32 = 13;
pub(super) const CF_LOCALE: u32 = 16;
const WM_DESTROYCLIPBOARD: u32 = 0x0307;
pub(super) const MAX_SAVED_BYTES: usize = 8 << 20;
const DEFAULT_WINDOW: Duration = Duration::from_millis(2500);
const DEFAULT_CONFIRM: Duration = Duration::from_millis(1500);

/// Formats that are only there to go with text: browsers, editors and
/// clipboard tools add them. With anything else on the clipboard, no bait.
const TEXT_FORMATS: &[&str] = &[
    "HTML Format",
    "Rich Text Format",
    "Rich Text Format Without Objects",
    "RTF As Text",
    "text/html",
    "text/plain",
    "text/_moz_htmlcontext",
    "text/_moz_htmlinfo",
    "text/x-moz-url-priv",
    "application/x-moz-nativehtml",
    "Chromium internal source URL",
    "Chromium internal source RFH token",
    "Chromium Web Custom MIME Data Format",
    "msSourceUrl",
    "UniformResourceLocator",
    "UniformResourceLocatorW",
    "vscode-editor-data",
    "MSDEVColumnSelect",
    "MSDEVLineSelect",
    "VisualStudioEditorOperationsLineCutCopyClipboardTag",
    "Clipboard Viewer Ignore",
    FLAG_NO_MONITOR,
    FLAG_NO_HISTORY,
    FLAG_NO_CLOUD,
];

/// OLE's bookkeeping, next to what a program copied through it (the new
/// Notepad does): left out, and what it describes put back as plain formats.
const OLE_FORMATS: &[&str] = &["DataObject", "Ole Private Data"];

// What keeps a bait (and the copy put back afterwards) out of Win+V history,
// off other devices, and out of well-behaved clipboard managers.
pub(super) const FLAG_NO_MONITOR: &str = "ExcludeClipboardContentFromMonitorProcessing";
pub(super) const FLAG_NO_HISTORY: &str = "CanIncludeInClipboardHistory";
pub(super) const FLAG_NO_CLOUD: &str = "CanUploadToCloudClipboard";
const FLAGS: [&str; 3] = [FLAG_NO_MONITOR, FLAG_NO_HISTORY, FLAG_NO_CLOUD];

/// Why a cycle put no bait out. It's not a failure: the clipboard held
/// something that can't be put back exactly, or someone was using the PC.
/// Returned inside `anyhow::Error`: find it with `downcast_ref::<Skipped>()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Skipped(pub String);

impl fmt::Display for Skipped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "no bait this time: {}", self.0)
    }
}

impl std::error::Error for Skipped {}

fn skipped(why: impl Into<String>) -> anyhow::Error {
    Skipped(why.into()).into()
}

/// How a bait put out on request (`aba clipboard test`) went, when no
/// clipper was caught.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TestResult {
    #[serde(with = "crate::gojson::gotime")]
    pub time: Option<DateTime<Local>>,
    /// "skipped" (no bait went out, see Skipped), "untouched" (nothing
    /// swapped it), "unproven" (swapped, by a program that couldn't be pinned
    /// down) or "error".
    pub result: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub reason: String,
}

/// Go's `time.Duration` in JSON: integer nanoseconds.
mod nanos {
    use serde::{Deserialize, Deserializer, Serializer};
    use std::time::Duration;

    pub fn serialize<S: Serializer>(d: &Duration, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_i64(d.as_nanos() as i64)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
        Ok(Duration::from_nanos(i64::deserialize(d)?.max(0) as u64))
    }
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// A clipper caught swapping a bait.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    #[serde(with = "crate::gojson::gotime")]
    pub time: Option<DateTime<Local>>,
    pub coin: Coin,
    /// The fake address put on the clipboard.
    pub bait: String,
    /// What it was swapped for: the attacker's address.
    pub replacement: String,
    /// How quickly.
    #[serde(with = "nanos")]
    pub latency: Duration,
    /// The clipper, proven by pausing it: while paused, a fresh bait stayed
    /// put; let go, it swapped that one too. 0 if no program could be pinned
    /// down; `suspects` then lists any that Windows named.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub pid: u32,
    /// How it was found, for the alert.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub how: String,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "crate::gojson::null_default"
    )]
    pub suspects: Vec<u32>,
    /// The clipper is still paused, by the Guard, until `finish`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub held: bool,
    /// Someone started using the PC midway, so the search stopped.
    #[serde(default, skip_serializing_if = "is_false")]
    pub interrupted: bool,
    /// The bait was a real address whose key ABA holds (not a lookalike).
    #[serde(default, skip_serializing_if = "is_false")]
    pub keyed: bool,
}

/// Go's `func() []uint32`.
pub type CandidatesFn = Arc<dyn Fn() -> Vec<u32> + Send + Sync>;
/// Go's `func() uint32`.
pub type LastInputFn = Arc<dyn Fn() -> u32 + Send + Sync>;
/// Go's `func(format string, a ...any)`.
pub type LogFn = Arc<dyn Fn(fmt::Arguments<'_>) + Send + Sync>;
/// Go's `func(Coin) string`.
pub type NewBaitFn = Arc<dyn Fn(&Coin) -> String + Send + Sync>;
/// Go's `func(args ...string) (*session.Helper, error)`.
pub type AsUserFn = Arc<dyn Fn(&[&str]) -> anyhow::Result<Helper> + Send + Sync>;

/// Puts baits on the clipboard of the session it runs in. Its methods may be
/// called from any thread; the clipboard work happens on the Guard's own
/// thread. The fields may be changed after `start`: each call takes them as
/// they are then.
#[derive(Default)]
pub struct Guard {
    /// Lists processes that might be the clipper, for when Windows can't say
    /// (a clipper with no window). Each is only looked at if it has the bait
    /// in its memory. None: only what Windows names is tried.
    pub candidates: Option<CandidatesFn>,
    /// When the person last typed, clicked or moved the mouse, as a tick
    /// count; any change stops a bait at once. None: GetLastInputInfo.
    pub last_input: Option<LastInputFn>,
    pub logf: Option<LogFn>,
    /// How long a bait waits for a swap.
    pub window: Duration,
    /// How long each step of proving a program is the clipper waits.
    pub confirm: Duration,
    /// Makes the address for each bait: `Keys::bait`, for real addresses
    /// whose keys ABA holds. None: lookalikes (invalid addresses; see
    /// `lookalike`).
    pub new_bait: Option<NewBaitFn>,
    /// Starts this program with args as the person logged on to the session,
    /// to save and put back their clipboard (`aba clipboard-keeper`, see
    /// `run_keeper`). As SYSTEM, the Guard can read the plain text of what
    /// most programs copy but not the rest (a browser's HTML, say), and won't
    /// put out a bait over what it couldn't put back. None, or when it fails:
    /// the Guard does it itself.
    pub as_user: Option<AsUserFn>,

    /// Tests: put the thread on a private desktop.
    pub(super) on_thread: Option<Box<dyn FnOnce() -> anyhow::Result<()> + Send + Sync>>,
    running: Option<Running>,
}

struct Running {
    jobs: mpsc::Sender<Job>,
    wake: Arc<OwnedHandle>,
    done: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

type Job = Box<dyn FnOnce(&mut State) + Send>;

/// The Guard's fields as one call sees them.
#[derive(Clone)]
pub(super) struct Cfg {
    pub(super) candidates: Option<CandidatesFn>,
    pub(super) last_input: LastInputFn,
    pub(super) logf: LogFn,
    pub(super) window: Duration,
    pub(super) confirm: Duration,
    pub(super) new_bait: Option<NewBaitFn>,
    pub(super) as_user: Option<AsUserFn>,
}

/// What lives on the Guard's thread.
pub(super) struct State {
    pub(super) cfg: Cfg,
    pub(super) hwnd: HWND,
    pub(super) self_pid: u32,
    /// The person's clipboard, kept until finish.
    pub(super) saved: Vec<ClipFormat>,
    /// saved holds something to put back.
    pub(super) have: bool,
    /// Baits out this cycle.
    pub(super) baits: Vec<String>,
    /// The clipper, paused until finish.
    pub(super) held: u32,
    /// last_input when the cycle began.
    pub(super) input: u32,
    /// Next coin to try in a pause test.
    pub(super) coin: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct ClipFormat {
    pub(super) id: u32,
    /// A registered format's name ("" for Windows' own).
    pub(super) name: String,
    pub(super) data: Vec<u8>,
}

/// One Guard per process: the window procedure needs to find it.
static CURRENT: AtomicBool = AtomicBool::new(false);
/// Set by the window procedure: which program had the clipboard open when
/// it emptied the bait.
static DESTROYED_BY: AtomicU32 = AtomicU32::new(0);

fn handle(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

impl Guard {
    /// Starts the Guard's thread and window.
    pub fn start(&mut self) -> anyhow::Result<()> {
        if CURRENT.swap(true, Ordering::SeqCst) {
            anyhow::bail!("clipbait: a guard is already running in this process");
        }
        let r = self.start_thread();
        if r.is_err() {
            CURRENT.store(false, Ordering::SeqCst);
        }
        r
    }

    fn start_thread(&mut self) -> anyhow::Result<()> {
        if self.window.is_zero() {
            self.window = DEFAULT_WINDOW;
        }
        if self.confirm.is_zero() {
            self.confirm = DEFAULT_CONFIRM;
        }
        if self.logf.is_none() {
            self.logf = Some(Arc::new(|_| {}));
        }
        if self.last_input.is_none() {
            self.last_input = Some(Arc::new(last_input));
        }
        // SAFETY: plain auto-reset event; owned right after.
        let ev = unsafe { CreateEventW(None, false, false, PCWSTR::null())? };
        // SAFETY: ev is a fresh handle nobody else owns.
        let wake = Arc::new(unsafe { OwnedHandle::from_raw_handle(ev.0) });
        let done = Arc::new(AtomicBool::new(false));
        let (jobs, rx) = mpsc::channel::<Job>();
        let (started_tx, started_rx) = mpsc::channel();
        let cfg = self.cfg();
        let on_thread = self.on_thread.take();
        let (w, d) = (wake.clone(), done.clone());
        let thread = std::thread::spawn(move || guard_loop(cfg, on_thread, w, d, rx, started_tx));
        match started_rx.recv() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => {
                let _ = thread.join();
                return Err(e);
            }
            Err(_) => {
                let _ = thread.join();
                anyhow::bail!("clipbait: the guard's thread died starting");
            }
        }
        self.running = Some(Running {
            jobs,
            wake,
            done,
            thread: Some(thread),
        });
        Ok(())
    }

    fn cfg(&self) -> Cfg {
        Cfg {
            candidates: self.candidates.clone(),
            last_input: self
                .last_input
                .clone()
                .unwrap_or_else(|| Arc::new(last_input)),
            logf: self.logf.clone().unwrap_or_else(|| Arc::new(|_| {})),
            window: self.window,
            confirm: self.confirm,
            new_bait: self.new_bait.clone(),
            as_user: self.as_user.clone(),
        }
    }

    /// Puts the clipboard back if a cycle left it baited, lets go of a held
    /// clipper, and ends the thread. Dropping a running Guard does the same.
    pub fn stop(&mut self) {
        self.running = None; // see Running's Drop
    }

    /// Runs f on the Guard's thread and waits for it. None if the Guard isn't
    /// running.
    pub(super) fn r#do<R: Send + 'static>(
        &self,
        f: impl FnOnce(&mut State) -> R + Send + 'static,
    ) -> Option<R> {
        let r = self.running.as_ref()?;
        let cfg = self.cfg();
        let (tx, rx) = mpsc::channel();
        let job: Job = Box::new(move |st: &mut State| {
            st.cfg = cfg;
            let _ = tx.send(f(st));
        });
        r.jobs.send(job).ok()?;
        loop {
            // SAFETY: valid event handle.
            let _ = unsafe { SetEvent(handle(&r.wake)) }; // again, in case the thread was busy when first woken
            match rx.recv_timeout(Duration::from_millis(50)) {
                Ok(v) => return Some(v),
                Err(mpsc::RecvTimeoutError::Timeout) => {}
                Err(mpsc::RecvTimeoutError::Disconnected) => return None,
            }
        }
    }

    /// Puts one bait of coin out and watches it. It returns `Ok(None)` when
    /// nothing swapped it, a `Skipped` error when no bait went out, and a
    /// Finding when a clipper swapped it. After a Finding, call `finish` once
    /// the clipper has been dealt with: it stays paused, and the bait on the
    /// clipboard, until then.
    pub fn cycle(&self, c: &Coin) -> anyhow::Result<Option<Finding>> {
        let c = c.clone();
        self.r#do(move |st| st.cycle(&c))
            .unwrap_or_else(|| Err(anyhow::anyhow!("clipbait: the guard isn't running")))
    }

    /// Lets go of a clipper the last cycle left paused (pause it yourself
    /// first to keep it frozen) and puts the person's clipboard back.
    pub fn finish(&self) {
        self.r#do(State::finish);
    }
}

// Its methods may be called from any thread.
const _: fn() = || {
    fn send_sync<T: Send + Sync>() {}
    send_sync::<Guard>();
};

impl Drop for Running {
    fn drop(&mut self) {
        self.done.store(true, Ordering::SeqCst);
        // SAFETY: valid event handle.
        let _ = unsafe { SetEvent(handle(&self.wake)) };
        if let Some(t) = self.thread.take() {
            let _ = t.join(); // the thread finishes the cycle on its way out
        }
        CURRENT.store(false, Ordering::SeqCst);
    }
}

/// The Guard's thread. It keeps handling the window's messages even between
/// cycles: once the Guard has put the clipboard back it owns it, and whoever
/// copies something next waits for its window to answer.
fn guard_loop(
    cfg: Cfg,
    on_thread: Option<Box<dyn FnOnce() -> anyhow::Result<()> + Send + Sync>>,
    wake: Arc<OwnedHandle>,
    done: Arc<AtomicBool>,
    jobs: mpsc::Receiver<Job>,
    started: mpsc::Sender<anyhow::Result<()>>,
) {
    if let Some(f) = on_thread
        && let Err(e) = f()
    {
        let _ = started.send(Err(e));
        return;
    }
    let hwnd = make_window();
    if hwnd.is_invalid() {
        let _ = started.send(Err(anyhow::anyhow!(
            "clipbait: could not create the guard's window"
        )));
        return;
    }
    let mut st = State {
        cfg,
        hwnd,
        self_pid: std::process::id(),
        saved: Vec::new(),
        have: false,
        baits: Vec::new(),
        held: 0,
        input: 0,
        coin: 0,
    };
    let _ = started.send(Ok(()));
    loop {
        // SAFETY: valid event handle.
        unsafe {
            MsgWaitForMultipleObjects(Some(&[handle(&wake)]), false, 1000, QS_ALLINPUT);
        }
        pump();
        if done.load(Ordering::SeqCst) {
            break;
        }
        match jobs.try_recv() {
            Ok(job) => job(&mut st),
            Err(mpsc::TryRecvError::Empty) => {}
            Err(mpsc::TryRecvError::Disconnected) => break,
        }
    }
    st.finish(); // Go: Stop calls Finish first
    // SAFETY: our own window, on this thread.
    let _ = unsafe { DestroyWindow(hwnd) };
}

struct Observation {
    swapped: bool,
    interrupted: bool,
    text: String,
    latency: Duration,
    // Who Windows says did it: the clipboard's owner the moment it changed
    // and once it could be read, and which window had it open when it wiped
    // the bait (we owned the bait, so Windows told us, mid-wipe).
    owner_first: u32,
    owner_after: u32,
    wiped_by: u32,
}

impl Observation {
    fn none() -> Self {
        Observation {
            swapped: false,
            interrupted: false,
            text: String::new(),
            latency: Duration::ZERO,
            owner_first: 0,
            owner_after: 0,
            wiped_by: 0,
        }
    }
}

impl State {
    fn logf(&self, args: fmt::Arguments<'_>) {
        (self.cfg.logf)(args)
    }

    fn last_input(&self) -> u32 {
        (self.cfg.last_input)()
    }

    fn cycle(&mut self, c: &Coin) -> anyhow::Result<Option<Finding>> {
        self.finish();
        self.input = self.last_input();
        let (saved, start) = self.snapshot()?;
        self.saved = saved;
        self.have = true;
        let bait = self.new_bait(c);
        let at = match self.set_bait(&bait, start) {
            Ok(at) => at,
            Err(e) => {
                self.have = false;
                return Err(e);
            }
        };
        let o = self.watch(&bait, at, self.cfg.window);
        if o.interrupted {
            self.finish();
            return Err(skipped("someone started using the PC"));
        }
        if !o.swapped {
            self.finish();
            return Ok(None);
        }
        if !o.text.is_empty() && !looks(&o.text) {
            // Something copied that isn't an address (the person, a remote
            // desktop passing on a copy from the other side): theirs now, leave it.
            self.have = false;
            self.baits.clear();
            return Err(skipped("something else was copied"));
        }
        let mut f = Finding {
            time: Some(Local::now()),
            coin: c.clone(),
            bait,
            replacement: o.text.clone(),
            latency: o.latency,
            keyed: self.cfg.new_bait.is_some(),
            ..Default::default()
        };
        self.identify(&mut f, &o);
        if f.replacement.is_empty() && f.pid == 0 {
            // Wiped, but by nothing that could be pinned down: that alone isn't
            // proof of a clipper (a tool that clears the clipboard could do it).
            self.logf(format_args!("clipboard bait: the bait was wiped right after it went out, by a program that couldn't be pinned down"));
            self.finish();
            return Ok(None);
        }
        Ok(Some(f))
    }

    fn new_bait(&self, c: &Coin) -> String {
        if let Some(nb) = &self.cfg.new_bait {
            let b = nb(c);
            if !b.is_empty() {
                return b;
            }
        }
        lookalike(c)
    }

    pub(super) fn finish(&mut self) {
        if self.held != 0 {
            let _ = procinfo::resume(self.held);
            self.held = 0;
        }
        if self.have {
            self.restore();
        }
        self.have = false;
        self.saved.clear();
        self.baits.clear();
    }

    /// Copies what's on the clipboard, if it can all be put back exactly.
    /// It returns the clipboard's sequence number at the time.
    fn snapshot(&mut self) -> anyhow::Result<(Vec<ClipFormat>, u32)> {
        if self.cfg.as_user.is_some() {
            match self.keeper_save() {
                Ok(v) => return Ok(v),
                Err(e) if e.downcast_ref::<Skipped>().is_some() => return Err(e),
                Err(e) => self.logf(format_args!(
                    "clipboard bait: saving the clipboard as the person: {e:#} (trying as SYSTEM)"
                )),
            }
        }
        read_clipboard(self.hwnd)
    }

    /// Puts the saved clipboard back, unless something new was copied in the
    /// meantime: then that stays.
    fn restore(&mut self) {
        if self.cfg.as_user.is_some() {
            match self.keeper_restore() {
                Ok(()) => return,
                Err(e) => self.logf(format_args!(
                    "clipboard bait: putting the clipboard back as the person: {e:#} (trying as SYSTEM)"
                )),
            }
        }
        let baits = &self.baits;
        if !write_clipboard(self.hwnd, &self.saved, |s| baits.iter().any(|b| b == s)) {
            self.logf(format_args!(
                "clipboard bait: couldn't open the clipboard to put it back"
            ));
        }
    }

    /// Puts text on the clipboard as a bait. if_at, if not 0, is the sequence
    /// number the clipboard must still have (nothing copied since).
    pub(super) fn set_bait(&mut self, text: &str, if_at: u32) -> anyhow::Result<u32> {
        if !open_clip(Some(self.hwnd)) {
            return Err(skipped("another program has the clipboard open"));
        }
        let _close = ClipGuard;
        if if_at != 0 && seq() != if_at {
            return Err(skipped("something was just copied"));
        }
        empty_clipboard();
        if !set_text(text) {
            anyhow::bail!("clipbait: could not put the bait on the clipboard");
        }
        set_flags();
        self.baits.push(text.to_string());
        DESTROYED_BY.store(0, Ordering::SeqCst);
        Ok(seq())
    }

    /// Waits up to timeout for the clipboard to change from bait. A bait wiped
    /// and left empty counts as a change (text ""): a clipper that opens the
    /// clipboard with no window gets its address refused by Windows after it
    /// has wiped the clipboard, so that's all a swap by one of those may leave.
    fn watch(&self, bait: &str, mut start: u32, timeout: Duration) -> Observation {
        const SETTLE: Duration = Duration::from_millis(50); // an empty clipboard may be about to be filled
        let t0 = Instant::now();
        let mut empty_since: Option<Instant> = None;
        let mut first = 0u32; // owner when the change was first seen
        while t0.elapsed() < timeout {
            pump();
            if self.last_input() != self.input {
                return Observation {
                    interrupted: true,
                    ..Observation::none()
                };
            }
            if seq() == start {
                std::thread::sleep(Duration::from_millis(1));
                continue;
            }
            if first == 0 {
                first = clipboard_owner();
            }
            if !open_clip(Some(self.hwnd)) {
                continue; // still busy: look again
            }
            let (text, empty) = (read_text(), count_formats() == 0);
            close_clip();
            if text.is_empty() && !empty {
                // Something without text: someone copied a picture or files over it.
                return Observation {
                    swapped: true,
                    text: "(not text)".into(),
                    latency: t0.elapsed(),
                    ..Observation::none()
                };
            }
            if text.is_empty() {
                let since = *empty_since.get_or_insert_with(Instant::now);
                if since.elapsed() < SETTLE {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
            }
            pump();
            let mut o = Observation {
                text,
                latency: t0.elapsed(),
                owner_first: first,
                wiped_by: DESTROYED_BY.load(Ordering::SeqCst),
                ..Observation::none()
            };
            o.owner_after = clipboard_owner();
            if o.text != bait {
                o.swapped = true;
                return o;
            }
            start = seq();
            first = 0;
            empty_since = None;
        }
        Observation::none()
    }

    /// Works out which program swapped the bait, and proves it: paused, it
    /// must leave a fresh bait alone; let go, it must swap that one too. The
    /// programs Windows names (the clipboard's owner, whoever had it open
    /// while wiping the bait) are tried first. A clipper with no window of its
    /// own leaves no name, so then each candidate with the bait in its memory
    /// is tried.
    fn identify(&mut self, f: &mut Finding, o: &Observation) {
        let mut tried: HashSet<u32> = [0, self.self_pid].into();
        let named = [
            (
                o.owner_first,
                "it took over the clipboard to swap the address",
            ),
            (
                o.wiped_by,
                "it had the clipboard open while it wiped the address",
            ),
            (
                o.owner_after,
                "it took over the clipboard to swap the address",
            ),
        ];
        for (pid, _) in named {
            if pid != 0 && pid != self.self_pid && !f.suspects.contains(&pid) {
                f.suspects.push(pid);
            }
        }
        for (pid, how) in named {
            if self.try_pid(f, &mut tried, pid, how) {
                return;
            }
        }
        let Some(candidates) = self.cfg.candidates.clone() else {
            return;
        };
        for pid in candidates() {
            if tried.contains(&pid) {
                continue;
            }
            if !super::memory_windows::holds(pid, &[&f.bait, &f.replacement]) {
                continue;
            }
            if self.try_pid(
                f,
                &mut tried,
                pid,
                "it had the address in its memory, and the swapping stopped while it was paused",
            ) {
                return;
            }
            if f.interrupted {
                return;
            }
        }
    }

    fn try_pid(&mut self, f: &mut Finding, tried: &mut HashSet<u32>, pid: u32, how: &str) -> bool {
        if !tried.insert(pid) {
            return false;
        }
        let (ok, interrupted) = self.pause_test(pid);
        if interrupted {
            f.interrupted = true;
            return true;
        }
        if ok {
            f.pid = pid;
            f.how = how.to_string();
            f.held = true;
        }
        ok
    }

    /// Says when the mouse or keyboard was last used, for the log when that
    /// stopped a cycle.
    fn input_note(&self) -> String {
        // SAFETY: no arguments.
        let now = unsafe { GetTickCount() };
        let last = self.last_input();
        format!(
            "the mouse or keyboard was used {} ms ago ({} ms after this bait began)",
            now.wrapping_sub(last),
            last.wrapping_sub(self.input)
        )
    }

    /// Proves pid is the clipper: paused, it leaves a fresh bait alone; let
    /// go, it swaps it. Proven, it's paused again and held until finish.
    ///
    /// Two things must never happen to a paused program, or copying and
    /// pasting stops working for everyone until it's let go: it must not own
    /// the clipboard (whoever empties it next waits for the owner's window to
    /// answer, and a paused one never does), and it must not be paused with
    /// the clipboard open. So the Guard opens the clipboard and takes it over
    /// first, and pauses the program while it has the clipboard open itself
    /// (see take_over). Returns (proven, interrupted).
    fn pause_test(&mut self, pid: u32) -> (bool, bool) {
        let bait = self.new_bait(&COINS[self.coin % COINS.len()]);
        self.coin += 1;
        let Some(at) = self.take_over(&bait, pid) else {
            return (false, false);
        };
        self.baits.push(bait.clone());
        let o = self.watch(&bait, at, self.cfg.confirm);
        let _ = procinfo::resume(pid);
        if o.interrupted {
            let note = self.input_note();
            self.logf(format_args!(
                "clipboard bait: stopped proving pid {pid} (while paused): {note}"
            ));
            return (false, true);
        }
        if o.swapped {
            self.logf(format_args!(
                "clipboard bait: pid {pid} paused, yet the bait was swapped"
            ));
            return (false, false); // something else did it
        }
        let o = self.watch(&bait, at, self.cfg.confirm);
        if o.interrupted {
            let note = self.input_note();
            self.logf(format_args!(
                "clipboard bait: stopped proving pid {pid} (let go): {note}"
            ));
            return (false, true);
        }
        if !o.swapped || !(looks(&o.text) || o.text.is_empty()) {
            self.logf(format_args!(
                "clipboard bait: pid {pid} let go, and the bait wasn't swapped"
            ));
            return (false, false);
        }
        if self.take_over(&o.text, pid).is_none() {
            self.logf(format_args!(
                "clipboard bait: pid {pid} is the clipper, but couldn't be paused again"
            ));
            return (false, false);
        }
        self.held = pid;
        (true, false)
    }

    /// Makes the Guard the clipboard's owner with text on it and, while it
    /// still has the clipboard open, pauses pid. Holding the clipboard open is
    /// what guarantees pid doesn't have it open at the moment it's paused.
    /// (pid is still running while the clipboard is emptied, so if it was the
    /// owner, it answers.) It returns the clipboard's sequence number
    /// afterwards.
    fn take_over(&mut self, text: &str, pid: u32) -> Option<u32> {
        if !open_clip(Some(self.hwnd)) {
            self.logf(format_args!(
                "clipboard bait: the clipboard stayed busy, so pid {pid} wasn't tested"
            ));
            return None;
        }
        empty_clipboard();
        set_text(text);
        set_flags();
        let r = procinfo::suspend(pid);
        DESTROYED_BY.store(0, Ordering::SeqCst);
        close_clip();
        if let Err(e) = r {
            self.logf(format_args!(
                "clipboard bait: couldn't pause pid {pid}: {e:#}"
            ));
            return None;
        }
        Some(seq())
    }
}

/// Copies what's on the clipboard, opened with hwnd, if it can all be put
/// back exactly. It returns the clipboard's sequence number then.
pub(super) fn read_clipboard(hwnd: HWND) -> anyhow::Result<(Vec<ClipFormat>, u32)> {
    if !open_clip(Some(hwnd)) {
        return Err(skipped("another program has the clipboard open"));
    }
    let _close = ClipGuard;
    let at = seq();
    let mut out = Vec::new();
    let mut total = 0usize;
    let mut f = enum_formats(0);
    while f != 0 {
        let reg = format_name(f);
        if OLE_FORMATS.contains(&reg.as_str()) {
            f = enum_formats(f);
            continue; // OLE's own bookkeeping: see OLE_FORMATS
        }
        let name = if reg.is_empty() {
            format!("format {f}")
        } else {
            reg.clone()
        };
        if ![CF_TEXT, CF_OEMTEXT, CF_UNICODETEXT, CF_LOCALE].contains(&f)
            && !TEXT_FORMATS.contains(&name.as_str())
        {
            return Err(skipped(format!(
                "the clipboard holds more than text ({name})"
            )));
        }
        match read_format(f) {
            None if [CF_TEXT, CF_OEMTEXT, CF_LOCALE].contains(&f) => {} // Windows makes these from the text again when it's put back
            None => {
                // Typically: the program that copied it hasn't handed it over
                // yet (it gives it when asked, and isn't answering).
                return Err(skipped(format!(
                    "part of the clipboard couldn't be read ({name})"
                )));
            }
            Some(data) => {
                total += data.len();
                if total > MAX_SAVED_BYTES {
                    return Err(skipped("what's on the clipboard is very large"));
                }
                out.push(ClipFormat {
                    id: f,
                    name: reg,
                    data,
                });
            }
        }
        f = enum_formats(f);
    }
    Ok((out, at))
}

/// Puts saved back on the clipboard, opened with hwnd, unless something new
/// was copied in the meantime (is_bait tells a bait from that). It reports
/// false if the clipboard couldn't be opened.
pub(super) fn write_clipboard(
    hwnd: HWND,
    saved: &[ClipFormat],
    is_bait: impl Fn(&str) -> bool,
) -> bool {
    if !open_clip(Some(hwnd)) {
        return false;
    }
    let _close = ClipGuard;
    let now = read_text();
    let wiped = now.is_empty() && count_formats() == 0;
    if !is_bait(&now) && !looks(&now) && !wiped {
        return true; // not ours, nor a clipper's swap: someone copied something since
    }
    empty_clipboard();
    let mut flags = HashSet::new();
    for f in saved {
        let id = if f.name.is_empty() {
            f.id
        } else {
            register_format(&f.name) // the same number everywhere, but don't count on it
        };
        if id != 0 {
            set_format(id, &f.data);
            flags.insert(id);
        }
    }
    if !saved.is_empty() {
        // It's already in Win+V history and synced: don't add it again.
        for name in FLAGS {
            let id = register_format(name);
            if id != 0 && !flags.contains(&id) {
                set_format(id, &[0; 4]);
            }
        }
    }
    true
}

// ---------- Windows clipboard plumbing ----------

/// Closes the clipboard when dropped (Go: `defer closeClip()`).
pub(super) struct ClipGuard;

impl Drop for ClipGuard {
    fn drop(&mut self) {
        close_clip();
    }
}

pub(super) fn seq() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetClipboardSequenceNumber() }
}

fn last_input() -> u32 {
    let mut lii = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: valid, sized struct.
    let _ = unsafe { GetLastInputInfo(&mut lii) };
    lii.dwTime
}

/// Opens the clipboard, waiting a little if another program has it. It keeps
/// answering the window's messages meanwhile: the program that has the
/// clipboard open may be waiting for this window to answer one (it's
/// emptying a clipboard this window owns). None: with no window.
pub(super) fn open_clip(hwnd: Option<HWND>) -> bool {
    for _ in 0..100 {
        // SAFETY: hwnd is ours (or none).
        if unsafe { OpenClipboard(hwnd) }.is_ok() {
            return true;
        }
        pump();
        std::thread::sleep(Duration::from_millis(2));
    }
    false
}

pub(super) fn close_clip() {
    // SAFETY: no arguments.
    let _ = unsafe { CloseClipboard() };
}

pub(super) fn empty_clipboard() -> bool {
    // SAFETY: the clipboard is open.
    unsafe { EmptyClipboard() }.is_ok()
}

pub(super) fn enum_formats(after: u32) -> u32 {
    // SAFETY: the clipboard is open.
    unsafe { EnumClipboardFormats(after) }
}

pub(super) fn format_name(f: u32) -> String {
    if f < 0xC000 {
        return String::new();
    }
    let mut buf = [0u16; 256];
    // SAFETY: valid buffer.
    let n = unsafe { GetClipboardFormatNameW(f, &mut buf) };
    String::from_utf16_lossy(&buf[..n.max(0) as usize])
}

pub(super) fn count_formats() -> i32 {
    // SAFETY: no arguments.
    unsafe { CountClipboardFormats() }
}

pub(super) fn register_format(name: &str) -> u32 {
    // SAFETY: valid string.
    unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) }
}

fn read_format(f: u32) -> Option<Vec<u8>> {
    // SAFETY: the clipboard is open.
    let h = unsafe { GetClipboardData(f) }.ok()?;
    let h = HGLOBAL(h.0);
    // SAFETY: h is the clipboard's memory, valid while it's open.
    unsafe {
        let size = GlobalSize(h);
        let p = GlobalLock(h);
        if p.is_null() {
            return None;
        }
        let out = std::slice::from_raw_parts(p as *const u8, size).to_vec();
        let _ = GlobalUnlock(h);
        Some(out)
    }
}

pub(super) fn read_text() -> String {
    match read_format(CF_UNICODETEXT) {
        Some(data) if data.len() >= 2 => {
            let u: Vec<u16> = data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .take_while(|&c| c != 0)
                .collect();
            String::from_utf16_lossy(&u)
        }
        _ => String::new(),
    }
}

/// Puts a copy of data on the open clipboard as format f.
pub(super) fn set_format(f: u32, data: &[u8]) -> bool {
    let n = data.len().max(1);
    // SAFETY: a fresh allocation of n bytes; handed to the clipboard, or freed.
    unsafe {
        let Ok(h) = GlobalAlloc(GMEM_MOVEABLE, n) else {
            return false;
        };
        let p = GlobalLock(h);
        if p.is_null() {
            let _ = GlobalFree(Some(h));
            return false;
        }
        std::ptr::copy_nonoverlapping(data.as_ptr(), p as *mut u8, data.len());
        let _ = GlobalUnlock(h);
        if SetClipboardData(f, Some(HANDLE(h.0))).is_err() {
            let _ = GlobalFree(Some(h));
            return false;
        }
    }
    true
}

/// Puts text on the open clipboard, as Unicode text (with its NUL).
pub(super) fn set_text(text: &str) -> bool {
    let b: Vec<u8> = text
        .encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect();
    set_format(CF_UNICODETEXT, &b)
}

/// Marks what's on the open clipboard as kept out of history and the cloud.
fn set_flags() {
    for name in FLAGS {
        let id = register_format(name);
        if id != 0 {
            set_format(id, &[0; 4]);
        }
    }
}

pub(super) fn hwnd_pid(h: HWND) -> u32 {
    if h.is_invalid() {
        return 0;
    }
    let mut pid = 0u32;
    // SAFETY: valid out pointer.
    unsafe { GetWindowThreadProcessId(h, Some(&mut pid)) };
    pid
}

/// The pid of the clipboard's owner (0: none).
pub(super) fn clipboard_owner() -> u32 {
    // SAFETY: no arguments.
    unsafe { GetClipboardOwner() }.map_or(0, hwnd_pid)
}

pub(super) fn pump() {
    let mut m = MSG::default();
    // SAFETY: valid MSG.
    unsafe {
        while PeekMessageW(&mut m, None, 0, 0, PM_REMOVE).as_bool() {
            DispatchMessageW(&m);
        }
    }
}

unsafe extern "system" fn wnd_proc(h: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
    if msg == WM_DESTROYCLIPBOARD {
        // Sent to us, the bait's owner, from inside the other program's
        // EmptyClipboard: it still has the clipboard open right now.
        if CURRENT.load(Ordering::SeqCst) {
            // SAFETY: no arguments.
            let w = unsafe { GetOpenClipboardWindow() }.unwrap_or_default();
            DESTROYED_BY.store(hwnd_pid(w), Ordering::SeqCst);
        }
        return LRESULT(0);
    }
    // SAFETY: the arguments Windows gave us.
    unsafe { DefWindowProcW(h, msg, wp, lp) }
}

static CLASS_REGISTERED: std::sync::Once = std::sync::Once::new();

/// A hidden message-only window (invalid if it couldn't be made).
pub(super) fn make_window() -> HWND {
    let name = w!("ABAClipboardBait");
    CLASS_REGISTERED.call_once(|| {
        let wc = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            lpfnWndProc: Some(wnd_proc),
            lpszClassName: name,
            ..Default::default()
        };
        // SAFETY: valid class description with a static name.
        unsafe { RegisterClassExW(&wc) };
    });
    // SAFETY: a registered class; no parent but HWND_MESSAGE.
    unsafe {
        CreateWindowExW(
            WINDOW_EX_STYLE(0),
            name,
            PCWSTR::null(),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            Some(HWND_MESSAGE),
            None,
            None,
            None,
        )
    }
    .unwrap_or_default()
}

/// Destroys a window made by make_window.
pub(super) fn destroy_window(h: HWND) {
    // SAFETY: our own window, on this thread.
    let _ = unsafe { DestroyWindow(h) };
}
