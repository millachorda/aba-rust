//! Go: `guard_windows_test.go`.
//!
//! These tests never touch the real clipboard. The first guard moves the test
//! process into a private window station of its own (which has its own
//! clipboard), and the fake clippers are harmless copies of this test binary
//! started inside it: they only ever swap fake addresses for other fake
//! addresses. Even so, they pause processes and read their memory, so every
//! one is `#[ignore = "VM only"]`. Go's `TestMain` has no equivalent here:
//! the window station is set up by the first `new_guard`, and the fake
//! programs are the ignored test `fake_child`, run with an exact filter.

use std::fs::OpenOptions;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{HANDLE, HWND};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD, THREADENTRY32, Thread32First, Thread32Next,
};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::Win32::System::StationsAndDesktops::{
    CreateDesktopW, CreateWindowStationW, DESKTOP_CONTROL_FLAGS, GetProcessWindowStation,
    GetUserObjectInformationW, HDESK, SetProcessWindowStation, SetThreadDesktop, UOI_NAME,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, OpenThread,
    PROCESS_INFORMATION, ResumeThread, STARTUPINFOW, SuspendThread, THREAD_SUSPEND_RESUME,
    TerminateProcess,
};
use windows::Win32::UI::WindowsAndMessaging::{DispatchMessageW, GetMessageW, MSG};
use windows::core::{PCWSTR, PWSTR, w};

use super::guard_windows::*;
use super::release_windows::free_from_frozen_with;
use super::*;
use crate::procinfo;

const FAKE_ENV: &str = "ABA_CLIPBAIT_FAKE";

/// The private desktop (as a raw handle, for the guard's thread) and its
/// station\desktop path (for children); or why there's none.
static STATION: OnceLock<Result<(isize, String), String>> = OnceLock::new();

/// Moves this process onto a window station of its own, once.
fn private_station() -> Result<(isize, String), String> {
    STATION
        .get_or_init(|| {
            // SAFETY: plain calls with valid arguments; the handles stay open
            // for the life of the test process, as in Go.
            unsafe {
                // Unnamed: Windows names it. (Without admin rights, a name is refused.)
                let ws = CreateWindowStationW(
                    PCWSTR::null(),
                    0,
                    0x37F, /* WINSTA_ALL_ACCESS */
                    None,
                )
                .map_err(|e| format!("CreateWindowStation: {e}"))?;
                let name = object_name(HANDLE(ws.0));
                SetProcessWindowStation(ws).map_err(|e| format!("SetProcessWindowStation: {e}"))?;
                let d = CreateDesktopW(
                    w!("clipbait"),
                    PCWSTR::null(),
                    None,
                    DESKTOP_CONTROL_FLAGS(0),
                    0x1000_0000, // GENERIC_ALL
                    None,
                )
                .map_err(|e| format!("CreateDesktop: {e}"))?;
                Ok((d.0 as isize, format!(r"{name}\clipbait")))
            }
        })
        .clone()
}

/// The name of a window station (or desktop).
fn object_name(h: HANDLE) -> String {
    let mut buf = [0u16; 256];
    let mut need = 0u32;
    // SAFETY: valid buffer of the size given.
    let _ = unsafe {
        GetUserObjectInformationW(
            h,
            UOI_NAME,
            Some(buf.as_mut_ptr().cast()),
            (buf.len() * 2) as u32,
            Some(&mut need),
        )
    };
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

/// Whether this process is on a private window station: the only place the
/// child roles below may touch a clipboard.
pub(super) fn on_private_station() -> bool {
    // SAFETY: no arguments.
    match unsafe { GetProcessWindowStation() } {
        Ok(ws) => !object_name(HANDLE(ws.0)).eq_ignore_ascii_case("WinSta0"),
        Err(_) => false,
    }
}

/// Puts the calling thread on the private desktop.
pub(super) fn to_test_desk() -> anyhow::Result<()> {
    let (desk, _) = private_station().map_err(anyhow::Error::msg)?;
    // SAFETY: the desktop handle stays open for the life of the process.
    unsafe { SetThreadDesktop(HDESK(desk as *mut _))? };
    Ok(())
}

pub(super) fn test_desk_path() -> String {
    private_station().map(|(_, p)| p).unwrap_or_default()
}

/// A running test Guard. Only one Guard may run in a process, so tests that
/// use one take turns (Go runs tests one at a time).
pub(super) struct TestGuard {
    g: Guard,
    _turn: std::sync::MutexGuard<'static, ()>,
}

impl std::ops::Deref for TestGuard {
    type Target = Guard;
    fn deref(&self) -> &Guard {
        &self.g
    }
}

impl std::ops::DerefMut for TestGuard {
    fn deref_mut(&mut self) -> &mut Guard {
        &mut self.g
    }
}

static TURN: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub(super) fn new_guard(mut g: Guard) -> TestGuard {
    let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
    if let Err(e) = private_station() {
        panic!("no private window station, so not touching any clipboard: {e}");
    }
    g.on_thread = Some(Box::new(to_test_desk));
    if g.last_input.is_none() {
        g.last_input = Some(Arc::new(|| 1)); // nobody at the keyboard
    }
    // Generous: these run at low priority next to whatever else the PC is doing.
    if g.window.is_zero() {
        g.window = Duration::from_secs(6);
    }
    if g.confirm.is_zero() {
        g.confirm = Duration::from_secs(3);
    }
    g.logf = Some(Arc::new(|a| eprintln!("{a}")));
    g.start().unwrap();
    TestGuard { g, _turn: turn }
}

/// Sets the private clipboard to text (plus a copy of it in each extra format).
pub(super) fn put(g: &Guard, text: &str, extra: &[&str]) {
    let (text, extra) = (
        text.to_string(),
        extra.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
    );
    let ok = g.r#do(move |st| {
        if !open_clip(Some(st.hwnd)) {
            return false;
        }
        let _close = ClipGuard;
        empty_clipboard();
        let mut ok = set_text(&text);
        for name in &extra {
            ok = ok && set_format(register_format(name), format!("<b>{text}</b>").as_bytes());
        }
        ok
    });
    assert_eq!(ok, Some(true), "couldn't set up the test clipboard");
}

#[derive(Debug, Default)]
pub(super) struct ClipState {
    pub(super) text: String,
    pub(super) formats: Vec<String>,
}

impl ClipState {
    pub(super) fn has(&self, format: &str) -> bool {
        self.formats.iter().any(|f| f == format)
    }
}

pub(super) fn get(g: &Guard) -> ClipState {
    g.r#do(|st| {
        let mut s = ClipState::default();
        if !open_clip(Some(st.hwnd)) {
            return s;
        }
        let _close = ClipGuard;
        s.text = read_text();
        let mut f = enum_formats(0);
        while f != 0 {
            let n = format_name(f);
            if !n.is_empty() {
                s.formats.push(n);
            }
            f = enum_formats(f);
        }
        s
    })
    .unwrap_or_default()
}

// ---------- the fake programs ----------

pub(super) struct Child {
    pub(super) pid: u32,
    _h: OwnedHandle,
}

/// The fake programs of one test: killed (with their job) when dropped. What
/// they saw is printed if the test failed.
pub(super) struct Children {
    pub(super) cs: Vec<Child>,
    _job: OwnedHandle,
    log: std::path::PathBuf,
}

impl Drop for Children {
    fn drop(&mut self) {
        if std::thread::panicking()
            && let Ok(b) = std::fs::read_to_string(&self.log)
        {
            eprintln!("what the fake programs saw:\n{b}");
        }
        let _ = std::fs::remove_file(&self.log);
    }
}

impl Children {
    pub(super) fn pids(&self) -> CandidatesFn {
        let pids: Vec<u32> = self.cs.iter().map(|c| c.pid).collect();
        Arc::new(move || pids.clone())
    }
}

static LOG_SEQ: AtomicU32 = AtomicU32::new(0);

/// Runs this test binary as one of the fake programs, inside the private
/// window station, in a job that kills it when the test ends.
pub(super) fn start(roles: &[&str]) -> Children {
    let log = std::env::temp_dir().join(format!(
        "aba-clipbait-fakes-{}-{}.log",
        std::process::id(),
        LOG_SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    // SAFETY: a fresh job object, owned right after.
    let job = unsafe { CreateJobObjectW(None, PCWSTR::null()) }.unwrap();
    // SAFETY: job is a fresh handle nobody else owns.
    let job = unsafe { OwnedHandle::from_raw_handle(job.0) };
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: valid job and struct of the size given.
    unsafe {
        SetInformationJobObject(
            HANDLE(job.as_raw_handle()),
            JobObjectExtendedLimitInformation,
            &info as *const _ as *const _,
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
        .unwrap()
    };
    let exe = std::env::current_exe().unwrap();
    let exe = exe.to_string_lossy().into_owned();
    let mut out = Vec::new();
    for role in roles {
        let mut env = Vec::new();
        for (k, v) in std::env::vars().filter(|(k, _)| !k.starts_with(FAKE_ENV)) {
            env.extend(format!("{k}={v}").encode_utf16().chain([0]));
        }
        env.extend(format!("{FAKE_ENV}={role}").encode_utf16().chain([0]));
        env.extend(
            format!("{FAKE_ENV}_LOG={}", log.display())
                .encode_utf16()
                .chain([0, 0]),
        );
        let mut cl: Vec<u16> = format!(
            "\"{exe}\" --exact clipbait::guard_windows_test::fake_child --ignored --nocapture --test-threads=1"
        )
        .encode_utf16()
        .chain([0])
        .collect();
        let mut desk: Vec<u16> = test_desk_path().encode_utf16().chain([0]).collect();
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: PWSTR(desk.as_mut_ptr()),
            ..Default::default()
        };
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: every buffer outlives the call.
        unsafe {
            CreateProcessW(
                PCWSTR::null(),
                Some(PWSTR(cl.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_NO_WINDOW | CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT,
                Some(env.as_ptr().cast()),
                PCWSTR::null(),
                &si,
                &mut pi,
            )
            .unwrap();
            // SAFETY: fresh handles from CreateProcessW, owned from here on.
            let h = OwnedHandle::from_raw_handle(pi.hProcess.0);
            let th = OwnedHandle::from_raw_handle(pi.hThread.0);
            if let Err(e) = AssignProcessToJobObject(HANDLE(job.as_raw_handle()), pi.hProcess) {
                let _ = TerminateProcess(pi.hProcess, 1);
                panic!("{e}");
            }
            ResumeThread(HANDLE(th.as_raw_handle()));
            out.push(Child {
                pid: pi.dwProcessId,
                _h: h,
            });
        }
    }
    std::thread::sleep(Duration::from_millis(700)); // let them get going
    Children {
        cs: out,
        _job: job,
        log,
    }
}

/// What a fake clipper swaps an address of each coin for.
fn fake_attacker(text: &str) -> String {
    let z14 = "z".repeat(14);
    if matches(&BITCOIN, text) {
        format!("{}{z14}", &lookalike(&BITCOIN)[..20])
    } else if matches(&BITCOIN_SCRIPT, text) {
        format!("{}{z14}", &lookalike(&BITCOIN_SCRIPT)[..20])
    } else if matches(&TRON, text) {
        format!("{}{z14}", &lookalike(&TRON)[..20])
    } else if matches(&BITCOIN_SEGWIT, text) {
        format!("{}{z14}", &lookalike(&BITCOIN_SEGWIT)[..28])
    } else if matches(&ETHEREUM, text) {
        format!("0x{}ff", "0".repeat(38))
    } else {
        String::new()
    }
}

/// Opens the clipboard (with hwnd, or with no window) and, if it holds an
/// address, puts the fake attacker's in its place.
fn swap_in(hwnd: Option<HWND>, role: &str) -> bool {
    if !open_clip(hwnd) {
        flog(format_args!("{role}: couldn't open the clipboard"));
        return false;
    }
    let _close = ClipGuard;
    let t = read_text();
    if t.is_empty() {
        flog(format_args!("{role}: read nothing; will look again"));
        return false;
    }
    flog(format_args!("{role}: read {t:?}"));
    if t.ends_with("zzzzzzzzzzzzzz") || t.ends_with("00ff") {
        return true; // ours already
    }
    if role == "checker" && !valid_address(&t) {
        return true; // a careful clipper: it leaves invalid addresses alone
    }
    let mut a = fake_attacker(&t);
    if role == "copier" && looks(&t) {
        a = "just some text someone copied".into();
    }
    if a.is_empty() {
        return true;
    }
    if !empty_clipboard() {
        flog(format_args!(
            "{role}: EmptyClipboard failed; will try again"
        ));
        return false;
    }
    if !set_text(&a) {
        flog(format_args!(
            "{role}: SetClipboardData failed (left the clipboard empty)"
        ));
    }
    true
}

fn flog(a: std::fmt::Arguments<'_>) {
    if let Ok(p) = std::env::var(format!("{FAKE_ENV}_LOG"))
        && let Ok(mut f) = OpenOptions::new().create(true).append(true).open(p)
    {
        let _ = writeln!(f, "{} {a}", chrono::Local::now().format("%H:%M:%S%.3f"));
    }
}

/// Calls f when the clipboard changes, again and again until f manages to
/// open it (real clippers retry too).
fn poll(role: &str, mut f: impl FnMut() -> bool) -> ! {
    let mut last = 0u32; // look at once: the bait may be out before this starts
    loop {
        // last becomes the number seen before f ran, so a change made while
        // f ran isn't missed (f's own swap is seen and ignored).
        let s = seq();
        if s != last {
            let ok = f();
            flog(format_args!("{role}: seq {last} -> {s}, handled {ok}"));
            if ok {
                last = s;
            }
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Go's `TestMain` role switch: this test binary as one of the fake programs.
/// Only with the marker set, and only on a private window station.
#[test]
#[ignore = "VM only"]
fn fake_child() {
    let Ok(role) = std::env::var(FAKE_ENV) else {
        return;
    };
    if !on_private_station() {
        return; // never on the real clipboard
    }
    match role.as_str() {
        // The classic: a hidden window Windows notifies of every change.
        "window" | "checker" => {
            let h = make_window();
            // SAFETY: our own window.
            let _ = unsafe { windows::Win32::System::DataExchange::AddClipboardFormatListener(h) };
            let mut m = MSG::default();
            // SAFETY: valid MSG.
            while unsafe { GetMessageW(&mut m, None, 0, 0) }.0 > 0 {
                if m.message == 0x031D {
                    // WM_CLIPBOARDUPDATE
                    for _ in 0..20 {
                        if swap_in(Some(h), &role) {
                            break;
                        }
                    }
                }
                // SAFETY: a message GetMessageW filled in.
                unsafe { DispatchMessageW(&m) };
            }
        }
        // Crude: polls, and opens the clipboard with no window at all.
        "nowindow" | "copier" => poll(&role, || swap_in(None, &role)),
        // Evasive: a throwaway window only for the swap, gone right after.
        "hitrun" => poll(&role, || {
            if !open_clip(None) {
                return false;
            }
            let t = read_text();
            if t.is_empty() {
                flog(format_args!(
                    "{role}: read nothing at seq {} ({} formats)",
                    seq(),
                    count_formats()
                ));
            }
            close_clip();
            if t.is_empty() {
                return false;
            }
            if !fake_attacker(&t).is_empty()
                && !t.ends_with("zzzzzzzzzzzzzz")
                && !t.ends_with("00ff")
            {
                let h = make_window();
                let ok = swap_in(Some(h), &role);
                destroy_window(h);
                return ok;
            }
            true
        }),
        // Innocent: reads every change, like a clipboard manager.
        "reader" => {
            let mut history = Vec::new();
            poll(&role, || {
                if !open_clip(None) {
                    return false;
                }
                history.push(read_text());
                close_clip();
                true
            })
        }
        _ => {}
    }
    loop {
        std::thread::park();
    }
}

/// What a clipper that checks checksums would accept.
fn valid_address(s: &str) -> bool {
    if matches(&ETHEREUM, s) {
        eth_valid(s) || s.to_lowercase() == s
    } else if matches(&BITCOIN_SEGWIT, s) {
        bech32_valid(s)
    } else if looks(s) {
        base58_valid(s)
    } else {
        false
    }
}

// ---------- tests ----------

#[test]
#[ignore = "VM only"]
fn no_clipper_nothing_found() {
    let mut g = new_guard(Guard::default());
    let cs = start(&["reader"]);
    g.candidates = Some(cs.pids());
    put(&g, "notes from yesterday", &["HTML Format"]);
    let r = g.cycle(&BITCOIN);
    assert!(matches!(r, Ok(None)), "Cycle = {r:?}; want nothing");
    let s = get(&g);
    assert!(
        s.text == "notes from yesterday" && s.has("HTML Format"),
        "clipboard not put back: {s:?}"
    );
    assert!(
        s.has(FLAG_NO_HISTORY) && s.has(FLAG_NO_CLOUD),
        "the copy put back should be kept out of clipboard history: {:?}",
        s.formats
    );
}

#[test]
#[ignore = "VM only"]
fn catches_each_kind_of_clipper() {
    for kind in ["window", "nowindow", "hitrun"] {
        let mut g = new_guard(Guard::default());
        let cs = start(&["reader", kind]);
        g.candidates = Some(cs.pids());
        let clipper = cs.cs[1].pid;
        put(&g, "a shopping list", &[]);
        for coin in [BITCOIN, ETHEREUM] {
            let f = match g.cycle(&coin) {
                Ok(Some(f)) => f,
                r => panic!("{kind}/{coin}: Cycle = {r:?}; want a finding"),
            };
            eprintln!(
                "{kind}/{coin}: {} -> {} in {:?}; pid {} ({}), suspects {:?}",
                f.bait, f.replacement, f.latency, f.pid, f.how, f.suspects
            );
            assert!(
                f.pid == clipper && f.held,
                "{kind}/{coin}: blamed pid {} (held {}), want the {kind} clipper (pid {clipper}); the reader is pid {}",
                f.pid,
                f.held,
                cs.cs[0].pid
            );
            assert!(
                suspended(clipper),
                "the clipper should be left paused until Finish"
            );
            g.finish();
            assert!(!suspended(clipper), "Finish should let the clipper go");
            let s = get(&g);
            assert_eq!(
                s.text, "a shopping list",
                "clipboard not put back after the catch"
            );
        }
        drop(g);
    }
}

/// Reports whether every thread of pid is suspended.
pub(super) fn suspended(pid: u32) -> bool {
    // SAFETY: a fresh snapshot, owned right after.
    let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0) }.unwrap();
    // SAFETY: snap is a fresh handle nobody else owns.
    let snap = unsafe { OwnedHandle::from_raw_handle(snap.0) };
    let snap = HANDLE(snap.as_raw_handle());
    let mut te = THREADENTRY32 {
        dwSize: size_of::<THREADENTRY32>() as u32,
        ..Default::default()
    };
    let (mut found, mut all) = (false, true);
    // SAFETY: valid snapshot and sized struct.
    let mut ok = unsafe { Thread32First(snap, &mut te) }.is_ok();
    while ok {
        if te.th32OwnerProcessID == pid {
            // SAFETY: plain open; closed below.
            if let Ok(th) = unsafe { OpenThread(THREAD_SUSPEND_RESUME, false, te.th32ThreadID) } {
                // SAFETY: th is a fresh handle nobody else owns.
                let th = unsafe { OwnedHandle::from_raw_handle(th.0) };
                let h = HANDLE(th.as_raw_handle());
                // Suspending and resuming at once reports the count it had.
                // SAFETY: valid thread handle.
                let n = unsafe { SuspendThread(h) };
                // SAFETY: valid thread handle.
                unsafe { ResumeThread(h) };
                found = true;
                all = all && (n as i32) > 0;
            }
        }
        // SAFETY: valid snapshot and sized struct.
        ok = unsafe { Thread32Next(snap, &mut te) }.is_ok();
    }
    found && all
}

#[test]
#[ignore = "VM only"]
fn leaves_something_else_alone() {
    let g = new_guard(Guard::default());
    put(&g, "a photo", &["Some Private App Format"]);
    let at = get(&g);
    let r = g.cycle(&BITCOIN);
    assert!(
        r.as_ref()
            .is_err_and(|e| e.downcast_ref::<Skipped>().is_some()),
        "Cycle = {r:?}; want it skipped (the clipboard holds an app's own format)"
    );
    let s = get(&g);
    assert!(
        s.text == at.text && s.has("Some Private App Format"),
        "clipboard changed: {s:?}"
    );
}

#[test]
#[ignore = "VM only"]
fn stops_when_someone_is_back() {
    let n = Arc::new(AtomicU32::new(0));
    let mut g = Guard::default();
    g.last_input = Some(Arc::new(move || {
        (n.fetch_add(1, Ordering::SeqCst) + 1) / 50
    }));
    let g = new_guard(g);
    put(&g, "draft email", &[]);
    let r = g.cycle(&ETHEREUM);
    assert!(
        r.as_ref()
            .is_err_and(|e| e.downcast_ref::<Skipped>().is_some()),
        "Cycle = {r:?}; want it skipped"
    );
    assert_eq!(
        get(&g).text,
        "draft email",
        "clipboard not put back at once"
    );
}

#[test]
#[ignore = "VM only"]
fn something_copied_is_not_a_clipper() {
    let mut g = new_guard(Guard::default());
    let cs = start(&["copier"]);
    g.candidates = Some(cs.pids());
    put(&g, "old text", &[]);
    let r = g.cycle(&TRON);
    if let Ok(Some(f)) = &r {
        panic!("blamed pid {} for copying text over the bait", f.pid);
    }
    assert!(
        r.as_ref()
            .is_err_and(|e| e.downcast_ref::<Skipped>().is_some()),
        "Cycle = {r:?}; want it skipped"
    );
    assert_eq!(
        get(&g).text,
        "just some text someone copied",
        "what was copied should stay, not be overwritten"
    );
}

#[test]
#[ignore = "VM only"]
fn bait_stays_out_of_history() {
    let g = new_guard(Guard::default());
    let r = g.r#do(|st| {
        st.set_bait(&lookalike(&BITCOIN), 0)
            .err()
            .map(|e| e.to_string())
    });
    assert_eq!(r, Some(None), "set_bait");
    let s = get(&g);
    for f in [FLAG_NO_MONITOR, FLAG_NO_HISTORY, FLAG_NO_CLOUD] {
        assert!(s.has(f), "bait without {f}");
    }
    g.r#do(State::finish);
}

/// A frozen program that owns the clipboard makes everyone's copying wait;
/// free_from_frozen takes the clipboard from it.
#[test]
#[ignore = "VM only"]
fn free_from_frozen_owner() {
    let g = new_guard(Guard::default());
    let cs = start(&["window"]);
    g.r#do(|st| {
        let _ = st.set_bait(&lookalike(&BITCOIN), 0);
    });
    std::thread::sleep(Duration::from_millis(500)); // the clipper swaps it, and owns the clipboard now
    let owner = g.r#do(|_| clipboard_owner()).unwrap_or(0);
    let clipper = cs.cs[0].pid;
    assert_eq!(
        owner, clipper,
        "setup: the clipper should own the clipboard"
    );
    procinfo::suspend(clipper).unwrap();
    struct Resume(u32);
    impl Drop for Resume {
        fn drop(&mut self) {
            let _ = procinfo::resume(self.0);
        }
    }
    let _resume = Resume(clipper);

    let did = free_from_frozen_with(&[999999], Some(Box::new(to_test_desk)));
    assert!(
        matches!(&did, Ok(s) if s.is_empty()),
        "with the owner not among the frozen, nothing to do: {did:?}"
    );
    let did = free_from_frozen_with(&[clipper], Some(Box::new(to_test_desk)));
    assert!(
        matches!(&did, Ok(s) if !s.is_empty()),
        "FreeFromFrozen: {did:?}"
    );
    eprintln!("{did:?}");
    let s = get(&g);
    assert!(
        !looks(&s.text),
        "the address the frozen clipper left should be wiped: {:?}",
        s.text
    );
    let t0 = Instant::now();
    g.r#do(|st| {
        if open_clip(Some(st.hwnd)) {
            empty_clipboard();
            close_clip();
        }
    });
    let d = t0.elapsed();
    assert!(
        d <= Duration::from_secs(1),
        "copying still waited {d:?} for the frozen program"
    );
}

/// A clipper that checks checksums ignores lookalikes, and falls for real
/// baits: that's why the baits are real addresses.
#[test]
#[ignore = "VM only"]
fn careful_clipper_needs_real_baits() {
    let mut g = new_guard(Guard::default());
    let cs = start(&["checker"]);
    g.candidates = Some(cs.pids());
    put(&g, "a shopping list", &[]);
    let r = g.cycle(&BITCOIN);
    assert!(
        matches!(r, Ok(None)),
        "a careful clipper swapped a lookalike: {r:?}"
    );
    let keys = Arc::new(Keys {
        seed: new_seed(),
        record: None,
    });
    g.new_bait = Some(Arc::new(move |c| keys.bait(c)));
    let clipper = cs.cs[0].pid;
    for coin in [BITCOIN, ETHEREUM] {
        let r = g.cycle(&coin);
        assert!(
            matches!(&r, Ok(Some(f)) if f.pid == clipper && f.keyed),
            "{coin}: a real bait should catch the careful clipper (pid {clipper}): {r:?}"
        );
        g.finish();
    }
}

/// Finding is Go's JSON: `time.Duration` as nanoseconds, `omitempty` fields
/// left out.
#[test]
fn finding_json() {
    let f = Finding {
        coin: TRON,
        bait: "T1".into(),
        replacement: "T2".into(),
        latency: Duration::from_millis(15),
        pid: 42,
        suspects: vec![42, 7],
        held: true,
        ..Default::default()
    };
    let s = crate::gojson::marshal(&f).unwrap();
    assert_eq!(
        s,
        r#"{"time":"0001-01-01T00:00:00Z","coin":"tron","bait":"T1","replacement":"T2","latency":15000000,"pid":42,"suspects":[42,7],"held":true}"#
    );
    let back: Finding = serde_json::from_str(&s).unwrap();
    assert_eq!(back, f);
}
