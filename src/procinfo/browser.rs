//! Facts about a browser instance: the browser's main process and everything
//! it started, and how it was started. A stealer that wants the cookies a
//! browser protects with its own encryption starts the genuine browser itself,
//! suspended and without a window, and runs its code inside it; the browser
//! you are using was started by you and shows its windows. Each fact is kept
//! on its own, so the engine can weigh them separately (see engine's host
//! policy). (Go's `browser.go` and `browser_windows.go`.)

use super::*;
use core::ffi::c_void;
use windows::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_PARTIAL_COPY};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Threading::{PROCESS_BASIC_INFORMATION, PROCESS_VM_READ};

/// One running browser: its main process and what it started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BrowserInstance {
    pub main: u32,
    pub main_create: i64,
    /// The main process's executable.
    pub image: String,
    pub command_line: String,
    /// The main process and everything it started (main first).
    pub pids: Vec<u32>,

    /// The main process was created suspended and its first thread has never
    /// run (see SysThread::never_ran). A browser you start runs right away.
    pub created_suspended: bool,
    /// Says, in plain words, how it was told to start without showing itself:
    /// told to hide its window, or put on a desktop other than the one you
    /// see. Empty when it wasn't.
    pub hidden: Vec<String>,
    /// The command-line switches that start it without a window, or let
    /// another program drive it (see browser_flags).
    pub flags: Vec<String>,

    /// The program that started the main process: the first ancestor that
    /// isn't this same browser (a browser restarting itself to update is
    /// skipped). 0 with starter_gone when it has exited.
    pub starter: u32,
    pub starter_image: String,
    pub starter_create: i64,
    pub starter_gone: bool,
}

impl BrowserInstance {
    /// Reports whether pid belongs to the instance.
    pub fn has(&self, pid: u32) -> bool {
        self.pids.contains(&pid)
    }
}

/// Reports whether a browser process's command line is that of one of the
/// processes a browser starts for itself (a tab, the GPU, the network
/// service…), not of the browser itself: Chromium passes --type=, Firefox
/// -contentproc.
pub fn browser_child(cmdline: &str) -> bool {
    cmdline.to_lowercase().split_whitespace().any(|a| {
        let a = a.trim_matches('"');
        a.starts_with("--type=") || a == "-contentproc" || a == "--contentproc"
    })
}

/// Picks out of a browser's command line the switches that start it with no
/// window to see (--headless, --no-startup-window, a window far off the
/// screen), or let another program drive it and read its data (remote
/// debugging). In plain words, one per switch.
pub fn browser_flags(cmdline: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut add = |s: String| {
        if !out.contains(&s) {
            out.push(s);
        }
    };
    for a in cmdline.split_whitespace() {
        let a = a.trim_matches('"');
        let l = a.to_lowercase();
        let (name, val) = l.split_once('=').unwrap_or((&l, ""));
        match name {
            "--headless" | "-headless" => add("--headless (no window at all)".into()),
            "--no-startup-window" => add("--no-startup-window (started without a window)".into()),
            "--remote-debugging-port"
            | "--remote-debugging-pipe"
            | "-remote-debugging-port"
            | "--remote-debugging-address" => add(format!(
                "{a} (lets another program drive it and read its data)"
            )),
            "--window-position" if off_screen(val) => {
                add(format!("{a} (a window placed far off the screen)"))
            }
            _ => {}
        }
    }
    out
}

/// A --window-position of "x,y" that no screen reaches.
fn off_screen(v: &str) -> bool {
    let Some((x, y)) = v.split_once(',') else {
        return false;
    };
    let far = |s: &str| {
        s.trim()
            .parse::<i64>()
            .is_ok_and(|n| n <= -10000 || n >= 10000)
    };
    far(x) || far(y)
}

/// Looks at the browser instance the process pid (running image) belongs to:
/// it finds the main process (walking up from a browser's own child process,
/// by its command line), lists the instance, and gathers how the main process
/// was started. Call it before suspending anything: a suspension ABA makes
/// doesn't look like "created suspended" (see never_ran), but the earlier the
/// facts, the truer.
pub fn browser(pid: u32, image: &str) -> anyhow::Result<BrowserInstance> {
    let snap = snapshot()?;
    let Some(cur) = snap.get(&pid) else {
        return Err(ErrGone.into());
    };
    let image = if image.is_empty() {
        image_path(pid).map_err(|_| ErrGone)?
    } else {
        image.to_string()
    };
    // The main process: up through the browser's own child processes. Only
    // the same executable counts (not just the same name: a stealer can call
    // itself chrome.exe).
    let mut main = cur;
    let mut cmd = command_line(main.pid).unwrap_or_default();
    for _ in 0..8 {
        if !browser_child(&cmd) {
            break;
        }
        let Some(pp) = parent_of(&snap, main) else {
            break;
        };
        match image_path(pp.pid) {
            Ok(img) if same_path(&img, &image) => {}
            _ => break,
        }
        main = pp;
        cmd = command_line(main.pid).unwrap_or_default();
    }
    let mut b = BrowserInstance {
        main: main.pid,
        main_create: main.create_time,
        pids: tree(&snap, main.pid),
        flags: browser_flags(&cmd),
        image,
        command_line: cmd,
        ..Default::default()
    };

    // What started it: the first ancestor that isn't this browser (one that
    // restarted itself to update is the same browser).
    b.starter_gone = true;
    let mut p = main;
    for _ in 0..8 {
        let Some(pp) = parent_of(&snap, p) else { break };
        let img = image_path(pp.pid);
        if let Ok(img) = &img
            && same_path(img, &b.image)
        {
            p = pp;
            continue;
        }
        let img = img.unwrap_or_default();
        b.starter = pp.pid;
        b.starter_image = if img.is_empty() { pp.exe.clone() } else { img };
        b.starter_create = pp.create_time;
        b.starter_gone = false;
        break;
    }

    b.created_suspended = created_suspended(main.pid).unwrap_or(false);
    b.hidden = started_hidden(main.pid);
    Ok(b)
}

/// p's parent, if it's still running and isn't a later process that reused
/// the parent's PID.
fn parent_of<'a>(snap: &'a HashMap<u32, Entry>, p: &Entry) -> Option<&'a Entry> {
    let pp = snap.get(&p.ppid)?;
    if p.ppid == 0 || p.ppid == p.pid || system_pid(p.ppid) {
        return None;
    }
    if pp.create_time != 0 && p.create_time != 0 && pp.create_time > p.create_time {
        return None; // created after its "child": a reused PID
    }
    Some(pp)
}

// What a process was told about its window when it was started, kept in its
// RTL_USER_PROCESS_PARAMETERS (x64 / arm64 layout): the STARTUPINFO flags
// and show command, and the desktop it was put on.
const PEB_PROCESS_PARAMETERS: usize = 0x20;
const UPP_FLAGS: usize = 0x08;
const UPP_WINDOW_FLAGS: usize = 0xA4;
const UPP_SHOW_WINDOW: usize = 0xA8;
const UPP_DESKTOP_INFO: usize = 0xC0;
const UPP_SIZE: usize = 0xD0;
/// RTL_USER_PROC_PARAMS_NORMALIZED: string buffers are addresses, not offsets.
const UPP_NORMALIZED: u32 = 0x1;
const STARTF_USE_SHOW_WINDOW: u32 = 0x1;
const SW_HIDE: u16 = 0;

/// ProcessBasicInformation.
pub(crate) const PROCESS_BASIC_INFORMATION_CLASS: u32 = 0;

/// How a process was told to show itself when it was started.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StartupWindow {
    /// STARTF_USESHOWWINDOW was set.
    pub use_show_window: bool,
    /// The SW_ command, when it was.
    pub show_window: u16,
    /// station\desktop it was started on ("" = its parent's).
    pub desktop: String,
}

/// Reads how pid was told to show itself (see StartupWindow).
pub fn startup_window_of(pid: u32) -> anyhow::Result<StartupWindow> {
    let mut sw = StartupWindow::default();
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ)?;
    let mut pbi = PROCESS_BASIC_INFORMATION::default();
    let mut n = 0u32;
    // SAFETY: pbi is the structure asked for.
    let st = unsafe {
        ffi::NtQueryInformationProcess(
            h.0,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&raw mut pbi).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut n,
        )
    };
    if st != 0 {
        bail!("NtQueryInformationProcess: NTSTATUS 0x{:08x}", st as u32);
    }
    let mut params = [0u8; 8];
    read_mem(
        &h,
        pbi.PebBaseAddress as usize + PEB_PROCESS_PARAMETERS,
        &mut params,
    )?;
    let params = u64::from_le_bytes(params) as usize;
    if params == 0 {
        return Err(windows::core::Error::from_hresult(ERROR_INVALID_DATA.to_hresult()).into());
    }
    let mut buf = [0u8; UPP_SIZE];
    read_mem(&h, params, &mut buf)?;
    sw.use_show_window = le32(&buf, UPP_WINDOW_FLAGS) & STARTF_USE_SHOW_WINDOW != 0;
    sw.show_window = le32(&buf, UPP_SHOW_WINDOW) as u16;
    let length = u16::from_le_bytes([buf[UPP_DESKTOP_INFO], buf[UPP_DESKTOP_INFO + 1]]) as usize;
    let mut ptr = le64(&buf, UPP_DESKTOP_INFO + 8) as usize;
    if length > 0 && length <= 512 && ptr != 0 {
        if le32(&buf, UPP_FLAGS) & UPP_NORMALIZED == 0 {
            ptr += params;
        }
        let mut s = vec![0u8; length / 2 * 2];
        if read_mem(&h, ptr, &mut s).is_ok() {
            let u: Vec<u16> = s
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes(*c))
                .collect();
            let end = u.iter().position(|&c| c == 0).unwrap_or(u.len());
            sw.desktop = String::from_utf16_lossy(&u[..end]);
        }
    }
    Ok(sw)
}

/// Reads exactly `to.len()` bytes at addr of the process h.
pub(crate) fn read_mem(h: &Owned, addr: usize, to: &mut [u8]) -> windows::core::Result<()> {
    let mut got = 0usize;
    // SAFETY: to is writable for its length.
    unsafe {
        ReadProcessMemory(
            h.0,
            addr as *const c_void,
            to.as_mut_ptr().cast(),
            to.len(),
            Some(&mut got),
        )?
    };
    if got != to.len() {
        return Err(windows::core::Error::from_hresult(
            ERROR_PARTIAL_COPY.to_hresult(),
        ));
    }
    Ok(())
}

/// Says, in plain words, how sw starts a program without showing it: told to
/// hide its window, or put on a desktop other than the one you see. Empty
/// when it doesn't.
pub fn hidden_start(sw: &StartupWindow) -> Vec<String> {
    let mut out = Vec::new();
    if sw.use_show_window && sw.show_window == SW_HIDE {
        out.push("it was told to keep its window hidden".to_string());
    }
    let d = sw.desktop.trim();
    if !d.is_empty() && !d.eq_ignore_ascii_case(r"winsta0\default") {
        out.push(format!("it was put on a desktop you can't see ({d})"));
    }
    out
}

fn started_hidden(pid: u32) -> Vec<String> {
    startup_window_of(pid)
        .map(|sw| hidden_start(&sw))
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Spawned, spawn};
    use super::*;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::time::{Duration, Instant};
    use windows::Win32::System::Threading::CREATE_SUSPENDED;

    /// pid's first thread, for the log of a failing test.
    fn first_thread(pid: u32) -> SysThread {
        let ps = system_processes(Some(&|p| p == pid)).unwrap();
        assert!(!ps.is_empty(), "pid {pid} not listed");
        ps[0].first_thread().unwrap_or_default()
    }

    /// A console that would ping itself, hidden (Go's HideWindow:
    /// STARTF_USESHOWWINDOW with SW_HIDE), started and ended by the test.
    fn start(cmdline: &str, flags: u32) -> Spawned {
        spawn(
            Command::new("cmd.exe")
                .args(["/c", cmdline])
                .creation_flags(flags)
                .show_window(0),
        )
    }

    // A process created suspended that never ran counts as "created
    // suspended"; once it runs it no longer does; and one suspended after it
    // ran (the way ABA freezes a program) never does.
    #[test]
    fn created_suspended_facts() {
        let sus = start("ping -n 30 127.0.0.1 >nul", CREATE_SUSPENDED.0);
        let pid = sus.pid();
        // A thread created suspended is parked by the kernel only once it's
        // first scheduled: until then it's "ready", not yet "waiting,
        // suspended". On a busy machine that can take a moment; ABA only
        // ever asks long after a process started.
        let end = Instant::now() + Duration::from_secs(2);
        while Instant::now() < end && first_thread(pid).state != THREAD_WAITING {
            std::thread::sleep(Duration::from_millis(10));
        }
        let got = created_suspended(pid);
        assert!(
            matches!(got, Ok(true)),
            "created suspended: {got:?} (first thread {:?})",
            first_thread(pid)
        );
        let th = first_thread(pid);
        println!(
            "created suspended: first thread {th:?}, at its start: {:?}",
            at_thread_start(th.tid)
        );
        resume(pid).unwrap();
        std::thread::sleep(Duration::from_millis(400));
        assert!(
            !created_suspended(pid).unwrap_or(false),
            "resumed, still counts as never ran (first thread {:?})",
            first_thread(pid)
        );

        let ran = start("ping -n 30 127.0.0.1 >nul", 0);
        let pid = ran.pid();
        std::thread::sleep(Duration::from_millis(400));
        suspend(pid).unwrap();
        let th = first_thread(pid);
        println!(
            "suspended after running: first thread {th:?}, at its start: {:?}",
            at_thread_start(th.tid)
        );
        let got = created_suspended(pid).unwrap_or(false);
        let _ = resume(pid);
        assert!(
            !got,
            "a process suspended after it ran counts as created suspended (first thread {th:?})"
        );
    }

    // What browser() finds out about a process: its starter (this test), how
    // it was told to show its window, and its command line's switches.
    #[test]
    fn browser_facts() {
        let c = start(
            "ping -n 30 127.0.0.1 >nul & rem --headless --remote-debugging-port=9222",
            CREATE_SUSPENDED.0,
        );
        let pid = c.pid();
        let img = image_path(pid).unwrap_or_default();
        let b = browser(pid, &img).unwrap();
        let me = image_path(std::process::id()).unwrap();
        assert!(
            b.main == pid
                && b.created_suspended
                && !b.starter_gone
                && same_path(&b.starter_image, &me)
                && b.pids.len() == 1,
            "facts: {b:?}"
        );
        // show_window(0) sets STARTF_USESHOWWINDOW with SW_HIDE.
        assert!(
            b.hidden.first().is_some_and(|h| h.contains("hidden")),
            "started hidden: {:?}",
            b.hidden
        );
        assert_eq!(b.flags.len(), 2, "flags: {:?}", b.flags);
        let err = browser(0xFFFFFFF0, "").unwrap_err();
        assert!(
            err.downcast_ref::<ErrGone>().is_some(),
            "a process that doesn't exist: {err}"
        );
    }

    #[test]
    fn browser_command_lines() {
        for (cl, child) in [
            (
                r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --type=renderer --lang=en"#,
                true,
            ),
            (
                r#""C:\Program Files\Mozilla Firefox\firefox.exe" -contentproc -childID 3"#,
                true,
            ),
            (
                r#""C:\Program Files\Google\Chrome\Application\chrome.exe""#,
                false,
            ),
            (
                r#""C:\Program Files\Google\Chrome\Application\chrome.exe" --profile-directory=Default"#,
                false,
            ),
        ] {
            assert_eq!(browser_child(cl), child, "BrowserChild({cl})");
        }
        let f = browser_flags("chrome.exe --window-position=-32000,-32000 --no-startup-window");
        assert_eq!(f.len(), 2, "flags: {f:?}");
        let f =
            browser_flags(r#"chrome.exe --window-position=100,80 --profile-directory="Profile 1""#);
        assert!(f.is_empty(), "an ordinary window position: {f:?}");
        let b = BrowserInstance {
            pids: vec![3, 5],
            ..Default::default()
        };
        assert!(b.has(5) && !b.has(4));
    }
}
