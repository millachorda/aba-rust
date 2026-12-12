//! Go: `instant_windows_test.go`, `security_open_windows_test.go` and
//! `ghost_windows_test.go`. Every test works on files it creates in a fresh
//! temporary folder, opened by itself or by children it spawns.

use super::*;
use crate::procinfo::tests::{Spawned, TempDir, spawn, temp_dir};
use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::atomic::AtomicU32;
use std::sync::mpsc::{Receiver, channel};

/// The watcher takes any thread of this process stuck at the moment of an
/// open for its own read. cargo runs tests in parallel threads of one
/// process (Go runs them one by one), so watcher tests take turns.
static SERIAL: Mutex<()> = Mutex::new(());

fn serial() -> MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

/// Runs the calling test by itself in a fresh copy of this test binary, so
/// that no other test's threads share its process: the watcher would take one
/// stuck at the moment of an open for ABA's own read. Returns the turn to
/// hold when this is that copy, None once the copy has run and passed.
fn alone(test: &str) -> Option<MutexGuard<'static, ()>> {
    let turn = serial();
    if std::env::var_os("ABA_INSTANT_ALONE").is_some() {
        return Some(turn);
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args([test, "--exact", "--test-threads=1", "--nocapture"])
        .env("ABA_INSTANT_ALONE", "1")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout) + String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && text.contains("1 passed"),
        "{test}, run alone:\n{text}"
    );
    None
}

fn new_bait(tag: &str) -> (TempDir, String) {
    let (d, dir) = temp_dir(&format!("instant-{tag}"));
    let bait = paths_join(&dir, "passwords.txt");
    std::fs::write(&bait, "email / hunter2\r\n").unwrap();
    (d, bait)
}

fn paths_join(dir: &str, name: &str) -> String {
    crate::paths::join(&[dir, name])
}

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn cmd(line: &str) -> Command {
    let mut c = Command::new("cmd.exe");
    c.raw_arg(format!("/c {line}"));
    c
}

#[test]
fn stuck_threads_and_tick() {
    let ts = stuck_threads(0);
    assert!(
        ts.as_ref().is_ok_and(|t| !t.is_empty()),
        "StuckThreads: {ts:?}"
    );
    let a = tick();
    std::thread::sleep(ms(100));
    let d = tick().wrapping_sub(a);
    assert!(
        (3..=20).contains(&d),
        "tick advanced {d} in 100ms; expected ~6"
    );
}

// Deleting a bait, or opening it only to write, is reported like a read, with
// what the open asked for: that is what ransomware and wipers do to a file.
#[test]
fn delete_and_write_opens_are_reported() {
    let Some(_s) = alone("instant::tests::delete_and_write_opens_are_reported") else {
        return;
    };
    let (_d, bait) = new_bait("delwrite");
    std::fs::write(&bait, "x").unwrap();
    let (otx, opens) = channel::<(Intent, Vec<u32>)>();
    let (atx, others) = channel::<u32>();
    let mut w = Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    w.on_open = Some(Box::new(move |_, _, i, pids| {
        let _ = otx.send((i, pids.to_vec()));
    }));
    w.on_other = Some(Box::new(move |_, access| {
        let _ = atx.send(access);
    }));
    let w = Arc::new(w);
    w.sync(std::slice::from_ref(&bait));
    let _stop = Stopper(Arc::clone(&w));
    std::thread::sleep(ms(100));

    let expect = |what: &str, pid: u32| -> Intent {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok((i, pids)) = opens.try_recv() {
                eprintln!("{what} open reported as {i} by {pids:?} (cmd was pid {pid})");
                return i;
            }
            if let Ok(a) = others.try_recv() {
                panic!("a {what} open was let through unreported (access 0x{a:x})");
            }
            assert!(Instant::now() < deadline, "no break for the {what}");
            std::thread::sleep(ms(10));
        }
    };

    // An append from another process: it asks to write, not to read.
    let mut app = cmd(&format!("echo y>>\"{bait}\"")).spawn().unwrap();
    assert!(app.wait().unwrap().success());
    // Windows doesn't always say what an open asked for; then it counts as a
    // read, which is reported just the same.
    assert_ne!(
        expect("write", app.id()),
        Intent::Delete,
        "a write was taken for a delete"
    );
    std::thread::sleep(ms(400)); // the guard is back on the bait

    // A delete from another process.
    let mut del = cmd(&format!("del /q \"{bait}\"")).spawn().unwrap();
    assert!(del.wait().unwrap().success());
    let i = expect("delete", del.id());
    assert_eq!(i, Intent::Delete, "a delete was reported as {i}");
    assert!(
        !std::path::Path::new(&bait).exists(),
        "delete didn't go through"
    );

    assert!(
        wants_contents(0x80000000) && wants_contents(0x1) && !wants_contents(0x00110080),
        "WantsContents mask logic"
    );
    // Write data, append, delete and generic write change or destroy the
    // file; reading its permissions or changing its attributes doesn't.
    assert!(
        wants_change(0x2)
            && wants_change(0x4)
            && wants_change(0x00010000)
            && wants_change(0x40000000)
            && !wants_change(0x00020000)
            && !wants_change(0x00000100),
        "WantsChange mask logic"
    );
    assert_eq!(intent_of(0x00010080, true), Intent::Delete);
    assert_eq!(intent_of(0x40000000, true), Intent::Write);
    assert_eq!(intent_of(0x00010002, true), Intent::Write);
    assert_eq!(intent_of(0x3, true), Intent::Read);
    assert_eq!(intent_of(0, false), Intent::Read);
}

/// Stops a watcher when dropped (Go: `defer w.Stop()`).
struct Stopper(Arc<Watcher>);
impl Drop for Stopper {
    fn drop(&mut self) {
        self.0.stop();
    }
}

fn pid_watcher(tx: std::sync::mpsc::Sender<Vec<u32>>) -> Arc<Watcher> {
    let mut w = Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    w.on_open = Some(Box::new(move |_, _, _, pids| {
        let _ = tx.send(pids.to_vec());
    }));
    // Printed only if the test fails (the test runs alone, see alone()).
    w.logf = Some(Box::new(|a| eprintln!("watcher: {a}")));
    Arc::new(w)
}

// ABA reading its own bait (the health check does) must not be blamed on
// whatever other program happens to wake at that moment.
#[test]
fn own_read_is_not_blamed_on_others() {
    let Some(_s) = alone("instant::tests::own_read_is_not_blamed_on_others") else {
        return;
    };
    for i in 0..5 {
        let (_d, bait) = new_bait(&format!("ownread{i}"));
        let (tx, got) = channel();
        let w = pid_watcher(tx);
        w.sync(std::slice::from_ref(&bait));
        let _stop = Stopper(Arc::clone(&w));
        std::thread::sleep(ms(100));

        // Bystanders that keep starting short waits, like a busy program would.
        let _bys: Vec<Spawned> = (0..3)
            .map(|_| spawn(Command::new("ping.exe").args(["-n", "4", "127.0.0.1"])))
            .collect();
        std::fs::read(&bait).unwrap(); // our own read
        match got.recv_timeout(Duration::from_secs(10)) {
            Ok(pids) => assert!(
                pids.is_empty(),
                "run {i}: our own read was blamed on {pids:?}"
            ),
            Err(_) => panic!("watcher never saw the open"),
        }
    }
}

// A program already known to be sweeping is reported while it's still paused
// inside the open, before it can read anything.
#[test]
fn suspect_decided_before_the_read() {
    let Some(_s) = alone("instant::tests::suspect_decided_before_the_read") else {
        return;
    };
    let (_d, bait) = new_bait("suspect");
    let out = format!("{bait}.out");
    let reader_pid = Arc::new(AtomicU32::new(0));
    let (tx, got) = channel::<(Vec<u32>, bool)>();
    let mut w = Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    let rp = Arc::clone(&reader_pid);
    w.suspect = Some(Box::new(move |_, pids| {
        let r = rp.load(Ordering::SeqCst);
        pids.iter()
            .copied()
            .find(|&p| r != 0 && p == r)
            .unwrap_or(0)
    }));
    let out2 = out.clone();
    w.on_open = Some(Box::new(move |_, _, _, pids| {
        let read_yet = std::fs::read(&out2).is_ok_and(|b| !b.is_empty());
        let _ = tx.send((pids.to_vec(), read_yet));
    }));
    let w = Arc::new(w);
    w.sync(std::slice::from_ref(&bait));
    let _stop = Stopper(Arc::clone(&w));
    std::thread::sleep(ms(100));
    let reader = spawn(&mut cmd(&format!("type \"{bait}\" > \"{out}\"")));
    reader_pid.store(reader.pid(), Ordering::SeqCst);
    match got.recv_timeout(Duration::from_secs(10)) {
        Ok((pids, read_yet)) => {
            assert_eq!(
                pids,
                vec![reader.pid()],
                "reported {pids:?}, want the reader"
            );
            assert!(
                !read_yet,
                "the reader had already read the bait when it was reported"
            );
        }
        Err(_) => panic!("watcher never saw the open"),
    }
}

// The CI hang taught us an innocent thread can start a long wait at the same
// moment as the opener (e.g. a runner reading a pipe). Only the opener wakes
// when ABA lets go, so only it may be reported.
#[test]
fn pinpoints_opener_not_bystander() {
    let Some(_s) = alone("instant::tests::pinpoints_opener_not_bystander") else {
        return;
    };
    const RUNS: usize = 10;
    up_to_3_tries(|t| {
        let mut exact = 0;
        for i in 0..RUNS {
            let (_d, bait) = new_bait(&format!("pinpoint{t}-{i}"));
            let (tx, got) = channel();
            let w = pid_watcher(tx);
            w.sync(std::slice::from_ref(&bait));
            let _stop = Stopper(Arc::clone(&w));
            std::thread::sleep(ms(100));

            // Bystander: blocks reading an empty pipe, started together with the reader.
            let mut by = Command::new("findstr.exe")
                .arg("x")
                .stdin(Stdio::piped())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap();
            let pw = by.stdin.take();
            let by = Spawned(by);
            let reader = spawn(&mut cmd(&format!("type \"{bait}\" > \"{bait}.out\"")));

            let pids = got
                .recv_timeout(Duration::from_secs(10))
                .expect("watcher never saw the open");
            let (rpid, bpid) = (reader.pid(), by.pid());
            assert!(
                !pids.contains(&bpid),
                "run {i}: innocent bystander {bpid} reported as the opener ({pids:?})"
            );
            if pids == [rpid] {
                exact += 1;
            }
            eprintln!("run {i}: reported {pids:?} (reader {rpid}, bystander {bpid})");
            drop(reader);
            drop(pw);
            drop(by);
        }
        eprintln!("reported exactly the reader in {exact}/{RUNS} runs; never the bystander");
        assert!(
            exact >= RUNS * 7 / 10,
            "pinpointed the reader alone in only {exact}/{RUNS} runs"
        );
    });
}

// ---- security_open_windows_test.go ----

// Reading a bait's permissions (like `aba doctor` does) must not count as a read.
#[test]
fn security_check_is_not_a_read() {
    use windows::Win32::Foundation::{HLOCAL, LocalFree};
    use windows::Win32::Security::Authorization::{GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows::Win32::Security::{
        DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR,
    };
    let Some(_s) = alone("instant::tests::security_check_is_not_a_read") else {
        return;
    };
    let (_d, bait) = new_bait("secopen");
    std::fs::write(&bait, "x").unwrap();
    let (tx, got) = channel::<(bool, u32)>();
    let tx2 = tx.clone();
    let mut w = Watcher {
        self_pid: 1, // treat our own PID as "someone else" for this test
        ..Default::default()
    };
    w.on_open = Some(Box::new(move |_, _, _, _| {
        let _ = tx.send((true, 0));
    }));
    w.on_other = Some(Box::new(move |_, a| {
        let _ = tx2.send((false, a));
    }));
    let w = Arc::new(w);
    w.sync(std::slice::from_ref(&bait));
    let _stop = Stopper(Arc::clone(&w));
    std::thread::sleep(ms(100));

    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: plain Win32 call; sd is freed below.
    let r = unsafe {
        GetNamedSecurityInfoW(
            &HSTRING::from(bait.as_str()),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            None,
            None,
            None,
            None,
            &mut sd,
        )
    };
    assert!(r.is_ok(), "GetNamedSecurityInfo: {r:?}");
    // SAFETY: sd was allocated by GetNamedSecurityInfoW.
    unsafe {
        LocalFree(Some(HLOCAL(sd.0)));
    }
    match got.recv_timeout(Duration::from_secs(3)) {
        Ok((read, access)) => {
            assert!(!read, "a permissions check was treated as a read");
            eprintln!("permissions check let through (access 0x{access:x})");
        }
        Err(_) => eprintln!("permissions check didn't break the oplock at all"),
    }
}

// ---- ghost_windows_test.go ----

// The test binary doubles as the "other program" for opens that cmd.exe can't
// make (Go: TestMain): ABA_TEST_OPEN=<how> ABA_TEST_PATH=<path>, running only
// this test. Without those it does nothing.
#[test]
fn open_helper() {
    let (Ok(how), Ok(path)) = (
        std::env::var("ABA_TEST_OPEN"),
        std::env::var("ABA_TEST_PATH"),
    ) else {
        return;
    };
    std::process::exit(open_helper_run(&how, &path));
}

const OPT_COMPLETE_IF_OPLOCKED: u32 = 0x100; // FILE_COMPLETE_IF_OPLOCKED: don't pause me
const ACC_READ_DATA: u32 = 0x1;
const ACC_EXECUTE: u32 = 0x20;
const ACC_READ_ATTRIBUTES: u32 = 0x80;

/// Opens path the way CreateFile can't: with exact access and options.
fn nt_open(path: &str, access: u32, options: u32) -> windows::core::Result<HANDLE> {
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT,
        NTCREATEFILE_CREATE_OPTIONS, NtCreateFile,
    };
    use windows::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
    };
    const SYNCHRONIZE: u32 = 0x0010_0000;
    let name: Vec<u16> = format!(r"\??\{path}").encode_utf16().collect();
    let us = UNICODE_STRING {
        Length: (name.len() * 2) as u16,
        MaximumLength: (name.len() * 2) as u16,
        Buffer: windows::core::PWSTR(name.as_ptr() as *mut u16),
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        ObjectName: &us,
        Attributes: OBJ_CASE_INSENSITIVE,
        ..Default::default()
    };
    let mut iosb = IO_STATUS_BLOCK::default();
    let mut h = HANDLE::default();
    // SAFETY: every pointer is valid for the call.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE),
            &oa,
            &mut iosb,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE(7),
            FILE_OPEN,
            NTCREATEFILE_CREATE_OPTIONS(options)
                | FILE_NON_DIRECTORY_FILE
                | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    if h.is_invalid() {
        st.ok()?;
        return Err(windows::core::Error::from_hresult(windows::core::HRESULT(
            -1,
        )));
    }
    Ok(h) // "oplock break in progress" is a success: the handle is open
}

fn open_helper_run(how: &str, path: &str) -> i32 {
    use windows::Win32::Storage::FileSystem::ReadFile;
    let got = format!("{path}.got");
    let r = match how {
        // refuse to be paused, then read
        "ghost-read" => nt_open(path, ACC_READ_DATA, OPT_COMPLETE_IF_OPLOCKED).inspect(|&h| {
            let mut buf = [0u8; 64];
            let mut n = 0u32;
            // SAFETY: h is open, buf is valid.
            let _ = unsafe { ReadFile(h, Some(&mut buf), Some(&mut n), None) };
            let _ = std::fs::write(&got, &buf[..n as usize]);
        }),
        // refuse to be paused, never ask for read access, map it
        "ghost-map" => nt_open(path, ACC_EXECUTE, OPT_COMPLETE_IF_OPLOCKED).inspect(|&h| {
            if let Some(b) = map_execute_only(h, 8) {
                let _ = std::fs::write(&got, b);
            }
        }),
        // keep an attribute-only handle (breaks nothing)
        "hold-attrs" => nt_open(path, ACC_READ_ATTRIBUTES, 0),
        // keep the file open for reading
        "hold-read" => nt_open(path, ACC_READ_DATA, 0),
        _ => Ok(HANDLE::default()),
    };
    if let Err(e) = r {
        eprintln!("{how} {e}");
        return 1;
    }
    let _ = std::fs::write(format!("{path}.ready"), "");
    std::thread::sleep(Duration::from_secs(20));
    0
}

/// Reads the first n bytes of a file opened for execute only, through a
/// memory mapping: content without ever holding read access.
fn map_execute_only(h: HANDLE, n: usize) -> Option<Vec<u8>> {
    use windows::Wdk::Storage::FileSystem::NtCreateSection;
    use windows::Wdk::System::Memory::{NtMapViewOfSection, NtUnmapViewOfSection, ViewUnmap};
    use windows::Win32::System::Threading::GetCurrentProcess;
    const SECTION_QUERY_MAP_EXECUTE: u32 = 0x8 | 0x1;
    const PAGE_EXECUTE: u32 = 0x10;
    const SEC_COMMIT: u32 = 0x800_0000;
    let mut sec = HANDLE::default();
    // SAFETY: every pointer is valid for the call.
    if unsafe {
        NtCreateSection(
            &mut sec,
            SECTION_QUERY_MAP_EXECUTE,
            None,
            None,
            PAGE_EXECUTE,
            SEC_COMMIT,
            Some(h),
        )
    }
    .0 != 0
    {
        return None;
    }
    let mut base: *mut core::ffi::c_void = std::ptr::null_mut(); // filled in by the kernel
    let mut size = 0usize;
    // SAFETY: sec is a section handle; base and size are written by the kernel.
    let r = unsafe {
        NtMapViewOfSection(
            sec,
            GetCurrentProcess(),
            &mut base,
            0,
            0,
            None,
            &mut size,
            ViewUnmap,
            0,
            PAGE_EXECUTE,
        )
    };
    let out = (r.0 == 0).then(|| {
        // SAFETY: the view is at least one page, mapped at base.
        let b = unsafe { std::slice::from_raw_parts(base as *const u8, n) }.to_vec();
        // SAFETY: base was mapped above.
        unsafe {
            let _ = NtUnmapViewOfSection(GetCurrentProcess(), Some(base));
        }
        b
    });
    // SAFETY: sec is ours.
    unsafe {
        let _ = CloseHandle(sec);
    }
    out
}

fn helper(how: &str, path: &str) -> Spawned {
    let exe = std::env::current_exe().unwrap();
    spawn(
        Command::new(exe)
            .args([
                "instant::tests::open_helper",
                "--exact",
                "--test-threads=1",
                "--nocapture",
            ])
            .env("ABA_TEST_OPEN", how)
            .env("ABA_TEST_PATH", path),
    )
}

fn wait_file(path: &str) {
    for _ in 0..100 {
        if std::path::Path::new(path).exists() {
            return;
        }
        std::thread::sleep(ms(50));
    }
    panic!("{path} never appeared");
}

#[derive(Debug)]
struct Opened {
    pids: Vec<u32>,
    ghost: bool,
    ahead: bool,
    /// The opener already had the content when it was reported.
    got: bool,
}

/// A watcher on bait for one test: stopped when dropped, and what it logged
/// is printed if the test fails (a wrong answer here is rare and
/// timing-dependent, and the log says how it was reached).
struct Watching {
    w: Arc<Watcher>,
    log: Arc<Mutex<Vec<String>>>,
}

impl Drop for Watching {
    fn drop(&mut self) {
        self.w.stop();
        if std::thread::panicking() {
            let log = self.log.lock().unwrap_or_else(|e| e.into_inner());
            eprintln!("the watcher logged:\n{}", log.join("\n"));
        }
    }
}

fn watch(bait: &str) -> (Watching, Receiver<Opened>) {
    let (tx, ch) = channel();
    let tx2 = tx.clone();
    let got = format!("{bait}.got");
    let got2 = got.clone();
    let had = |p: &str| std::fs::read(p).is_ok_and(|b| !b.is_empty());
    let log = Arc::new(Mutex::new(Vec::new()));
    let lg = Arc::clone(&log);
    let mut w = Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    w.logf = Some(Box::new(move |a| {
        let line = format!("{} {a}", Local::now().format("%H:%M:%S%.3f"));
        lg.lock().unwrap_or_else(|e| e.into_inner()).push(line);
    }));
    w.on_open = Some(Box::new(move |_, _, _, pids| {
        let _ = tx.send(Opened {
            pids: pids.to_vec(),
            ghost: false,
            ahead: false,
            got: had(&got),
        });
    }));
    w.on_ghost = Some(Box::new(move |_, _, _, pids, ahead| {
        let _ = tx2.send(Opened {
            pids: pids.to_vec(),
            ghost: true,
            ahead,
            got: had(&got2),
        });
    }));
    let w = Arc::new(w);
    w.sync(&[bait.to_string()]);
    std::thread::sleep(ms(150));
    (Watching { w, log }, ch)
}

/// Names the programs behind pids, for a failure message: when the watcher
/// blames the wrong one, which program it was is the first thing to know.
fn who(pids: &[u32]) -> String {
    pids.iter()
        .map(|&pid| {
            let name =
                procinfo::image_path(pid).unwrap_or_else(|_| "gone, or not ours to look at".into());
            format!("pid {pid}: {name}")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

/// Runs a timing-dependent attribution test up to 3 times. Any program on the
/// system that wakes at the very instant ABA lets go is taken for the opener;
/// Go runs a package's tests one at a time, cargo runs other modules' tests
/// (which start programs) alongside, so that happens here now and then.
fn up_to_3_tries(f: impl Fn(usize)) {
    for i in 0..3 {
        match catch_unwind(AssertUnwindSafe(|| f(i))) {
            Ok(()) => return,
            Err(p) if i == 2 => std::panic::resume_unwind(p),
            Err(_) => eprintln!("try {i} failed; trying again"),
        }
    }
}

// A program that asks Windows not to pause it in the open never has a stuck
// thread. It's found by the handle it holds instead, before it can read.
#[test]
fn ghost_open_is_attributed() {
    let Some(_s) = alone("instant::tests::ghost_open_is_attributed") else {
        return;
    };
    up_to_3_tries(|i| {
        let (_d, bait) = new_bait(&format!("ghostread{i}"));
        let (_w, ch) = watch(&bait);
        let c = helper("ghost-read", &bait);
        let o = ch
            .recv_timeout(Duration::from_secs(10))
            .expect("the ghost open went unnoticed");
        assert!(
            o.ghost && o.pids == [c.pid()],
            "reported {o:?} ({}), want a ghost open by {}",
            who(&o.pids),
            c.pid()
        );
        assert!(
            !(o.ahead && o.got),
            "reported ahead of letting go, yet it had already read the bait"
        );
        eprintln!(
            "ghost opener {} attributed (ahead of the read: {})",
            c.pid(),
            o.ahead
        );
    });
}

// Same, for the variant that never asks for read access at all: open for
// execute, map the file, read the mapping. (Mapping isn't held back by the
// oplock, so this one may have the content already; it's still attributed.)
#[test]
fn ghost_execute_mapping_is_attributed() {
    let Some(_s) = alone("instant::tests::ghost_execute_mapping_is_attributed") else {
        return;
    };
    up_to_3_tries(|i| {
        let (_d, bait) = new_bait(&format!("ghostmap{i}"));
        let (_w, ch) = watch(&bait);
        let c = helper("ghost-map", &bait);
        let o = ch
            .recv_timeout(Duration::from_secs(10))
            .expect("the ghost open went unnoticed");
        assert!(
            o.ghost && o.pids == [c.pid()],
            "reported {o:?} ({}), want a ghost open by {}",
            who(&o.pids),
            c.pid()
        );
        wait_file(&format!("{bait}.ready"));
        let b = std::fs::read(format!("{bait}.got")).unwrap_or_default();
        assert_eq!(
            b, b"email / ",
            "the helper should have read the bait through an execute-only mapping"
        );
    });
}

// A program that merely holds an attribute-only handle on a bait (that breaks
// no oplock) must never be mistaken for the opener.
#[test]
fn attribute_holder_is_not_the_opener() {
    let Some(_s) = alone("instant::tests::attribute_holder_is_not_the_opener") else {
        return;
    };
    let (_d, bait) = new_bait("attrholder");
    let ready = format!("{bait}.ready");
    let before = helper("hold-attrs", &bait); // holds it before the guard is armed
    wait_file(&ready);
    let (_w, ch) = watch(&bait);
    std::fs::remove_file(&ready).unwrap();
    let after = helper("hold-attrs", &bait); // and one that turns up afterwards
    wait_file(&ready);
    if let Ok(o) = ch.recv_timeout(ms(400)) {
        panic!("an attribute-only open was reported: {o:?}");
    }
    let reader = spawn(&mut cmd(&format!("type \"{bait}\" > \"{bait}.out\"")));
    let o = ch
        .recv_timeout(Duration::from_secs(10))
        .expect("watcher never saw the read");
    assert!(
        !o.pids.contains(&before.pid()) && !o.pids.contains(&after.pid()),
        "a program only holding the file was blamed for the read: {o:?}"
    );
    assert!(
        !o.ghost,
        "a normal read was reported as a ghost open: {o:?}"
    );
    eprintln!("reported {:?} (reader {})", o.pids, reader.pid());
}

/// Sets how long a bait must stay un-guardable before it's reported, and puts
/// it back when dropped.
struct BlockedAfter(u64);
impl Drop for BlockedAfter {
    fn drop(&mut self) {
        BLOCKED_AFTER.store(self.0, Ordering::Relaxed);
    }
}

// Keeping a bait open stops ABA from guarding it. That mustn't be silent.
#[test]
fn held_bait_is_reported() {
    let Some(_s) = alone("instant::tests::held_bait_is_reported") else {
        return;
    };
    let _old = BlockedAfter(BLOCKED_AFTER.swap(2, Ordering::Relaxed));
    let (_d, bait) = new_bait("held");
    let (tx, blocked) = channel::<Vec<u32>>();
    let mut w = Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    w.on_blocked = Some(Box::new(move |_, pids| {
        let _ = tx.send(pids.to_vec());
    }));
    let w = Arc::new(w);
    let c = helper("hold-read", &bait);
    wait_file(&format!("{bait}.ready"));
    w.sync(std::slice::from_ref(&bait));
    let _stop = Stopper(Arc::clone(&w));
    let pids = blocked
        .recv_timeout(Duration::from_secs(15))
        .expect("a bait held open by another program was never reported");
    assert_eq!(pids, vec![c.pid()], "blocked by {pids:?}");
    assert!(
        w.armed() == 0 && w.count() == 1,
        "armed {} of {}; the held bait isn't guarded",
        w.armed(),
        w.count()
    );
}

// While something has a bait open it can't be guarded, and an open of it
// isn't paused. Once that program lets go (a reader ABA let through, or one
// that was just killed), the guard has to be back within moments, not after
// the best part of a second.
#[test]
fn guard_is_back_soon_after_the_bait_is_let_go() {
    let Some(_s) = alone("instant::tests::guard_is_back_soon_after_the_bait_is_let_go") else {
        return;
    };
    let (_d, bait) = new_bait("backsoon");
    let f = std::fs::File::open(&bait).unwrap();
    let w = Arc::new(Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    });
    w.sync(std::slice::from_ref(&bait));
    let _stop = Stopper(Arc::clone(&w));
    std::thread::sleep(ms(300));
    assert_eq!(w.armed(), 0, "guarded although the bait is held open");
    drop(f);
    let let_go = Instant::now();
    while w.armed() == 0 {
        assert!(
            let_go.elapsed() <= ms(500),
            "still not guarded {:?} after the bait was let go",
            let_go.elapsed()
        );
        std::thread::sleep(ms(10));
    }
    eprintln!(
        "guarded again {:?} after the bait was let go",
        let_go.elapsed()
    );
}

// Asking Windows who holds a file runs on every bait open, alongside the 60 ms
// the watcher waits anyway: it has to fit in roughly that.
#[test]
fn users_is_quick_enough() {
    let Some(_s) = alone("instant::tests::users_is_quick_enough") else {
        return;
    };
    let (_d, bait) = new_bait("users");
    let g = arm(&bait).unwrap();
    let start = Instant::now();
    for _ in 0..20 {
        g.users();
    }
    let per = start.elapsed() / 20;
    eprintln!("Users: {per:?} per call");
    assert!(
        per <= ms(500),
        "too slow to run on every bait open: {per:?}"
    );
    let got = g.new_users(0);
    assert!(got.is_empty(), "nobody else has it open: {got:?}");
}
