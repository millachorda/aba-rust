//! A "hold" keeps a frozen process frozen.
//!
//! NtSuspendProcess alone isn't enough: any other program running as the same
//! user can call NtResumeProcess on it, so a stealer with a second process (a
//! watchdog, its parent, code it injected elsewhere) un-freezes itself in one
//! call. A hold puts the process in a job object and freezes the job. Only
//! whoever has the job's handle can thaw it, and that's the service alone: the
//! job has no name, so there's nothing for anyone else to open.
//!
//! The job is also set to kill what's in it when its handle closes, so if the
//! service dies while something is held, the suspect dies with it instead of
//! staying frozen forever with nobody able to thaw it. Releasing a hold
//! clears that first.
//!
//! The elevated CLI can't reach a hold either (it was tried: Windows refuses
//! an administrator's program a job made by a service in another session). It
//! doesn't need to: `aba resume` takes the process off the record and tells
//! the service, which lets go of every hold that's no longer on record.
//! (Go's `hold_windows.go`.)

use super::*;
use chrono::{DateTime, Local};
use core::ffi::c_void;
use std::sync::Mutex;
use windows::Win32::Security::{TOKEN_USER, TokenUser};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
    SetInformationJobObject,
};
use windows::Win32::System::Threading::PROCESS_SET_QUOTA;
use windows::core::PCWSTR;

/// HoldName -> (job handle value, when it was made). The handle is kept as
/// its raw value: HANDLE isn't Send.
type Holds = HashMap<String, (usize, DateTime<Local>)>;
pub(crate) static HOLDS: Mutex<Option<Holds>> = Mutex::new(None);

const JOB_OBJECT_FREEZE_INFORMATION: u32 = 18;

/// JOBOBJECT_FREEZE_INFORMATION.
#[repr(C)]
#[derive(Default)]
struct JobFreeze {
    /// Bit 0: this call changes the frozen state.
    flags: u32,
    freeze: u8,
    swap: u8,
    _pad: [u8; 2],
    high_filter: u32,
    low_filter: u32,
}

fn job(v: usize) -> HANDLE {
    HANDLE(v as *mut c_void)
}

fn set_frozen(job: HANDLE, on: bool) -> anyhow::Result<()> {
    let f = JobFreeze {
        flags: 1,
        freeze: on as u8,
        ..Default::default()
    };
    // SAFETY: f is the structure asked for.
    let r = unsafe {
        ffi::NtSetInformationJobObject(
            job,
            JOB_OBJECT_FREEZE_INFORMATION,
            (&raw const f).cast(),
            size_of::<JobFreeze>() as u32,
        )
    };
    if r != 0 {
        bail!("freeze job: NTSTATUS 0x{:08x}", r as u32);
    }
    Ok(())
}

fn set_kill_on_close(job: HANDLE, on: bool) -> windows::core::Result<()> {
    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    if on {
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    // SAFETY: info is the structure asked for.
    unsafe {
        SetInformationJobObject(
            job,
            JobObjectExtendedLimitInformation,
            (&raw const info).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    }
}

/// Locks pid frozen (see above). The process should already be suspended;
/// the hold is what keeps it that way. It fails for a process Windows won't
/// let into another job; the plain suspension then still stands.
pub fn hold(pid: u32, create_time: i64) -> anyhow::Result<()> {
    let name = hold_name(pid, create_time);
    let mut holds = HOLDS.lock().unwrap_or_else(|e| e.into_inner());
    let holds = holds.get_or_insert_default();
    if holds.contains_key(&name) {
        return Ok(());
    }
    // SAFETY: plain Win32 calls on handles owned here.
    unsafe {
        let j = Owned(
            CreateJobObjectW(None, PCWSTR::null())
                .map_err(|e| anyhow::anyhow!("create hold: {e}"))?,
        );
        let ph = open(pid, PROCESS_SET_QUOTA | PROCESS_TERMINATE)?;
        AssignProcessToJobObject(j.0, ph.0)
            .map_err(|e| anyhow::anyhow!("put pid {pid} in a hold: {e}"))?;
        // Until kill-on-close is set, dropping j (closing it) is harmless.
        set_frozen(j.0, true)?;
        let _ = set_kill_on_close(j.0, true);
        let raw = j.0.0 as usize;
        std::mem::forget(j);
        holds.insert(name, (raw, Local::now()));
    }
    Ok(())
}

/// Lets go of one hold properly: no kill on close, thawed, closed. (Order
/// matters: never close a job that still kills on close.)
fn release(j: usize) {
    let j = job(j);
    let _ = set_kill_on_close(j, false);
    let _ = set_frozen(j, false);
    drop(Owned(j));
}

/// Releases this process's hold on pid, if it has one. The process stays
/// suspended if it was (resume lifts that).
pub fn unhold(pid: u32, create_time: i64) {
    let name = hold_name(pid, create_time);
    let j = HOLDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_mut()
        .and_then(|h| h.remove(&name));
    if let Some((j, _)) = j {
        release(j);
    }
}

/// Reports how many processes this process holds.
pub fn held() -> usize {
    HOLDS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map_or(0, |h| h.len())
}

/// Lets go of the holds made before made_before that keep() no longer wants
/// (released by the CLI, killed, exited). Never kills anything.
///
/// made_before is for callers that decide from a snapshot of the record: a
/// process is put on record before it's held, so a hold older than the
/// snapshot that isn't in it has been taken off, while a newer one may simply
/// not be in the snapshot yet.
pub fn drop_holds(made_before: DateTime<Local>, keep: impl Fn(&str) -> bool) {
    let mut drop = Vec::new();
    if let Some(holds) = HOLDS.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        holds.retain(|name, &mut (j, at)| {
            let go = at < made_before && !keep(name);
            if go {
                drop.push(j);
            }
            !go
        });
    }
    for j in drop {
        release(j);
    }
}

/// Returns the account a process runs as: its SID.
pub fn user_id(pid: u32) -> anyhow::Result<String> {
    let buf = token_info(pid, TokenUser)?;
    // SAFETY: buf holds a TOKEN_USER whose SID points inside it.
    let sid = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    Ok(crate::winsec::sid_string(sid)?)
}

/// Lists the processes running the executable at path.
pub fn running_image(path: &str) -> Vec<u32> {
    let Ok(snap) = snapshot() else {
        return Vec::new();
    };
    snap.keys()
        .copied()
        .filter(|&pid| !system_pid(pid) && image_path(pid).is_ok_and(|img| same_path(&img, path)))
        .collect()
}

/// ASCII case-insensitive equality, as Go's samePath.
pub(crate) fn same_path(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{Spawned, TempDir, spawn, temp_dir};
    use super::*;
    use std::process::Command;
    use std::time::Duration;

    /// The hold tests count holds in the one table: one at a time (Go runs
    /// a package's tests one after another).
    static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

    /// Starts a process that keeps appending to a file, and returns it with a
    /// func that reports whether it's making progress (i.e. running).
    fn busy_child(tag: &str) -> (Spawned, TempDir, impl Fn() -> bool) {
        let (dir, d) = temp_dir(tag);
        let out = format!(r"{d}\out.txt");
        let c = spawn(Command::new("cmd.exe").args([
            "/c",
            &format!("for /L %i in (1,1,5000000) do @echo %i>>{out}"),
        ]));
        let size = {
            let out = out.clone();
            move || std::fs::metadata(&out).map_or(0, |m| m.len())
        };
        let running = move || {
            // A write already under way when it was frozen can still land:
            // let it settle before taking the first size.
            std::thread::sleep(Duration::from_millis(150));
            let a = size();
            std::thread::sleep(Duration::from_millis(400));
            size() != a
        };
        for _ in 0..20 {
            if running() {
                break;
            }
        }
        (c, dir, running)
    }

    // The whole point of a hold: another program running as the same user can
    // undo a plain suspension with one call, but not a hold.
    #[test]
    fn hold_survives_an_accomplice() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let (c, _dir, running) = busy_child("accomplice");
        let pid = c.pid();
        let ct = create_time(pid).unwrap();

        suspend(pid).unwrap();
        assert!(!running(), "still running after Suspend");
        let _ = resume(pid); // what an accomplice does
        assert!(
            running(),
            "expected a plain suspension to be undone by a resume (the weakness a hold fixes)"
        );

        let _ = suspend(pid);
        hold(pid, ct).unwrap();
        for _ in 0..5 {
            let _ = resume(pid); // the accomplice again, repeatedly
        }
        assert!(!running(), "a held process was un-frozen by a plain resume");
        assert_eq!(held(), 1);
        unhold(pid, ct);
        assert!(alive(pid, ct), "releasing a hold killed the process");
        assert!(running(), "still frozen after the hold was released");
    }

    // If whoever holds it goes away without releasing (the service crashed),
    // the held process dies rather than staying frozen with nobody able to
    // thaw it.
    #[test]
    fn abandoned_hold_kills() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let (c, _dir, _) = busy_child("abandoned");
        let pid = c.pid();
        let ct = create_time(pid).unwrap();
        let _ = suspend(pid);
        hold(pid, ct).unwrap();
        let (j, _) = HOLDS
            .lock()
            .unwrap()
            .as_mut()
            .unwrap()
            .remove(&hold_name(pid, ct))
            .unwrap();
        drop(Owned(job(j))); // what a crash does
        for _ in 0..20 {
            if !alive(pid, ct) {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        assert!(!alive(pid, ct), "an abandoned hold left its process alive");
    }

    // `aba resume` takes a process off the record and resumes it; the service
    // then lets go of the hold. Whichever happens first, the process ends up
    // running, and letting go never kills it.
    #[test]
    fn service_drops_holds_that_are_off_the_record() {
        let _one = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
        let (c, _dir, running) = busy_child("offrecord");
        let pid = c.pid();
        let ct = create_time(pid).unwrap();
        let _ = suspend(pid);
        hold(pid, ct).unwrap();
        let made = Local::now();
        let _ = resume(pid); // the CLI's part; the hold is still on
        assert!(!running(), "running while still held");
        // A snapshot of the record taken before the hold was made says nothing about it.
        drop_holds(made - chrono::Duration::minutes(1), |_| false);
        assert!(
            held() == 1 && !running(),
            "a hold newer than the snapshot was dropped"
        );
        // Still on record: kept.
        drop_holds(Local::now(), |name| name == hold_name(pid, ct));
        assert_eq!(held(), 1, "a hold that's still on record was dropped");
        // Off the record: released.
        drop_holds(Local::now(), |_| false);
        assert_eq!(held(), 0);
        std::thread::sleep(Duration::from_millis(300));
        assert!(
            alive(pid, ct) && running(),
            "dropping the hold killed the process or left it frozen"
        );
        unhold(pid + 1_000_000, 1); // a hold that doesn't exist: nothing happens
    }

    #[test]
    fn ancestors_and_user() {
        let pid = std::process::id();
        let a = ancestors(pid, 4);
        assert!(!a.is_empty() && a[0].pid != pid, "Ancestors = {a:?}");
        let sid = user_id(pid).unwrap();
        assert!(
            sid.len() >= 8 && sid.starts_with("S-1-"),
            "UserSID = {sid:?}"
        );
        let exe = std::env::current_exe().unwrap();
        assert!(
            running_image(&exe.to_string_lossy()).contains(&pid),
            "RunningImage didn't find this test binary"
        );
    }
}
