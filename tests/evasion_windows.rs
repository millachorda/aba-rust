//! Go: `internal/integration/evasion_windows_test.go`. Ways of reading a bait
//! that the audit rule used to miss. These need the real Security log and
//! admin rights, so they are ignored here.

mod common;

use aba::{evtlog, gofs, paths, winsec};
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::Duration;
use windows::Win32::Foundation::{CloseHandle, HANDLE};

const ROLE_ENV: &str = "ABA_ITEST_READ";
const PATH_ENV: &str = "ABA_ITEST_PATH";

/// Go's TestMain: the test binary doubles as the reader,
/// ABA_ITEST_READ=<how> ABA_ITEST_PATH=<path>, running only this test.
/// Without those it does nothing.
#[test]
fn read_helper() {
    let (Ok(how), Ok(path)) = (std::env::var(ROLE_ENV), std::env::var(PATH_ENV)) else {
        return;
    };
    std::process::exit(read_helper_run(&how, &path));
}

fn read_helper_run(how: &str, path: &str) -> i32 {
    match how {
        // open for execute only, map it, read the mapping: never asks for read access
        "map" => {
            let Some(h) = nt_open_execute(path) else {
                return 2;
            };
            let r = map_execute_only(h, 7);
            // SAFETY: h is ours.
            unsafe {
                let _ = CloseHandle(h);
            }
            match r {
                Ok(b) => {
                    print!("{}", String::from_utf8_lossy(&b));
                    use std::io::Write;
                    let _ = std::io::stdout().flush();
                    0
                }
                Err(code) => code,
            }
        }
        _ => 9,
    }
}

/// NtCreateFile for FILE_EXECUTE only (CreateFile can't ask for exactly that).
fn nt_open_execute(path: &str) -> Option<HANDLE> {
    use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows::Wdk::Storage::FileSystem::{
        FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
    };
    use windows::Win32::Foundation::{OBJ_CASE_INSENSITIVE, UNICODE_STRING};
    use windows::Win32::Storage::FileSystem::{
        FILE_ACCESS_RIGHTS, FILE_FLAGS_AND_ATTRIBUTES, FILE_SHARE_MODE,
    };
    use windows::Win32::System::IO::IO_STATUS_BLOCK;
    const FILE_EXECUTE: u32 = 0x20;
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
    let _ = unsafe {
        NtCreateFile(
            &mut h,
            FILE_ACCESS_RIGHTS(FILE_EXECUTE | SYNCHRONIZE),
            &oa,
            &mut iosb,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE(7),
            FILE_OPEN,
            FILE_NON_DIRECTORY_FILE | FILE_SYNCHRONOUS_IO_NONALERT,
            None,
            0,
        )
    };
    (!h.is_invalid()).then_some(h)
}

/// Reads the first n bytes of a file opened for execute only, through a
/// memory mapping. Errors are Go's exit codes (3: section, 4: view).
fn map_execute_only(h: HANDLE, n: usize) -> Result<Vec<u8>, i32> {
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
        return Err(3);
    }
    let mut base: *mut core::ffi::c_void = std::ptr::null_mut();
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
    let out = if r.0 == 0 {
        // SAFETY: the view is at least one page, mapped at base.
        let b = unsafe { std::slice::from_raw_parts(base as *const u8, n) }.to_vec();
        // SAFETY: base was mapped above.
        unsafe {
            let _ = NtUnmapViewOfSection(GetCurrentProcess(), Some(base));
        }
        Ok(b)
    } else {
        Err(4)
    };
    // SAFETY: sec is ours.
    unsafe {
        let _ = CloseHandle(sec);
    }
    out
}

/// What `watch_bait` sets up; everything is undone on drop.
struct Watched {
    bait: String,
    events: Receiver<evtlog::ObjectAccess>,
    _stream: common::Stream,
    _audit: common::Audit,
    _dir: tempfile::TempDir,
}

/// Turns auditing on, puts ABA's audit rule on a new file and returns the
/// 4663 events for anything with that file's identity, whatever name it was
/// opened by.
fn watch_bait() -> Watched {
    let audit = common::audit_on();
    let dir = tempfile::tempdir().unwrap();
    let bait = gofs::j(&[dir.path().to_str().unwrap(), "passwords.txt"]);
    std::fs::write(&bait, "hunter2 and more").unwrap();
    winsec::set_bait_audit(&bait).unwrap();
    let id = paths::file_id(&bait).expect("no file identity for the bait");
    let (tx, events) = channel();
    let stream = common::stream(evtlog::BAIT_QUERY, move |x| {
        if let Ok(e) = evtlog::parse(x)
            && let Some(oa) = e.as_object_access()
            && paths::file_id(&oa.object_name).as_deref() == Some(id.as_str())
        {
            let _ = tx.send(oa);
        }
    });
    std::thread::sleep(Duration::from_millis(300));
    Watched {
        bait,
        events,
        _stream: stream,
        _audit: audit,
        _dir: dir,
    }
}

// A file opened for execute only can be mapped and read without read access
// ever being asked for. The audit rule covers "execute" for that reason.
#[test]
#[ignore = "VM only"]
fn execute_only_mapping_is_audited() {
    if !common::require_admin() {
        return;
    }
    let w = watch_bait();
    let c = Command::new(std::env::current_exe().unwrap())
        .args(["read_helper", "--exact", "--test-threads=1", "--nocapture"])
        .env(ROLE_ENV, "map")
        .env(PATH_ENV, &w.bait)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let pid = c.id();
    let out = c.wait_with_output().unwrap();
    // The harness prints its own lines around the helper's output.
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && text.contains("hunter2"),
        "the helper should have read the bait through an execute-only mapping: {text:?}, {:?}",
        out.status
    );
    let oa = w
        .events
        .recv_timeout(Duration::from_secs(20))
        .expect("a bait was read through an execute-only mapping and Windows logged nothing");
    eprintln!(
        "audited: {} by pid {}, access 0x{:x}",
        oa.object_name, oa.process_id, oa.access_mask
    );
    assert!(
        oa.process_id == pid && winsec::access_mask_is_read(oa.access_mask),
        "unexpected event: {oa:?}"
    );
}

// A hard link is a second name for the same file. Reading the bait through
// one must still produce an event that leads back to the bait: ABA recognises
// the file by its identity, not by the name in the event.
#[test]
#[ignore = "VM only"]
fn read_through_a_hard_link_is_recognised() {
    if !common::require_admin() {
        return;
    }
    let w = watch_bait();
    let link = gofs::j(&[&gofs::dir(&w.bait), "cache.dat"]);
    std::fs::hard_link(&w.bait, &link).unwrap();
    let out = Command::new("cmd.exe")
        .args(["/c", "type", &link])
        .output()
        .unwrap();
    assert!(out.status.success(), "type: {out:?}");
    let oa = w
        .events
        .recv_timeout(Duration::from_secs(20))
        .expect("a bait was read through a hard link and no event led back to it");
    eprintln!("audited as {} (the bait is {})", oa.object_name, w.bait);
    assert!(
        oa.process_name.to_lowercase().ends_with(r"\cmd.exe")
            && winsec::access_mask_is_read(oa.access_mask),
        "unexpected event: {oa:?}"
    );
}
