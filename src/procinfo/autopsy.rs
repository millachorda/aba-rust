//! What the autopsy (package autopsy) and the flight recorder ask about a
//! process on Windows. (Go's `autopsy_windows.go`.)

use super::*;
use chrono::{DateTime, Local};
use std::time::Duration;
use windows::Win32::Foundation::{DUPLICATE_SAME_ACCESS, DuplicateHandle};
use windows::Win32::Storage::FileSystem::{
    FILE_NAME_NORMALIZED, FILE_TYPE_DISK, GetFileType, GetFinalPathNameByHandleW, QueryDosDeviceW,
};
use windows::Win32::System::Diagnostics::Debug::ReadProcessMemory;
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_IMAGE, MEM_PRIVATE, PAGE_GUARD, PAGE_NOACCESS,
};
use windows::Win32::System::ProcessStatus::GetMappedFileNameW;
use windows::Win32::System::Threading::{
    GetCurrentProcess, PROCESS_BASIC_INFORMATION, PROCESS_DUP_HANDLE, PROCESS_QUERY_INFORMATION,
    PROCESS_VM_READ,
};
use windows::core::HSTRING;

/// Says when a process started.
pub fn started_at(pid: u32) -> anyhow::Result<DateTime<Local>> {
    let ct = create_time(pid)?;
    // FILETIME counts 100 ns from 1601; Unix time from 1970.
    let nanos = (ct - 116_444_736_000_000_000).saturating_mul(100);
    Ok(DateTime::from_timestamp_nanos(nanos).with_timezone(&Local))
}

/// The process that started pid (0 if unknown). Windows keeps the number
/// only: the parent may have exited and its number been reused.
pub fn parent_pid(pid: u32) -> u32 {
    let Ok(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
        return 0;
    };
    let mut pbi = PROCESS_BASIC_INFORMATION::default();
    // SAFETY: pbi is the structure asked for.
    let st = unsafe {
        ffi::NtQueryInformationProcess(
            h.0,
            PROCESS_BASIC_INFORMATION_CLASS,
            (&raw mut pbi).cast(),
            size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            std::ptr::null_mut(),
        )
    };
    if st != 0 {
        return 0;
    }
    pbi.InheritedFromUniqueProcessId as u32
}

const SYSTEM_EXTENDED_HANDLE_INFORMATION: u32 = 64;

/// Lists the handle values pid has open.
fn handles_of(pid: u32) -> anyhow::Result<Vec<usize>> {
    const PTR: usize = size_of::<usize>();
    // SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX: Object, UniqueProcessId, HandleValue,
    // then GrantedAccess, two u16s, HandleAttributes, Reserved.
    const ENTRY: usize = 3 * PTR + 16;
    let read = |b: &[u8], off: usize| -> usize {
        usize::from_le_bytes(b[off..off + PTR].try_into().unwrap())
    };
    let mut size = 1u32 << 20;
    for _ in 0..8 {
        let mut buf = vec![0u8; size as usize];
        let mut ret = 0u32;
        // SAFETY: buf holds size bytes.
        let r = unsafe {
            ffi::NtQuerySystemInformation(
                SYSTEM_EXTENDED_HANDLE_INFORMATION,
                buf.as_mut_ptr().cast(),
                size,
                &mut ret,
            )
        };
        if r as u32 == STATUS_INFO_LENGTH_MISMATCH {
            size = (ret + (1 << 20)).max(size * 2);
            continue;
        }
        if r != 0 {
            bail!("NtQuerySystemInformation: {:#x}", r as u32);
        }
        let n = read(&buf, 0);
        let head = 2 * PTR;
        let mut out = Vec::new();
        let mut i = 0;
        while i < n && head + (i + 1) * ENTRY <= buf.len() {
            let e = &buf[head + i * ENTRY..];
            if read(e, PTR) as u32 == pid {
                out.push(read(e, 2 * PTR));
            }
            i += 1;
        }
        return Ok(out);
    }
    bail!("the handle list kept growing")
}

/// Lists the files on disk a process has open. Each name is asked for with a
/// time limit: a frozen program in the middle of reading a file can keep the
/// question waiting.
pub fn open_files(pid: u32) -> anyhow::Result<Vec<String>> {
    let hs = handles_of(pid)?;
    let src = open(pid, PROCESS_DUP_HANDLE)?;
    let mut out = Vec::new();
    for hv in hs {
        let mut dup = HANDLE::default();
        // SAFETY: plain Win32 calls; dup is owned here.
        unsafe {
            if DuplicateHandle(
                src.0,
                HANDLE(hv as *mut _),
                GetCurrentProcess(),
                &mut dup,
                0,
                false,
                DUPLICATE_SAME_ACCESS,
            )
            .is_err()
            {
                continue;
            }
            if GetFileType(dup) != FILE_TYPE_DISK {
                drop(Owned(dup));
                continue;
            }
        }
        let Some(name) = final_path(dup) else {
            // Stuck: the handle stays with the question; give up on the rest.
            break;
        };
        drop(Owned(dup));
        if !name.is_empty() {
            out.push(name);
        }
    }
    Ok(out)
}

/// Asks for the path of a file handle, giving up after a moment. None if it
/// gave up (the handle is then left to the question).
fn final_path(h: HANDLE) -> Option<String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let raw = h.0 as usize;
    std::thread::spawn(move || {
        let mut buf = vec![0u16; 32768];
        // SAFETY: the handle stays open until this answers (or forever).
        let n = unsafe {
            GetFinalPathNameByHandleW(HANDLE(raw as *mut _), &mut buf, FILE_NAME_NORMALIZED)
        } as usize;
        let s = if n == 0 || n > buf.len() {
            String::new()
        } else {
            let s = String::from_utf16_lossy(&buf[..n]);
            s.strip_prefix(r"\\?\").map(str::to_string).unwrap_or(s)
        };
        let _ = tx.send(s);
    });
    rx.recv_timeout(Duration::from_millis(500)).ok()
}

/// Hands f a process's private memory (where its own data lives, not the
/// files it mapped), a chunk at a time, at most limit bytes in all; f returns
/// false to stop.
pub fn read_memory(
    pid: u32,
    limit: i64,
    mut f: impl FnMut(u64, &[u8]) -> bool,
) -> anyhow::Result<i64> {
    const CHUNK: usize = 1 << 20;
    let h = open(pid, PROCESS_VM_READ | PROCESS_QUERY_INFORMATION)?;
    let no_access = PAGE_NOACCESS | PAGE_GUARD;
    let mut buf = vec![0u8; CHUNK];
    let mut total = 0i64;
    let mut stop = false;
    super::inject::regions(&h, |mbi| {
        if mbi.State == MEM_COMMIT
            && mbi.Type == MEM_PRIVATE
            && mbi.Protect.0 != 0
            && (mbi.Protect & no_access).0 == 0
        {
            let base = mbi.BaseAddress as usize;
            let mut off = 0usize;
            while off < mbi.RegionSize {
                let n = (mbi.RegionSize - off).min(CHUNK);
                if total + n as i64 > limit {
                    stop = true;
                    return false;
                }
                let mut got = 0usize;
                // SAFETY: buf holds CHUNK >= n bytes.
                let _ = unsafe {
                    ReadProcessMemory(
                        h.0,
                        (base + off) as *const _,
                        buf.as_mut_ptr().cast(),
                        n,
                        Some(&mut got),
                    )
                };
                if got == 0 {
                    break;
                }
                total += got as i64;
                if !f((base + off) as u64, &buf[..got]) {
                    stop = true;
                    return false;
                }
                off += CHUNK;
            }
        }
        !stop
    });
    Ok(total)
}

/// Lists the program files a process runs code from: its own program and
/// every DLL it has loaded, wherever they are on disk. A self-unpacking
/// program (a PyInstaller or Electron bundle) loads its libraries from the
/// folder it unpacked itself into. The list comes from the files mapped into
/// its memory, which works for a program of any architecture (an x64 program
/// under emulation on Arm too).
pub fn code_files(pid: u32) -> anyhow::Result<Vec<String>> {
    let h = open(pid, PROCESS_QUERY_INFORMATION | PROCESS_VM_READ)?;
    let devices = dos_devices();
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    let mut buf = vec![0u16; 32768];
    super::inject::regions(&h, |mbi| {
        if mbi.Type == MEM_IMAGE && mbi.BaseAddress == mbi.AllocationBase {
            // SAFETY: buf is writable.
            let n = unsafe { GetMappedFileNameW(h.0, mbi.BaseAddress, &mut buf) } as usize;
            if n > 0 && n < buf.len() {
                let p = dos_path(&String::from_utf16_lossy(&buf[..n]), &devices);
                if !p.is_empty() && seen.insert(p.to_lowercase()) {
                    out.push(p);
                }
            }
        }
        true
    });
    Ok(out)
}

/// Maps the kernel's names of the drives (\Device\HarddiskVolume3) to their
/// letters (C:).
fn dos_devices() -> HashMap<String, String> {
    let mut m = HashMap::new();
    let mut buf = [0u16; 1024];
    for c in 'A'..='Z' {
        let drive = format!("{c}:");
        // SAFETY: buf is writable.
        let n = unsafe { QueryDosDeviceW(&HSTRING::from(drive.as_str()), Some(&mut buf)) } as usize;
        if n > 0 {
            let end = buf[..n].iter().position(|&c| c == 0).unwrap_or(n);
            m.insert(String::from_utf16_lossy(&buf[..end]).to_lowercase(), drive);
        }
    }
    m
}

/// Turns \Device\HarddiskVolume3\Users\x into C:\Users\x ("" if the drive
/// isn't known).
fn dos_path(p: &str, devices: &HashMap<String, String>) -> String {
    let l = p.to_lowercase();
    for (dev, drive) in devices {
        // get: lowercasing can change a character's length, so dev.len() may
        // not fall on a character of p (Go slices the bytes regardless).
        if l.starts_with(&format!(r"{dev}\"))
            && let Some(rest) = p.get(dev.len()..)
        {
            return format!("{drive}{rest}");
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dos_path_odd_case() {
        let devs = HashMap::from([(r"\device\k".to_string(), "Z:".to_string())]);
        assert_eq!(dos_path(r"\Device\K\a.txt", &devs), r"Z:\a.txt");
        // The Kelvin sign lowercases to a one-byte 'k': no panic, just unknown.
        assert_eq!(dos_path("\\Device\\\u{212A}\\a.txt", &devs), "");
    }

    // Not in Go (its autopsy tests are macOS only): this process looked at by
    // the same calls the autopsy makes.
    #[test]
    fn autopsy_of_self() {
        let pid = std::process::id();
        let t = started_at(pid).unwrap();
        let age = Local::now() - t;
        assert!(
            age >= chrono::Duration::zero() && age < chrono::Duration::hours(1),
            "started at {t}"
        );
        assert_ne!(parent_pid(pid), 0);
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_lowercase();
        let files = code_files(pid).unwrap();
        assert!(
            files.iter().any(|f| f.to_lowercase() == exe),
            "{exe} not in {files:?}"
        );
        let marker = b"ABA-procinfo-marker:".repeat(1000);
        // Other tests run in parallel in this process; a heap page they free
        // mid-read fails that 1 MiB chunk (as it would in Go), so try a few times.
        let mut found = false;
        for _ in 0..5 {
            read_memory(pid, 1 << 34, |_, b| {
                found = b.windows(40).any(|w| w == &marker[..40]);
                !found
            })
            .unwrap();
            if found {
                break;
            }
        }
        assert!(found, "didn't find its own marker in its memory");
        std::hint::black_box(&marker);
        let mut devs = HashMap::new();
        devs.insert(r"\device\harddiskvolume3".to_string(), "C:".to_string());
        assert_eq!(
            dos_path(r"\Device\HarddiskVolume3\Users\x", &devs),
            r"C:\Users\x"
        );
        assert_eq!(dos_path(r"\Device\HarddiskVolume30\x", &devs), "");
    }

    // Not in Go: only this process's own handles are looked at.
    #[test]
    fn open_files_of_self() {
        let f = std::fs::File::open(std::env::current_exe().unwrap()).unwrap();
        let exe = std::env::current_exe()
            .unwrap()
            .to_string_lossy()
            .to_lowercase();
        let files = open_files(std::process::id()).unwrap();
        assert!(
            files.iter().any(|f| f.to_lowercase() == exe),
            "{exe} not in {files:?}"
        );
        drop(f);
    }
}
