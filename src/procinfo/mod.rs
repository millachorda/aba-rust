//! Package procinfo inspects and controls processes: image path, command line,
//! parent chain, process trees, suspend/resume/kill, hashes and open connections.
//!
//! This file is the part that's the same on every operating system (Go's
//! `procinfo.go`): walking process trees and freezing or killing them, built on
//! a handful of primitives, plus the Windows primitives themselves (Go's
//! `procinfo_windows.go`). The rest lives in the submodules, named after the Go
//! files.

mod autopsy;
mod browser;
mod hold;
mod inject;
mod netconn;
mod sysproc;
mod who;

pub use autopsy::*;
pub use browser::*;
pub use hold::*;
pub use inject::*;
pub use netconn::*;
pub use sysproc::*;
pub use who::*;

use anyhow::bail;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fmt;
use windows::Win32::Foundation::{CloseHandle, FILETIME, HANDLE};
use windows::Win32::Security::{
    GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TOKEN_INFORMATION_CLASS,
    TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TokenIntegrityLevel,
};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetExitCodeProcess, GetProcessTimes, OpenProcess, OpenProcessToken, PROCESS_ACCESS_RIGHTS,
    PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME,
    PROCESS_TERMINATE, QueryFullProcessImageNameW, TerminateProcess,
};
use windows::core::PWSTR;

/// Native calls the `windows` crate doesn't bind (or binds behind a
/// driver-kit feature). They return the raw NTSTATUS / Win32 code.
#[allow(non_snake_case)]
pub(crate) mod ffi {
    use core::ffi::c_void;
    use windows::Win32::Foundation::HANDLE;
    windows::core::link!("ntdll.dll" "system" fn NtSuspendProcess(h: HANDLE) -> i32);
    windows::core::link!("ntdll.dll" "system" fn NtResumeProcess(h: HANDLE) -> i32);
    windows::core::link!("ntdll.dll" "system" fn NtQueryInformationProcess(h: HANDLE, class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32);
    windows::core::link!("ntdll.dll" "system" fn NtQuerySystemInformation(class: u32, info: *mut c_void, len: u32, ret: *mut u32) -> i32);
    windows::core::link!("ntdll.dll" "system" fn NtSetInformationJobObject(h: HANDLE, class: u32, info: *const c_void, len: u32) -> i32);
    windows::core::link!("iphlpapi.dll" "system" fn GetExtendedTcpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32);
    windows::core::link!("iphlpapi.dll" "system" fn GetExtendedUdpTable(table: *mut c_void, size: *mut u32, order: i32, af: u32, class: u32, reserved: u32) -> u32);
}

/// A handle closed when dropped.
pub(crate) struct Owned(pub(crate) HANDLE);

impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

pub(crate) fn open(pid: u32, access: PROCESS_ACCESS_RIGHTS) -> windows::core::Result<Owned> {
    // SAFETY: plain Win32 call.
    unsafe { OpenProcess(access, false, pid).map(Owned) }
}

/// One row of a process snapshot.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Entry {
    pub pid: u32,
    pub ppid: u32,
    /// File name only.
    pub exe: String,
    /// When it started, in the operating system's own units (only ever
    /// compared); 0 if unavailable.
    pub create_time: i64,
}

/// Describes one ancestor.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Parent {
    #[serde(rename = "pid")]
    pub pid: u32,
    #[serde(rename = "image", default, skip_serializing_if = "String::is_empty")]
    pub image: String,
    #[serde(
        rename = "commandLine",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub command_line: String,
    #[serde(rename = "exited", default, skip_serializing_if = "std::ops::Not::not")]
    pub exited: bool,
}

/// Walks up to depth ancestors, stopping at PID reuse.
pub fn parent_chain(snap: &HashMap<u32, Entry>, pid: u32, depth: usize) -> Vec<Parent> {
    let mut out = Vec::new();
    let Some(mut cur) = snap.get(&pid) else {
        return out;
    };
    for _ in 0..depth {
        let pp = snap.get(&cur.ppid);
        let Some(pp) = pp.filter(|_| cur.ppid != 0 && cur.ppid != cur.pid) else {
            if cur.ppid != 0 {
                out.push(Parent {
                    pid: cur.ppid,
                    exited: true,
                    ..Default::default()
                });
            }
            break;
        };
        // A parent created after the child means the PID was reused.
        if pp.create_time != 0 && cur.create_time != 0 && pp.create_time > cur.create_time {
            out.push(Parent {
                pid: cur.ppid,
                exited: true,
                ..Default::default()
            });
            break;
        }
        let mut p = Parent {
            pid: pp.pid,
            image: pp.exe.clone(),
            ..Default::default()
        };
        if let Ok(img) = image_path(pp.pid) {
            p.image = img;
        }
        p.command_line = command_line(pp.pid).unwrap_or_default();
        out.push(p);
        cur = pp;
    }
    out
}

/// Returns pid and all its descendants (parents first), guarding against PID reuse.
pub fn tree(snap: &HashMap<u32, Entry>, pid: u32) -> Vec<u32> {
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for e in snap.values() {
        if e.pid != e.ppid {
            children.entry(e.ppid).or_default().push(e.pid);
        }
    }
    for v in children.values_mut() {
        v.sort_unstable();
    }
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    fn walk(
        p: u32,
        snap: &HashMap<u32, Entry>,
        children: &HashMap<u32, Vec<u32>>,
        seen: &mut HashSet<u32>,
        out: &mut Vec<u32>,
    ) {
        if !seen.insert(p) {
            return;
        }
        out.push(p);
        let parent_ct = snap.get(&p).map_or(0, |e| e.create_time);
        for &c in children.get(&p).into_iter().flatten() {
            let ct = snap.get(&c).map_or(0, |e| e.create_time);
            if parent_ct != 0 && ct != 0 && ct < parent_ct {
                continue; // older than "parent": PID reuse, not a real child
            }
            walk(c, snap, children, seen, out);
        }
    }
    walk(pid, snap, &children, &mut seen, &mut out);
    out
}

/// Freezes pid and its descendants. It re-snapshots once to catch children
/// spawned while we were freezing. Returns the PIDs frozen, and the error
/// (if any) that kept pid itself from being frozen.
pub fn suspend_tree(pid: u32) -> (Vec<u32>, Option<anyhow::Error>) {
    let me = std::process::id();
    let mut frozen = Vec::new();
    let mut done = HashSet::new();
    let mut first_err = None;
    // Freeze the reader itself immediately: every millisecond counts, and the
    // process snapshot below takes a while on a busy machine.
    if !system_pid(pid) && pid != me {
        done.insert(pid);
        match suspend(pid) {
            Err(e) => first_err = Some(e),
            Ok(()) => frozen.push(pid),
        }
    }
    for _ in 0..2 {
        let snap = match snapshot() {
            Ok(s) => s,
            Err(e) => return (frozen, Some(e)),
        };
        for p in tree(&snap, pid) {
            if done.contains(&p) || system_pid(p) || p == me {
                continue;
            }
            done.insert(p);
            if let Err(e) = suspend(p) {
                if first_err.is_none() && p == pid {
                    first_err = Some(e);
                }
                continue;
            }
            frozen.push(p);
        }
    }
    (frozen, first_err)
}

/// Terminates pid and its descendants (children first).
pub fn kill_tree(pid: u32) -> anyhow::Result<()> {
    let snap = snapshot()?;
    let mut first_err = None;
    for p in tree(&snap, pid).into_iter().rev() {
        if p == std::process::id() {
            continue;
        }
        if let Err(e) = kill(p)
            && first_err.is_none()
            && p == pid
        {
            first_err = Some(e);
        }
    }
    first_err.map_or(Ok(()), Err)
}

/// Hashes a file (used on the reader's executable, never on baits).
pub fn file_sha256(path: &str) -> anyhow::Result<String> {
    let mut f = std::fs::File::open(path)?;
    let mut h = Sha256::new();
    std::io::copy(&mut f, &mut h)?;
    Ok(format!("{:x}", h.finalize()))
}

/// One socket owned by a process.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Conn {
    #[serde(rename = "pid")]
    pub pid: u32,
    /// tcp | tcp6 | udp | udp6
    #[serde(rename = "proto")]
    pub proto: String,
    #[serde(rename = "local")]
    pub local: String,
    #[serde(rename = "remote", default, skip_serializing_if = "String::is_empty")]
    pub remote: String,
    #[serde(rename = "state", default, skip_serializing_if = "String::is_empty")]
    pub state: String,
}

/// Identifies a process for holds: its PID and creation time.
pub fn hold_name(pid: u32, create_time: i64) -> String {
    format!("{pid}-{:x}", create_time as u64)
}

/// Freezes pid and its descendants, leaving out the processes in skip
/// (already frozen: suspensions stack, so freezing one twice would need two
/// unfreezes) and any that ok (if given) turns down. Returns the PIDs it froze.
pub fn suspend_tree_except(
    pid: u32,
    skip: &HashSet<u32>,
    ok: Option<&dyn Fn(u32) -> bool>,
) -> Vec<u32> {
    let me = std::process::id();
    let mut frozen = Vec::new();
    let mut done = HashSet::new();
    for _ in 0..2 {
        let Ok(snap) = snapshot() else {
            return frozen;
        };
        for p in tree(&snap, pid) {
            if done.contains(&p) || skip.contains(&p) || system_pid(p) || p == me {
                continue;
            }
            done.insert(p);
            if ok.is_some_and(|ok| !ok(p)) {
                continue;
            }
            if suspend(p).is_ok() {
                frozen.push(p);
            }
        }
    }
    frozen
}

/// One process up the chain from a reader.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Ancestor {
    pub pid: u32,
    pub image: String,
    pub create_time: i64,
}

/// Walks up from pid: its parent, grandparent… (at most depth), stopping
/// where the chain can't be trusted (the parent exited and its PID was reused).
pub fn ancestors(pid: u32, depth: usize) -> Vec<Ancestor> {
    let Ok(snap) = snapshot() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cur = snap.get(&pid);
    for _ in 0..depth {
        let Some(c) = cur else { break };
        let Some(pp) = snap.get(&c.ppid) else { break };
        if c.ppid == 0 || c.ppid == c.pid {
            break;
        }
        if pp.create_time != 0 && c.create_time != 0 && pp.create_time > c.create_time {
            break; // created after its "child": a reused PID
        }
        let image = image_path(pp.pid).unwrap_or_default();
        out.push(Ancestor {
            pid: pp.pid,
            image,
            create_time: pp.create_time,
        });
        cur = Some(pp);
    }
    out
}

/// Lists all processes.
pub fn snapshot() -> anyhow::Result<HashMap<u32, Entry>> {
    // SAFETY: plain Win32 calls; pe is sized for the API.
    unsafe {
        let h = Owned(CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)?);
        let mut out = HashMap::new();
        let mut pe = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut r = Process32FirstW(h.0, &mut pe);
        while r.is_ok() {
            let n = pe
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(pe.szExeFile.len());
            let e = Entry {
                pid: pe.th32ProcessID,
                ppid: pe.th32ParentProcessID,
                exe: String::from_utf16_lossy(&pe.szExeFile[..n]),
                create_time: create_time(pe.th32ProcessID).unwrap_or(0),
            };
            out.insert(e.pid, e);
            r = Process32NextW(h.0, &mut pe);
        }
        Ok(out)
    }
}

/// Returns the process creation FILETIME as i64.
pub fn create_time(pid: u32) -> anyhow::Result<i64> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let (mut c, mut e, mut k, mut u) = (
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
        FILETIME::default(),
    );
    // SAFETY: valid handle and out pointers.
    unsafe { GetProcessTimes(h.0, &mut c, &mut e, &mut k, &mut u)? };
    Ok(((c.dwHighDateTime as i64) << 32) | c.dwLowDateTime as i64)
}

/// Returns the full path of the process executable.
pub fn image_path(pid: u32) -> anyhow::Result<String> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut buf = vec![0u16; 32768];
    let mut n = buf.len() as u32;
    // SAFETY: buf holds n characters.
    unsafe {
        QueryFullProcessImageNameW(h.0, PROCESS_NAME_WIN32, PWSTR(buf.as_mut_ptr()), &mut n)?
    };
    Ok(String::from_utf16_lossy(&buf[..n as usize]))
}

/// ProcessCommandLineInformation (Windows 8.1+).
const PROCESS_COMMAND_LINE_INFORMATION: u32 = 60;

/// Returns the process command line (Windows 8.1+).
pub fn command_line(pid: u32) -> anyhow::Result<String> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    // u64s: the UNICODE_STRING at its start needs pointer alignment.
    let mut buf = vec![0u64; 512];
    let mut ok = false;
    for _ in 0..3 {
        let mut need = 0u32;
        let len = (buf.len() * 8) as u32;
        // SAFETY: buf holds len bytes.
        let st = unsafe {
            ffi::NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr().cast(),
                len,
                &mut need,
            )
        };
        if st == 0 {
            ok = true;
            break;
        }
        if need > len {
            buf = vec![0u64; (need as usize).div_ceil(8)];
            continue;
        }
        bail!("NtQueryInformationProcess: NTSTATUS 0x{:08x}", st as u32);
    }
    if !ok {
        bail!("NtQueryInformationProcess: the command line kept growing");
    }
    // UNICODE_STRING: Length (bytes), MaximumLength, then the buffer pointer.
    let length = (buf[0] & 0xffff) as usize;
    let ptr = buf[1] as *const u16;
    if ptr.is_null() || length == 0 {
        return Ok(String::new());
    }
    // SAFETY: the buffer points inside buf, length bytes long.
    let s = unsafe { std::slice::from_raw_parts(ptr, length / 2) };
    let n = s.iter().position(|&c| c == 0).unwrap_or(s.len());
    Ok(String::from_utf16_lossy(&s[..n]))
}

fn nt_call(
    f: unsafe extern "system" fn(HANDLE) -> i32,
    name: &str,
    pid: u32,
) -> anyhow::Result<()> {
    let h = open(pid, PROCESS_SUSPEND_RESUME)?;
    // SAFETY: valid handle.
    let r = unsafe { f(h.0) };
    if r != 0 {
        bail!("{name}: NTSTATUS 0x{:08x}", r as u32);
    }
    Ok(())
}

pub fn suspend(pid: u32) -> anyhow::Result<()> {
    nt_call(ffi::NtSuspendProcess, "NtSuspendProcess", pid)
}

pub fn resume(pid: u32) -> anyhow::Result<()> {
    nt_call(ffi::NtResumeProcess, "NtResumeProcess", pid)
}

/// Terminates a process.
pub fn kill(pid: u32) -> anyhow::Result<()> {
    let h = open(pid, PROCESS_TERMINATE)?;
    // SAFETY: valid handle.
    unsafe { TerminateProcess(h.0, 0xF1)? };
    Ok(())
}

/// Reports whether pid exists and (if create_time != 0) is the same process.
pub fn alive(pid: u32, create_time_: i64) -> bool {
    let Ok(ct) = create_time(pid) else {
        return false;
    };
    if create_time_ != 0 && ct != create_time_ {
        return false;
    }
    let Ok(h) = open(pid, PROCESS_QUERY_LIMITED_INFORMATION) else {
        return false;
    };
    let mut code = 0u32;
    // SAFETY: valid handle.
    if unsafe { GetExitCodeProcess(h.0, &mut code) }.is_err() {
        return false;
    }
    code == 259 // STILL_ACTIVE
}

/// A case-preserving file name of a Windows path.
pub fn base_name(p: &str) -> String {
    if p.is_empty() {
        return String::new();
    }
    // Go's filepath.Base on Windows.
    let s = p.replace('/', "\\");
    let s = s.trim_end_matches('\\');
    // shortcut: only a drive letter counts as a volume name (not a UNC
    // \\server\share); upgrade if a bare share root ever reaches here.
    let b = s.as_bytes();
    let s = if b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        &s[2..]
    } else {
        s
    };
    let s = s.rsplit('\\').next().unwrap_or(s);
    if s.is_empty() {
        "\\".to_string()
    } else {
        s.to_string()
    }
}

/// Integrity levels (the RID of the token's mandatory label).
pub const INTEGRITY_LOW: u32 = 0x1000;
pub const INTEGRITY_MEDIUM: u32 = 0x2000;
pub const INTEGRITY_HIGH: u32 = 0x3000;
pub const INTEGRITY_SYSTEM: u32 = 0x4000;

/// A token information blob (u64s for alignment).
pub(crate) fn token_info(pid: u32, class: TOKEN_INFORMATION_CLASS) -> anyhow::Result<Vec<u64>> {
    let h = open(pid, PROCESS_QUERY_LIMITED_INFORMATION)?;
    let mut tok = HANDLE::default();
    // SAFETY: valid handles and buffers.
    unsafe {
        OpenProcessToken(h.0, TOKEN_QUERY, &mut tok)?;
        let tok = Owned(tok);
        let mut n = 0u32;
        let _ = GetTokenInformation(tok.0, class, None, 0, &mut n);
        if n == 0 {
            bail!("no token information");
        }
        let mut buf = vec![0u64; (n as usize).div_ceil(8)];
        GetTokenInformation(tok.0, class, Some(buf.as_mut_ptr().cast()), n, &mut n)?;
        Ok(buf)
    }
}

/// Returns the process token's integrity RID.
pub fn integrity_level(pid: u32) -> anyhow::Result<u32> {
    let buf = token_info(pid, TokenIntegrityLevel)?;
    // SAFETY: buf holds a TOKEN_MANDATORY_LABEL whose SID points inside it.
    unsafe {
        let label = &*(buf.as_ptr() as *const TOKEN_MANDATORY_LABEL);
        let sid = label.Label.Sid;
        let c = *GetSidSubAuthorityCount(sid);
        if c == 0 {
            bail!("bad integrity SID");
        }
        Ok(*GetSidSubAuthority(sid, c as u32 - 1))
    }
}

/// The folder a process runs in, where the system shows it ("" here: Windows
/// keeps it inside the process).
pub fn working_dir(_pid: u32) -> String {
    String::new()
}

/// Sentinel errors, matched with `downcast_ref` (Go's `errors.Is`).
macro_rules! sentinel {
    ($name:ident, $msg:literal) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub struct $name;
        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str($msg)
            }
        }
        impl std::error::Error for $name {}
    };
}
sentinel!(ErrGone, "the process has exited");
sentinel!(ErrUnsupported, "not available on this system");

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::process::{Child, Command};
    use std::time::Duration;

    /// Kills (the tree of) a child the test spawned when dropped.
    pub(crate) struct Spawned(pub(crate) Child);
    impl Spawned {
        pub(crate) fn pid(&self) -> u32 {
            self.0.id()
        }
    }
    impl Drop for Spawned {
        fn drop(&mut self) {
            let _ = kill_tree(self.0.id());
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    /// Starts a child with no console input or output (as Go's exec does).
    pub(crate) fn spawn(cmd: &mut Command) -> Spawned {
        use std::process::Stdio;
        Spawned(
            cmd.stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn"),
        )
    }

    /// A temporary folder (under %TEMP%) removed when dropped.
    pub(crate) struct TempDir(std::path::PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    pub(crate) fn temp_dir(tag: &str) -> (TempDir, String) {
        let d = std::env::temp_dir().join(format!("aba-procinfo-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let s = d.to_string_lossy().into_owned();
        (TempDir(d), s)
    }

    #[test]
    fn self_info() {
        let pid = std::process::id();
        let img = image_path(pid).unwrap();
        let exe = std::env::current_exe().unwrap();
        assert!(
            img.eq_ignore_ascii_case(&exe.to_string_lossy()),
            "ImagePath = {img:?}; want {exe:?}"
        );
        // Go looks for ".test" (its test binary's name); here, this binary's name.
        let cl = command_line(pid).unwrap().to_lowercase();
        let name = exe.file_stem().unwrap().to_string_lossy().to_lowercase();
        assert!(cl.contains(&name), "CommandLine = {cl:?}");
        let snap = snapshot().unwrap();
        assert!(!parent_chain(&snap, pid, 3).is_empty(), "no parent chain");
    }

    #[test]
    fn suspend_resume_kill_tree() {
        // parent cmd that spawns a long-running child
        let c = spawn(Command::new("cmd.exe").args(["/c", "ping -n 30 127.0.0.1 >nul"]));
        let pid = c.pid();
        std::thread::sleep(Duration::from_millis(500));

        let (frozen, err) = suspend_tree(pid);
        assert!(
            err.is_none() && frozen.len() >= 2,
            "SuspendTree = {frozen:?}, {err:?} (want parent + ping child)"
        );
        for &p in &frozen {
            resume(p).unwrap_or_else(|e| panic!("resume {p}: {e}"));
        }
        kill_tree(pid).unwrap();
        std::thread::sleep(Duration::from_millis(300));
        for &p in &frozen {
            assert!(!alive(p, 0), "pid {p} still alive after KillTree");
        }
    }

    #[test]
    fn connections_finds_listener() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let conns = connections(&[std::process::id()]).unwrap();
        let want = l.local_addr().unwrap().to_string();
        assert!(
            conns.iter().any(|c| c.local == want && c.state == "LISTEN"),
            "listener {want} not found in {conns:?}"
        );
    }

    #[test]
    fn integrity_level_of_self() {
        let lvl = integrity_level(std::process::id()).unwrap();
        assert!(
            (INTEGRITY_LOW..=INTEGRITY_SYSTEM + 0x100).contains(&lvl),
            "IntegrityLevel = 0x{lvl:x}"
        );
    }

    // Not in Go: the JSON contract and the pure helpers.
    #[test]
    fn json_and_helpers() {
        let p = Parent {
            pid: 7,
            ..Default::default()
        };
        assert_eq!(serde_json::to_string(&p).unwrap(), r#"{"pid":7}"#);
        let p = Parent {
            pid: 7,
            image: "a".into(),
            command_line: "b".into(),
            exited: true,
        };
        assert_eq!(
            serde_json::to_string(&p).unwrap(),
            r#"{"pid":7,"image":"a","commandLine":"b","exited":true}"#
        );
        let c = Conn {
            pid: 1,
            proto: "udp".into(),
            local: "1.2.3.4:5".into(),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_string(&c).unwrap(),
            r#"{"pid":1,"proto":"udp","local":"1.2.3.4:5"}"#
        );
        assert_eq!(hold_name(12, 0x1f), "12-1f");
        assert_eq!(hold_name(12, -1), "12-ffffffffffffffff");
        assert_eq!(base_name(r"C:\a\B.exe"), "B.exe");
        assert_eq!(base_name("C:/a/b/"), "b");
        assert_eq!(base_name("x.exe"), "x.exe");
        assert_eq!(base_name(""), "");
        assert_eq!(base_name(r"C:\"), "\\");

        let e = |pid, ppid, ct| {
            (
                pid,
                Entry {
                    pid,
                    ppid,
                    exe: String::new(),
                    create_time: ct,
                },
            )
        };
        // Odd PIDs: Windows never hands them out, so no real process is asked about.
        let snap: HashMap<u32, Entry> = [
            e(101, 1, 5),
            e(105, 101, 6),
            e(103, 101, 7),
            e(107, 105, 8),
            e(109, 101, 1),
        ]
        .into();
        // 109 is older than 101: a reused PID, not its child.
        assert_eq!(tree(&snap, 101), vec![101, 103, 105, 107]);
        let chain = parent_chain(&snap, 107, 5);
        assert_eq!(
            chain.iter().map(|p| p.pid).collect::<Vec<_>>(),
            vec![105, 101, 1]
        );
        assert!(chain[2].exited && !chain[0].exited);
    }
}
