//! The fake stealer for `aba test` runs from your Temp folder, where real ones
//! do. But `aba test` runs as administrator, and Temp is yours to write to: a
//! program running as you could swap that file between ABA writing it and
//! starting it, and have its own code started with admin rights.
//!
//! So the file gets a name nobody can guess, is created fresh, is checked
//! after it's written, and is kept open in a way that forbids changing,
//! renaming or deleting it until it's running. And it's started the way a real
//! stealer runs: without admin rights. Even a swapped file would gain nothing.
//! (Go: `testreader_windows.go`.)

use std::ffi::c_void;
use std::fs::{File, OpenOptions};
use std::io::{Read, Write};
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::OwnedHandle;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use windows::Win32::Foundation::{
    ERROR_SUCCESS, GENERIC_ALL, HANDLE, HLOCAL, LocalFree, WAIT_EVENT,
};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, EXPLICIT_ACCESS_W, GRANT_ACCESS, SetEntriesInAclW, TRUSTEE_IS_SID,
    TRUSTEE_W,
};
use windows::Win32::Security::{
    ACL, CreateRestrictedToken, CreateWellKnownSid, DuplicateTokenEx, GetLengthSid,
    GetTokenInformation, LUA_TOKEN, PSID, SID_AND_ATTRIBUTES, SecurityImpersonation,
    SetTokenInformation, TOKEN_ACCESS_MASK, TOKEN_ADJUST_DEFAULT, TOKEN_ADJUST_SESSIONID,
    TOKEN_ASSIGN_PRIMARY, TOKEN_DEFAULT_DACL, TOKEN_DUPLICATE, TOKEN_MANDATORY_LABEL,
    TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenDefaultDacl, TokenIntegrityLevel, TokenOwner,
    TokenPrimary, TokenUser, WinLocalSystemSid,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_PROCESS_LOGON_FLAGS, CreateProcessAsUserW, CreateProcessW,
    CreateProcessWithTokenW, GetCurrentProcess, OpenProcess, OpenProcessToken,
    PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION, STARTUPINFOW, TerminateProcess,
    WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::{GetShellWindow, GetWindowThreadProcessId};
use windows::core::{PCWSTR, PWSTR, w};

use crate::session::{command_line, owned, raw, wide};
use crate::{clipbait, paths, procinfo, winsec};

/// SE_GROUP_INTEGRITY (Win32_System_SystemServices, a feature not enabled).
const SE_GROUP_INTEGRITY: u32 = 0x20;
/// FILE_SHARE_READ.
const FILE_SHARE_READ: u32 = 1;

/// The running fake stealer (Go: `testReader`).
pub(super) struct TestReader {
    pub(super) path: String,
    pub(super) pid: u32,
    /// How it was started (Go: `As`).
    pub(super) r#as: String,
    proc_: Option<OwnedHandle>,
    /// Keeps the file from being touched while it runs.
    lock: Option<File>,
}

/// Writes a copy of this program (self_) into Temp and starts it as
/// `test-reader <target>`.
pub(super) fn start_test_reader(self_: &[u8], target: &str) -> anyhow::Result<TestReader> {
    start_test_copy(self_, &["test-reader", target])
}

/// Writes a copy of this program (self_) into Temp and starts it with args:
/// a harmless stand-in for malware, for the safe tests.
pub(super) fn start_test_copy(self_: &[u8], args: &[&str]) -> anyhow::Result<TestReader> {
    let mut name = [0u8; 8];
    clipbait::rand_bytes(&mut name);
    let hex: String = name.iter().map(|b| format!("{b:02x}")).collect();
    let tmp = std::env::temp_dir().to_string_lossy().into_owned();
    let path = paths::join(&[&tmp, &format!("aba-test-{hex}.exe")]);
    // CREATE_NEW: fails if anything is already there.
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .open(&path)
        .with_context(|| format!("create {path}"))?;
    if let Err(e) = f.write_all(self_) {
        drop(f);
        let _ = std::fs::remove_file(&path);
        return Err(e.into());
    }
    drop(f);

    // Reopen for reading, sharing only reads: from here until this handle is
    // closed the file can't be written, renamed or deleted. Then make sure it
    // still is what was written (it was closed for a moment in between).
    let lock = match OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .open(&path)
    {
        Ok(l) => l,
        Err(e) => {
            let _ = std::fs::remove_file(&path);
            return Err(anyhow!(e).context(format!("reopen {path}")));
        }
    };
    let mut got = Vec::with_capacity(self_.len());
    let read = (&lock).take(self_.len() as u64 + 1).read_to_end(&mut got);
    let mut r = TestReader {
        path,
        pid: 0,
        r#as: String::new(),
        proc_: None,
        lock: Some(lock),
    };
    if read.is_err() || got != self_ {
        r.close();
        bail!(
            "{} was changed by another program before it could be started: not running it",
            r.path
        );
    }

    let cmdline = command_line(&r.path, args);
    // Without admin rights, the way a real stealer runs: with the desktop's
    // own token where there is a desktop, else with this one's filtered down.
    // If neither works (unusual token setup), as we are: the file is locked
    // and verified, so that's still safe.
    type How = fn(&mut TestReader, &[u16]) -> anyhow::Result<()>;
    let hows: [How; 3] = [
        TestReader::start_as_desktop,
        TestReader::start_filtered,
        TestReader::start_as_is,
    ];
    let mut errs = Vec::new();
    for how in hows {
        match how(&mut r, &cmdline) {
            Ok(()) => return Ok(r),
            Err(e) => errs.push(format!("{e:#}")),
        }
    }
    r.close();
    bail!("start the fake stealer: {}", errs.join("; "))
}

/// A token handle we own.
struct Token(OwnedHandle);

impl Token {
    fn h(&self) -> HANDLE {
        raw(&self.0)
    }
}

fn token(h: HANDLE) -> Token {
    Token(owned(h))
}

/// Memory Windows allocated with LocalAlloc (a SID or an ACL), freed on drop.
struct Local(*mut c_void);

impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: allocated by Windows with LocalAlloc.
        unsafe { LocalFree(Some(HLOCAL(self.0))) };
    }
}

fn set_info<T>(
    tok: &Token,
    class: windows::Win32::Security::TOKEN_INFORMATION_CLASS,
    v: &T,
    len: u32,
) -> windows::core::Result<()> {
    // SAFETY: v is a valid structure of class's type for len bytes.
    unsafe { SetTokenInformation(tok.h(), class, v as *const T as *const c_void, len) }
}

/// Makes the token's user the owner of what a process running with it
/// creates, and gives that user access to it. A token with the
/// administrators group filtered out still names that group as default owner,
/// which it may no longer be: every object the process then creates (its own
/// threads included) is refused, and the program dies before it does anything.
fn owned_by_user(tok: &Token) -> anyhow::Result<()> {
    let mut n = 0u32;
    // SAFETY: size query; the error is expected.
    let _ = unsafe { GetTokenInformation(tok.h(), TokenUser, None, 0, &mut n) };
    let mut buf = vec![0u64; (n as usize).div_ceil(8)];
    // SAFETY: buf holds n bytes, 8-aligned.
    unsafe {
        GetTokenInformation(
            tok.h(),
            TokenUser,
            Some(buf.as_mut_ptr() as *mut c_void),
            n,
            &mut n,
        )?
    };
    // SAFETY: buf holds a TOKEN_USER whose SID points inside it.
    let user = unsafe { (*(buf.as_ptr() as *const TOKEN_USER)).User.Sid };
    let owner = TOKEN_OWNER { Owner: user };
    set_info(tok, TokenOwner, &owner, size_of::<TOKEN_OWNER>() as u32)
        .context("token owner")?;

    let mut system = [0u64; 9]; // SECURITY_MAX_SID_SIZE (68 bytes), 8-aligned
    let mut size = size_of_val(&system) as u32;
    // SAFETY: system holds size bytes.
    unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            None,
            Some(PSID(system.as_mut_ptr() as *mut c_void)),
            &mut size,
        )?
    };
    let entry = |sid: PSID| EXPLICIT_ACCESS_W {
        grfAccessPermissions: GENERIC_ALL.0,
        grfAccessMode: GRANT_ACCESS,
        Trustee: TRUSTEE_W {
            TrusteeForm: TRUSTEE_IS_SID,
            ptstrName: PWSTR(sid.0 as *mut u16),
            ..Default::default()
        },
        ..Default::default()
    };
    let entries = [
        entry(user),
        entry(PSID(system.as_mut_ptr() as *mut c_void)),
    ];
    let mut acl: *mut ACL = std::ptr::null_mut();
    // SAFETY: entries and the SIDs they point to live through the call.
    let r = unsafe { SetEntriesInAclW(Some(&entries), None, &mut acl) };
    if r != ERROR_SUCCESS {
        return Err(windows::core::Error::from(r).into());
    }
    let _acl = Local(acl as *mut c_void);
    let dacl = TOKEN_DEFAULT_DACL { DefaultDacl: acl };
    set_info(
        tok,
        TokenDefaultDacl,
        &dacl,
        size_of::<TOKEN_DEFAULT_DACL>() as u32,
    )
    .context("token default permissions")?;
    Ok(())
}

/// A copy of this process's token the way Windows makes one for a
/// non-elevated program of an administrator: the Administrators group only
/// counts for "deny", privileges are gone, integrity is medium.
fn unelevated() -> anyhow::Result<Token> {
    let mut h = HANDLE::default();
    // SAFETY: valid out pointer; owned right after.
    unsafe {
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ASSIGN_PRIMARY,
            &mut h,
        )?
    };
    let tok = token(h);
    let mut lua = HANDLE::default();
    // SAFETY: valid token and out pointer.
    unsafe { CreateRestrictedToken(tok.h(), LUA_TOKEN, None, None, None, &mut lua) }
        .context("restricted token")?;
    let lua = token(lua);
    owned_by_user(&lua)?;
    let mut medium = PSID::default();
    // SAFETY: valid string and out pointer; freed by Local.
    unsafe { ConvertStringSidToSidW(w!("S-1-16-8192"), &mut medium)? }; // Mandatory Label\Medium
    let _medium = Local(medium.0);
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES {
            Sid: medium,
            Attributes: SE_GROUP_INTEGRITY,
        },
    };
    // SAFETY: medium is a valid SID.
    let len = size_of::<TOKEN_MANDATORY_LABEL>() as u32 + unsafe { GetLengthSid(medium) };
    set_info(&lua, TokenIntegrityLevel, &label, len)?;
    Ok(lua)
}

/// A copy of the token the desktop (Explorer) runs with: what a program you
/// double-click gets. Only when this process is elevated: the point is to
/// shed admin rights, and using another process's token takes them.
fn desktop_token() -> anyhow::Result<Token> {
    if !winsec::is_elevated() {
        bail!("not elevated: nothing to shed");
    }
    // SAFETY: plain Win32 call.
    let hwnd = unsafe { GetShellWindow() };
    if hwnd.0.is_null() {
        bail!("no desktop in this session");
    }
    let mut pid = 0u32;
    // SAFETY: valid window and out pointer.
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };
    // With UAC switched off (or signed in as the built-in Administrator) the
    // desktop itself runs with admin rights: its token sheds nothing.
    match procinfo::integrity_level(pid) {
        Ok(lvl) if lvl < procinfo::INTEGRITY_HIGH => {}
        _ => bail!("the desktop runs with admin rights itself"),
    }
    // SAFETY: plain Win32 call; owned right after.
    let ph = owned(unsafe { OpenProcess(PROCESS_QUERY_INFORMATION, false, pid)? });
    let mut h = HANDLE::default();
    // SAFETY: valid process handle and out pointer.
    unsafe { OpenProcessToken(raw(&ph), TOKEN_DUPLICATE, &mut h)? };
    let tok = token(h);
    let access: TOKEN_ACCESS_MASK = TOKEN_QUERY
        | TOKEN_ASSIGN_PRIMARY
        | TOKEN_DUPLICATE
        | TOKEN_ADJUST_DEFAULT
        | TOKEN_ADJUST_SESSIONID;
    let mut dup = HANDLE::default();
    // SAFETY: valid token and out pointer.
    unsafe {
        DuplicateTokenEx(
            tok.h(),
            access,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut dup,
        )?
    };
    Ok(token(dup))
}

fn startup_info() -> STARTUPINFOW {
    STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    }
}

impl TestReader {
    fn started(&mut self, pi: PROCESS_INFORMATION, how: &str) -> anyhow::Result<()> {
        drop(owned(pi.hThread));
        self.proc_ = Some(owned(pi.hProcess));
        self.pid = pi.dwProcessId;
        self.r#as = how.to_string();
        Ok(())
    }

    fn start_as_desktop(&mut self, cmdline: &[u16]) -> anyhow::Result<()> {
        let tok = desktop_token()?;
        let app = wide(&self.path);
        let mut cmd = cmdline.to_vec();
        let si = startup_info();
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: all buffers live through the call.
        unsafe {
            CreateProcessWithTokenW(
                tok.h(),
                CREATE_PROCESS_LOGON_FLAGS(0),
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .map_err(|e| anyhow!("with the desktop's token: {e}"))?;
        self.started(pi, "with the desktop's token")
    }

    fn start_filtered(&mut self, cmdline: &[u16]) -> anyhow::Result<()> {
        let tok = unelevated()?;
        let app = wide(&self.path);
        let mut cmd = cmdline.to_vec();
        let si = startup_info();
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: all buffers live through the call.
        unsafe {
            CreateProcessAsUserW(
                Some(tok.h()),
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )
        }
        .map_err(|e| anyhow!("with admin rights filtered out: {e}"))?;
        self.started(pi, "with admin rights filtered out")
    }

    fn start_as_is(&mut self, cmdline: &[u16]) -> anyhow::Result<()> {
        let app = wide(&self.path);
        let mut cmd = cmdline.to_vec();
        let si = startup_info();
        let mut pi = PROCESS_INFORMATION::default();
        // SAFETY: all buffers live through the call.
        unsafe {
            CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                false,
                CREATE_NO_WINDOW,
                None,
                PCWSTR::null(),
                &si,
                &mut pi,
            )?
        };
        self.started(pi, "as started")
    }

    /// Ends the fake stealer (if it's still there) and deletes its file.
    pub(super) fn close(&mut self) {
        if let Some(p) = self.proc_.take() {
            // SAFETY: valid process handle, closed when p drops.
            unsafe {
                let _ = TerminateProcess(raw(&p), 0);
                let _: WAIT_EVENT = WaitForSingleObject(raw(&p), 5000);
            }
        }
        self.lock = None;
        let _ = std::fs::remove_file(&self.path);
    }

    /// `close`, then keeps trying to delete the file for up to 5 seconds: it
    /// can linger for a moment after the process ends. (The Go callers'
    /// deferred cleanup, shared.)
    pub(super) fn close_and_remove(&mut self) {
        self.close();
        for _ in 0..20 {
            if std::fs::metadata(&self.path).is_err() || std::fs::remove_file(&self.path).is_ok() {
                return;
            }
            std::thread::sleep(Duration::from_millis(250));
        }
    }
}

impl Drop for TestReader {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
#[path = "testreader_windows_test.rs"]
mod tests;
