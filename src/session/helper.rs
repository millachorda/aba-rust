//! Helpers: programs the service runs in someone's session, talking to them
//! through pipes (Go: `helper_windows.go`).

use std::ffi::c_void;
use std::fs::File;
use std::os::windows::io::OwnedHandle;

use windows::Win32::Foundation::{HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::Security::{
    DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TOKEN_ACCESS_MASK,
    TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary, TokenSessionId,
};
use windows::Win32::System::RemoteDesktop::{ProcessIdToSessionId, WTSQueryUserToken};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessAsUserW, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::core::{PCWSTR, PWSTR};

use super::{AttrList, command_line, create_pipe, not_inherited, owned, raw, wide};
use crate::winsec;

const MAXIMUM_ALLOWED: TOKEN_ACCESS_MASK = TOKEN_ACCESS_MASK(0x0200_0000);

/// Lists the sessions someone is logged in to and using (not session 0,
/// where services run).
pub fn active_sessions() -> anyhow::Result<Vec<u32>> {
    Ok(super::sessions()?)
}

/// A program the service runs in someone's session as itself (SYSTEM),
/// talking to it through pipes.
#[derive(Debug)]
pub struct Helper {
    pub session: u32,
    pub pid: u32,
    /// The helper's standard input. `None` once closed (Go: `In.Close()`):
    /// take it and drop it to tell the helper there's no more input.
    pub r#in: Option<File>,
    /// Its standard output (and errors).
    pub out: File,
    process: OwnedHandle,
}

/// Runs exe with args in session id, on that session's desktop, with no
/// window, as SYSTEM: this service's own account, so that nothing the person
/// (or anything running as them) starts can stop it, look inside it or put
/// words in its mouth. Only for helpers that need the session itself (its
/// clipboard, say) and must be beyond reach of the programs they watch.
pub fn start_system(id: u32, exe: &str, args: &[&str]) -> anyhow::Result<Helper> {
    let mut slf = HANDLE::default();
    // SAFETY: valid out pointer; owned right after.
    unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &mut slf)? };
    let slf = owned(slf);
    let mut tok = HANDLE::default();
    // SAFETY: valid token and out pointer.
    unsafe {
        DuplicateTokenEx(
            raw(&slf),
            MAXIMUM_ALLOWED,
            None,
            SecurityImpersonation,
            TokenPrimary,
            &mut tok,
        )?
    };
    let tok = owned(tok);
    // Moving a token to another session takes SeTcbPrivilege, which SYSTEM has.
    let _ = winsec::enable_privilege("SeTcbPrivilege");
    // SAFETY: id is a u32, the size TokenSessionId takes.
    unsafe {
        SetTokenInformation(
            raw(&tok),
            TokenSessionId,
            &id as *const u32 as *const c_void,
            4,
        )?
    };
    start_helper(Some(raw(&tok)), id, r"winsta0\default", exe, args)
}

/// Runs exe with args as the person logged on to this process's session
/// (with their everyday token, as their own programs run), on its desktop,
/// with no window. For a SYSTEM helper (see `start_system`) that needs
/// something done as the person: what it starts is within their reach, so
/// it's only ever given work whose result can't hurt if it's tampered with.
pub fn start_as_user(exe: &str, args: &[&str]) -> anyhow::Result<Helper> {
    let id = this_session()?;
    let _ = winsec::enable_privilege("SeTcbPrivilege"); // WTSQueryUserToken takes SeTcbPrivilege
    let mut tok = HANDLE::default();
    // SAFETY: valid out pointer; owned right after.
    unsafe { WTSQueryUserToken(id, &mut tok)? };
    let tok = owned(tok);
    start_helper(Some(raw(&tok)), id, r"winsta0\default", exe, args)
}

/// Runs exe with args as this process, on desktop (station\desktop), with
/// pipes for its input and output, like the helpers above. For tests.
pub fn start_on(desktop: &str, exe: &str, args: &[&str]) -> anyhow::Result<Helper> {
    let id = this_session().unwrap_or(0);
    start_helper(None, id, desktop, exe, args)
}

fn this_session() -> windows::core::Result<u32> {
    let mut id = 0u32;
    // SAFETY: valid out pointer.
    unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut id)? };
    Ok(id)
}

/// Runs exe as tok (None: as this process), in session id, on desktop, with
/// pipes for its input and output.
fn start_helper(
    tok: Option<HANDLE>,
    id: u32,
    desktop: &str,
    exe: &str,
    args: &[&str],
) -> anyhow::Result<Helper> {
    let (in_r, in_w) = create_pipe(0)?;
    let (out_r, out_w) = create_pipe(0)?;
    not_inherited(&in_w)?;
    not_inherited(&out_r)?;
    let al = AttrList::new(vec![raw(&in_r), raw(&out_w)])?;
    let mut desk = wide(desktop);
    let six = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            lpDesktop: PWSTR(desk.as_mut_ptr()),
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: raw(&in_r),
            hStdOutput: raw(&out_w),
            hStdError: raw(&out_w),
            ..Default::default()
        },
        lpAttributeList: al.list(),
    };
    let mut cl = command_line(exe, args);
    let app = wide(exe);
    let mut pi = PROCESS_INFORMATION::default();
    let flags = CREATE_NO_WINDOW | EXTENDED_STARTUPINFO_PRESENT;
    // SAFETY: every buffer, the attribute list and its handle array outlive the call.
    unsafe {
        match tok {
            None => CreateProcessW(
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cl.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                None,
                PCWSTR::null(),
                &six.StartupInfo,
                &mut pi,
            )?,
            Some(tok) => CreateProcessAsUserW(
                Some(tok),
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cl.as_mut_ptr())),
                None,
                None,
                true,
                flags,
                None,
                PCWSTR::null(),
                &six.StartupInfo,
                &mut pi,
            )?,
        }
    };
    drop(owned(pi.hThread));
    // in_r and out_w (the child's ends) close when dropped here.
    Ok(Helper {
        session: id,
        pid: pi.dwProcessId,
        process: owned(pi.hProcess),
        r#in: Some(File::from(in_w)),
        out: File::from(out_r),
    })
}

impl Helper {
    /// The helper's process handle, to wait on. It's the Helper's: don't close it.
    pub fn process(&self) -> HANDLE {
        raw(&self.process)
    }

    /// Reports whether the helper has ended.
    pub fn exited(&self) -> bool {
        // SAFETY: valid handle.
        unsafe { WaitForSingleObject(self.process(), 0) != WAIT_TIMEOUT }
    }

    /// Asks the helper to end, by closing its input, and kills it if it
    /// hasn't within a few seconds.
    pub fn stop(mut self) {
        drop(self.r#in.take());
        // SAFETY: valid handle; the rest close when self drops.
        unsafe {
            if WaitForSingleObject(self.process(), 5000) != WAIT_OBJECT_0 {
                let _ = TerminateProcess(self.process(), 1);
            }
        }
    }
}
