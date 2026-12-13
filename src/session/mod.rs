//! Starts a process on the desktop of every logged-in user (Go: `internal/session`).
//! The service runs as the system, without a desktop of its own, so popups
//! must be launched into the users' sessions, as those users.
//!
//! On Windows the service runs as SYSTEM in session 0, which has no desktop, so
//! popups must be launched into the users' sessions with their own tokens.

mod helper;
mod windows_windows;

pub use helper::{Helper, active_sessions, start_as_user, start_on, start_system};
pub use windows_windows::visible_windows;

use std::ffi::c_void;
use std::io::Write;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};

use windows::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, HANDLE_FLAGS, SetHandleInformation};
use windows::Win32::Security::SECURITY_ATTRIBUTES;
use windows::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows::Win32::System::Pipes::CreatePipe;
use windows::Win32::System::RemoteDesktop::{
    WTS_SESSION_INFOW, WTSActive, WTSEnumerateSessionsW, WTSFreeMemory, WTSQueryUserToken,
};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW,
    DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT, InitializeProcThreadAttributeList,
    LPPROC_THREAD_ATTRIBUTE_LIST, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, STARTUPINFOW, UpdateProcThreadAttribute,
};
use windows::core::{PCWSTR, PWSTR};

/// Runs exe with args as each active user (not elevated).
/// It returns the number of sessions it launched into.
pub fn launch_in_active_sessions(exe: &str, args: &[&str]) -> (usize, Option<anyhow::Error>) {
    launch_with_input(exe, None, args)
}

/// `launch_in_active_sessions` with input on the program's standard input.
/// That's how the service hands an alert to the popup: the alert files
/// themselves are for administrators only, and a command line can be read by
/// anything running as the same user.
///
/// Like the Go `(int, error)`, the count is valid even when some session
/// failed; the error is the first failure.
pub fn launch_with_input(
    exe: &str,
    input: Option<&[u8]>,
    args: &[&str],
) -> (usize, Option<anyhow::Error>) {
    let ids = match sessions() {
        Ok(ids) => ids,
        Err(e) => return (0, Some(e.into())),
    };
    let mut n = 0;
    let mut first_err = None;
    for id in ids {
        match launch(id, exe, args, input) {
            Ok(()) => n += 1,
            Err(e) => {
                if first_err.is_none() {
                    first_err = Some(e.context(format!("session {id}")));
                }
            }
        }
    }
    (n, first_err)
}

/// The sessions someone is logged in to and using (not session 0).
fn sessions() -> windows::core::Result<Vec<u32>> {
    let mut info: *mut WTS_SESSION_INFOW = std::ptr::null_mut();
    let mut count = 0u32;
    // SAFETY: out pointers are valid; the array is freed below after copying.
    unsafe {
        WTSEnumerateSessionsW(None, 0, 1, &mut info, &mut count)?;
        let out = std::slice::from_raw_parts(info, count as usize)
            .iter()
            .filter(|s| s.State == WTSActive && s.SessionId != 0)
            .map(|s| s.SessionId)
            .collect();
        WTSFreeMemory(info as *mut c_void);
        Ok(out)
    }
}

fn launch(session_id: u32, exe: &str, args: &[&str], input: Option<&[u8]>) -> anyhow::Result<()> {
    let mut tok = HANDLE::default();
    // SAFETY: valid out pointer; the token is owned right after.
    unsafe { WTSQueryUserToken(session_id, &mut tok)? };
    let tok = owned(tok);
    let mut env: *mut c_void = std::ptr::null_mut();
    // SAFETY: valid out pointer and token; the block is destroyed below.
    unsafe { CreateEnvironmentBlock(&mut env, Some(raw(&tok)), false)? };
    let r = start(
        raw(&tok),
        Some(env),
        Some(r"winsta0\default"),
        exe,
        args,
        input,
    );
    // SAFETY: env came from CreateEnvironmentBlock.
    let _ = unsafe { DestroyEnvironmentBlock(env) };
    r
}

/// Runs exe with args under tok, with input (if not None) on its standard input.
fn start(
    tok: HANDLE,
    env: Option<*mut c_void>,
    desk: Option<&str>,
    exe: &str,
    args: &[&str],
    input: Option<&[u8]>,
) -> anyhow::Result<()> {
    let mut cmd = command_line(exe, args);
    let app = wide(exe);
    let mut desk = desk.map(wide);
    let mut flags = CREATE_NO_WINDOW;
    if env.is_some() {
        flags |= CREATE_UNICODE_ENVIRONMENT;
    }
    let env = env.map(|e| e as *const c_void);
    let desk_ptr = desk
        .as_mut()
        .map_or(PWSTR::null(), |d| PWSTR(d.as_mut_ptr()));
    let mut pi = PROCESS_INFORMATION::default();

    let Some(input) = input else {
        let si = STARTUPINFOW {
            cb: size_of::<STARTUPINFOW>() as u32,
            lpDesktop: desk_ptr,
            ..Default::default()
        };
        // SAFETY: every buffer outlives the call.
        unsafe {
            CreateProcessAsUserW(
                Some(tok),
                PCWSTR(app.as_ptr()),
                Some(PWSTR(cmd.as_mut_ptr())),
                None,
                None,
                false,
                flags,
                env,
                PCWSTR::null(),
                &si,
                &mut pi,
            )?
        };
        close_process_info(pi);
        return Ok(());
    };

    // A pipe whose read end, and nothing else of ours, the child inherits.
    let (rd, wr) = create_pipe(input.len() as u32 + 4096)?;
    not_inherited(&wr)?;
    let al = AttrList::new(vec![raw(&rd)])?;
    let six = STARTUPINFOEXW {
        StartupInfo: STARTUPINFOW {
            cb: size_of::<STARTUPINFOEXW>() as u32,
            lpDesktop: desk_ptr,
            dwFlags: STARTF_USESTDHANDLES,
            hStdInput: raw(&rd),
            ..Default::default()
        },
        lpAttributeList: al.list(),
    };
    // SAFETY: every buffer, the attribute list and its handle array outlive the call.
    unsafe {
        CreateProcessAsUserW(
            Some(tok),
            PCWSTR(app.as_ptr()),
            Some(PWSTR(cmd.as_mut_ptr())),
            None,
            None,
            true,
            flags | EXTENDED_STARTUPINFO_PRESENT,
            env,
            PCWSTR::null(),
            &six.StartupInfo,
            &mut pi,
        )?
    };
    close_process_info(pi);
    // The pipe holds the whole input, so this doesn't wait for the child.
    let mut wr = std::fs::File::from(wr);
    let input = input.to_vec();
    std::thread::spawn(move || {
        let _ = wr.write_all(&input);
    });
    Ok(())
}

// ---- shared Win32 plumbing (also used by helper.rs) ----

pub(crate) fn owned(h: HANDLE) -> OwnedHandle {
    // SAFETY: callers pass a freshly opened handle that nothing else owns.
    unsafe { OwnedHandle::from_raw_handle(h.0) }
}

pub(crate) fn raw(h: &OwnedHandle) -> HANDLE {
    HANDLE(h.as_raw_handle())
}

fn close_process_info(pi: PROCESS_INFORMATION) {
    drop(owned(pi.hThread));
    drop(owned(pi.hProcess));
}

/// An anonymous pipe whose ends are inheritable: (read, write).
pub(crate) fn create_pipe(size: u32) -> windows::core::Result<(OwnedHandle, OwnedHandle)> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        bInheritHandle: true.into(),
        ..Default::default()
    };
    let (mut r, mut w) = (HANDLE::default(), HANDLE::default());
    // SAFETY: valid out pointers; both handles are owned right after.
    unsafe { CreatePipe(&mut r, &mut w, Some(&sa), size)? };
    Ok((owned(r), owned(w)))
}

/// Ours: not inherited.
pub(crate) fn not_inherited(h: &OwnedHandle) -> windows::core::Result<()> {
    // SAFETY: valid handle.
    unsafe { SetHandleInformation(raw(h), HANDLE_FLAG_INHERIT.0, HANDLE_FLAGS(0)) }
}

/// A process/thread attribute list holding only PROC_THREAD_ATTRIBUTE_HANDLE_LIST:
/// the handles, and nothing else of ours, the child inherits.
pub(crate) struct AttrList {
    buf: Vec<usize>,
    _handles: Vec<HANDLE>, // the list points into this
}

impl AttrList {
    pub(crate) fn new(handles: Vec<HANDLE>) -> windows::core::Result<Self> {
        let mut size = 0usize;
        // SAFETY: size query; it fails with "insufficient buffer" by design.
        let _ = unsafe { InitializeProcThreadAttributeList(None, 1, None, &mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        let list = LPPROC_THREAD_ATTRIBUTE_LIST(buf.as_mut_ptr() as *mut c_void);
        // SAFETY: buf is at least `size` bytes and pointer-aligned.
        unsafe { InitializeProcThreadAttributeList(Some(list), 1, None, &mut size)? };
        let al = AttrList {
            buf,
            _handles: handles,
        };
        // SAFETY: the handle array lives as long as the list (both in `al`).
        unsafe {
            UpdateProcThreadAttribute(
                al.list(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                Some(al._handles.as_ptr() as *const c_void),
                al._handles.len() * size_of::<HANDLE>(),
                None,
                None,
            )?
        };
        Ok(al)
    }

    pub(crate) fn list(&self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        LPPROC_THREAD_ATTRIBUTE_LIST(self.buf.as_ptr() as *mut c_void)
    }
}

impl Drop for AttrList {
    fn drop(&mut self) {
        // SAFETY: initialized in new.
        unsafe { DeleteProcThreadAttributeList(self.list()) };
    }
}

pub(crate) fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// The command line Go builds with `syscall.EscapeArg`, NUL-terminated.
pub(crate) fn command_line(exe: &str, args: &[&str]) -> Vec<u16> {
    let parts: Vec<String> = std::iter::once(exe)
        .chain(args.iter().copied())
        .map(escape_arg)
        .collect();
    wide(&parts.join(" "))
}

/// Go's `syscall.EscapeArg`: quotes s for the Windows command-line parser
/// (CommandLineToArgvW rules).
pub(crate) fn escape_arg(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".into();
    }
    let needs_backslash = s.contains(['"', '\\']);
    let has_space = s.contains([' ', '\t']);
    if !needs_backslash && !has_space {
        return s.into();
    }
    if !needs_backslash {
        return format!("\"{s}\"");
    }
    let mut b = String::with_capacity(s.len() + 2);
    if has_space {
        b.push('"');
    }
    let mut slashes = 0;
    for c in s.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                b.extend(std::iter::repeat_n('\\', slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        b.push(c);
    }
    if has_space {
        b.extend(std::iter::repeat_n('\\', slashes));
        b.push('"');
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use windows::Win32::Security::{
        DuplicateTokenEx, SecurityImpersonation, TOKEN_ACCESS_MASK, TOKEN_ASSIGN_PRIMARY,
        TOKEN_DUPLICATE, TOKEN_QUERY, TokenPrimary,
    };
    use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    const CHILD_ENV: &str = "ABA_SESSION_TEST_CHILD";

    /// Go's TestMain: the test binary doubles as the launched program. When the
    /// marker is set (to the output path) it copies its standard input there.
    /// Otherwise it's an ordinary, empty test.
    #[test]
    fn stdin_child() {
        let Ok(out) = std::env::var(CHILD_ENV) else {
            return;
        };
        let mut b = Vec::new();
        if let Err(e) = std::io::Read::read_to_end(&mut std::io::stdin(), &mut b) {
            b = format!("read error: {e}").into_bytes();
        }
        let tmp = format!("{out}.tmp");
        let _ = std::fs::write(&tmp, &b);
        let _ = std::fs::rename(&tmp, &out);
        std::process::exit(0);
    }

    /// This process's environment plus the child marker, as a UTF-16 block.
    fn child_env(out: &str) -> Vec<u16> {
        let mut block = Vec::new();
        for (k, v) in std::env::vars().filter(|(k, _)| k != CHILD_ENV) {
            block.extend(format!("{k}={v}").encode_utf16().chain([0]));
        }
        block.extend(format!("{CHILD_ENV}={out}").encode_utf16().chain([0, 0]));
        block
    }

    // The service hands each alert to the popup program on its standard input.
    // If that plumbing broke there would be no popups at all, so it's tested with
    // this process's own token (the real thing needs the service's rights to get
    // a user's token, but the pipe and the launch are the same).
    #[test]
    fn input_reaches_the_launched_program() {
        let mut tok = HANDLE::default();
        // SAFETY: valid out pointer.
        unsafe {
            OpenProcessToken(
                GetCurrentProcess(),
                TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
                &mut tok,
            )
            .unwrap()
        };
        let tok = owned(tok);
        let mut dup = HANDLE::default();
        // SAFETY: valid token and out pointer.
        unsafe {
            DuplicateTokenEx(
                raw(&tok),
                TOKEN_ACCESS_MASK(0x0200_0000), // MAXIMUM_ALLOWED
                None,
                SecurityImpersonation,
                TokenPrimary,
                &mut dup,
            )
            .unwrap()
        };
        let dup = owned(dup);
        let exe = std::env::current_exe().unwrap();
        let exe = exe.to_str().unwrap();

        let large = b"0123456789abcdef".repeat(40_000); // 640 KB: more than a pipe buffers by default
        let cases: [(&str, &[u8]); 3] = [
            (
                "an alert",
                br#"{"alert":{"id":"20260101-000000-abcd","title":"Possible stealer: crack.exe read your bait"}}"#,
            ),
            ("a large alert", &large),
            ("an empty input", b""),
        ];
        for (i, (name, input)) in cases.into_iter().enumerate() {
            let dir = std::env::temp_dir().join(format!("aba-session-{}-{i}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            let out = dir.join("got.txt");
            let out_s = out.to_str().unwrap();
            let mut env = child_env(out_s);
            let args = ["session::tests::stdin_child", "--exact", "--test-threads=1"];
            if let Err(e) = start(
                raw(&dup),
                Some(env.as_mut_ptr() as *mut c_void),
                None,
                exe,
                &args,
                Some(input),
            ) {
                eprintln!("can't start a program with a copy of this token here: {e}");
                let _ = std::fs::remove_dir_all(&dir);
                return;
            }
            let mut got = Err(std::io::Error::other("never read"));
            for _ in 0..100 {
                got = std::fs::read(&out);
                if got.is_ok() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(100));
            }
            let _ = std::fs::remove_dir_all(&dir);
            let got = got.unwrap_or_else(|e| {
                panic!("{name}: the launched program never got its input (it would hang waiting for it): {e}")
            });
            assert!(
                got == input,
                "{name}: launched program received {} bytes, want {}",
                got.len(),
                input.len()
            );
        }
    }

    #[test]
    fn escape_arg_matches_go() {
        for (s, want) in [
            ("", r#""""#),
            ("abc", "abc"),
            ("a b", r#""a b""#),
            (r"C:\x\y.exe", r"C:\x\y.exe"),
            (r"C:\Program Files\a\", r#""C:\Program Files\a\\""#),
            (r#"a"b"#, r#"a\"b"#),
            (r#"a\"b c"#, r#""a\\\"b c""#),
            (r#"a "b""#, r#""a \"b\"""#),
            (r#"a"b\"#, r#"a\"b\"#),
        ] {
            assert_eq!(escape_arg(s), want, "{s}");
        }
    }
}
