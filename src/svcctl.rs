//! Manages ABA's background service (Go: `internal/svcctl`): registering it with the
//! service control manager so it starts at boot, starting and stopping it, and
//! telling the running one something.

use std::fmt;
use std::thread::sleep;
use std::time::{Duration, Instant};

use anyhow::{Context, bail};
use windows::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_SERVICE_DOES_NOT_EXIST, HLOCAL, LocalFree, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW,
    GetNamedSecurityInfoW, SDDL_REVISION_1, SE_SERVICE, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, OBJECT_SECURITY_INFORMATION,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
};
use windows::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, CloseServiceHandle, ControlService,
    CreateServiceW, DeleteService, ENUM_SERVICE_TYPE, OpenSCManagerW, OpenServiceW,
    QueryServiceConfig2W, QueryServiceStatus, SC_ACTION, SC_ACTION_RESTART, SC_HANDLE,
    SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT, SERVICE_ALL_ACCESS, SERVICE_AUTO_START,
    SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS,
    SERVICE_CONTROL_PARAMCHANGE, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW, SERVICE_ERROR,
    SERVICE_ERROR_IGNORE, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS,
    SERVICE_STATUS_CURRENT_STATE, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_WIN32_OWN_PROCESS,
    StartServiceW,
};
use windows::core::{HSTRING, PCWSTR, PWSTR};

use crate::{paths, winsec};

/// A human-readable service state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    NotInstalled,
    Running,
    Stopped,
    Starting,
    Stopping,
    Unknown,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            State::NotInstalled => "not installed",
            State::Running => "running",
            State::Stopped => "stopped",
            State::Starting => "starting",
            State::Stopping => "stopping",
            State::Unknown => "unknown",
        }
    }
}

impl fmt::Display for State {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Something the CLI tells the running service (see [`send`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Signal {
    /// The configuration changed. Re-read it, then check the baits.
    Reload,
    /// Run the health check now instead of at the next interval.
    CheckNow,
    /// Frozen processes were taken off the record (resumed or killed through
    /// the CLI), so let go of the holds on them.
    Released,
}

/// How each Signal travels to the service: as a service control code. (Custom
/// codes are 128-255.)
pub const CONTROL_CHECK_NOW: u32 = 128;
pub const CONTROL_RELEASED: u32 = 129;

/// An SCM handle, closed on drop.
struct Handle(SC_HANDLE);
impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: we own the handle.
        let _ = unsafe { CloseServiceHandle(self.0) };
    }
}

fn open_scm(access: u32) -> windows::core::Result<Handle> {
    // SAFETY: plain Win32 call.
    unsafe { OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), access).map(Handle) }
}

fn open_service(m: &Handle, name: &str, access: u32) -> windows::core::Result<Handle> {
    // SAFETY: plain Win32 call.
    unsafe { OpenServiceW(m.0, &HSTRING::from(name), access).map(Handle) }
}

fn is_win32(e: &anyhow::Error, code: WIN32_ERROR) -> bool {
    e.downcast_ref::<windows::core::Error>()
        .is_some_and(|w| w.code() == code.to_hresult())
}

/// Works without admin rights.
pub fn status() -> anyhow::Result<State> {
    let m = open_scm(SC_MANAGER_CONNECT)?;
    let s = match open_service(&m, paths::SERVICE_NAME, SERVICE_QUERY_STATUS) {
        Ok(s) => s,
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
            return Ok(State::NotInstalled);
        }
        Err(e) => return Err(e.into()),
    };
    Ok(state_of(query(&s)?))
}

fn query(s: &Handle) -> windows::core::Result<SERVICE_STATUS_CURRENT_STATE> {
    let mut st = SERVICE_STATUS::default();
    // SAFETY: st is a valid SERVICE_STATUS.
    unsafe { QueryServiceStatus(s.0, &mut st)? };
    Ok(st.dwCurrentState)
}

fn state_of(s: SERVICE_STATUS_CURRENT_STATE) -> State {
    match s {
        SERVICE_RUNNING => State::Running,
        SERVICE_STOPPED => State::Stopped,
        SERVICE_START_PENDING => State::Starting,
        SERVICE_STOP_PENDING => State::Stopping,
        _ => State::Unknown,
    }
}

/// Go's `syscall.EscapeArg`: quotes `s` for a Windows command line only if needed.
fn escape_arg(s: &str) -> String {
    if s.is_empty() {
        return "\"\"".into();
    }
    let has_space = s.contains([' ', '\t']);
    if !s.contains(['"', '\\']) {
        return if has_space {
            format!("\"{s}\"")
        } else {
            s.into()
        };
    }
    let mut out = String::from(if has_space { "\"" } else { "" });
    let mut slashes = 0;
    for c in s.chars() {
        match c {
            '\\' => slashes += 1,
            '"' => {
                out.push_str(&"\\".repeat(slashes + 1));
                slashes = 0;
            }
            _ => slashes = 0,
        }
        out.push(c);
    }
    if has_space {
        out.push_str(&"\\".repeat(slashes));
        out.push('"');
    }
    out
}

/// Registers the service to run `exe` at boot, as LocalSystem, restarting
/// automatically if it ever dies.
pub fn install_or_update(exe: &str) -> anyhow::Result<()> {
    let m = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let s = match open_service(&m, paths::SERVICE_NAME, SERVICE_ALL_ACCESS) {
        Ok(s) => {
            let bin = format!("\"{exe}\" service run");
            // SAFETY: plain Win32 call with valid strings.
            unsafe {
                ChangeServiceConfigW(
                    s.0,
                    ENUM_SERVICE_TYPE(SERVICE_NO_CHANGE),
                    SERVICE_AUTO_START,
                    SERVICE_ERROR(SERVICE_NO_CHANGE),
                    &HSTRING::from(bin),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                    &HSTRING::from(paths::SERVICE_DISPLAY_NAME),
                )?
            };
            set_description(&s, paths::SERVICE_DESCRIPTION)?;
            s
        }
        Err(_) => {
            let bin = [exe, "service", "run"].map(escape_arg).join(" ");
            // SAFETY: plain Win32 call with valid strings; empty account is LocalSystem.
            let h = unsafe {
                CreateServiceW(
                    m.0,
                    &HSTRING::from(paths::SERVICE_NAME),
                    &HSTRING::from(paths::SERVICE_DISPLAY_NAME),
                    SERVICE_ALL_ACCESS,
                    SERVICE_WIN32_OWN_PROCESS,
                    SERVICE_AUTO_START,
                    SERVICE_ERROR_IGNORE,
                    &HSTRING::from(bin),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )?
            };
            let s = Handle(h);
            if let Err(e) = set_description(&s, paths::SERVICE_DESCRIPTION) {
                // As Go's mgr.CreateService: don't leave a half-configured service behind.
                // SAFETY: plain Win32 call.
                let _ = unsafe { DeleteService(s.0) };
                return Err(e.into());
            }
            s
        }
    };
    set_recovery_actions(&s, &[2, 5, 30], 3600)?;
    harden()?;
    Ok(())
}

/// Restart after each delay (seconds); the failure count resets after `reset` seconds.
fn set_recovery_actions(s: &Handle, delays: &[u32], reset: u32) -> windows::core::Result<()> {
    let mut actions: Vec<SC_ACTION> = delays
        .iter()
        .map(|d| SC_ACTION {
            Type: SC_ACTION_RESTART,
            Delay: d * 1000,
        })
        .collect();
    let info = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: reset,
        cActions: actions.len() as u32,
        lpsaActions: actions.as_mut_ptr(),
        ..Default::default()
    };
    // SAFETY: info and actions outlive the call.
    unsafe {
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            Some(&info as *const _ as *const _),
        )
    }
}

fn set_description(s: &Handle, description: &str) -> windows::core::Result<()> {
    let mut d: Vec<u16> = description.encode_utf16().chain([0]).collect();
    let info = SERVICE_DESCRIPTIONW {
        lpDescription: PWSTR(d.as_mut_ptr()),
    };
    // SAFETY: info and d outlive the call.
    unsafe {
        ChangeServiceConfig2W(
            s.0,
            SERVICE_CONFIG_DESCRIPTION,
            Some(&info as *const _ as *const _),
        )
    }
}

fn description(s: &Handle) -> windows::core::Result<String> {
    let mut n = 0u32;
    // SAFETY: first call sizes the buffer, second fills it; u64s keep it aligned.
    unsafe {
        let _ = QueryServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, None, &mut n);
        let mut buf = vec![0u64; (n as usize).div_ceil(8)];
        let bytes = std::slice::from_raw_parts_mut(buf.as_mut_ptr() as *mut u8, buf.len() * 8);
        QueryServiceConfig2W(s.0, SERVICE_CONFIG_DESCRIPTION, Some(bytes), &mut n)?;
        let info = &*(buf.as_ptr() as *const SERVICE_DESCRIPTIONW);
        Ok(if info.lpDescription.is_null() {
            String::new()
        } else {
            info.lpDescription.to_string().unwrap_or_default()
        })
    }
}

/// Who may do what with the service. Windows' default lets every signed-in
/// user send a service custom commands ("user-defined control"), and ABA has
/// two: "check yourself now" and "a hold was released". So any program running
/// as you could keep the service busy checking itself, which delays what it's
/// there for. Now only SYSTEM and administrators may; everyone else can still
/// see that the service exists and whether it's running (the dashboard needs
/// that). Every ABA command that sends one already runs as administrator.
const LOCKED_SDDL: &str = "D:(A;;CCDCLCSWRPWPDTLOCRRCWD;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)";

/// A security descriptor Windows allocated, freed on drop.
struct SecurityDescriptor(PSECURITY_DESCRIPTOR);
impl Drop for SecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: LocalAlloc'd by Windows.
        unsafe { LocalFree(Some(HLOCAL(self.0.0))) };
    }
}

impl SecurityDescriptor {
    fn from_sddl(sddl: &str) -> windows::core::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: plain Win32 call; sd is freed on drop.
        unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                &HSTRING::from(sddl),
                SDDL_REVISION_1,
                &mut sd,
                None,
            )?
        };
        Ok(Self(sd))
    }

    /// Of a service, only the parts in `info`.
    fn of_service(name: &str, info: OBJECT_SECURITY_INFORMATION) -> windows::core::Result<Self> {
        let mut sd = PSECURITY_DESCRIPTOR::default();
        // SAFETY: plain Win32 call; sd is freed on drop.
        unsafe {
            GetNamedSecurityInfoW(
                &HSTRING::from(name),
                SE_SERVICE,
                info,
                None,
                None,
                None,
                None,
                &mut sd,
            )
            .ok()?
        };
        Ok(Self(sd))
    }

    fn dacl(&self) -> windows::core::Result<*mut ACL> {
        let (mut present, mut defaulted) = (Default::default(), Default::default());
        let mut dacl = std::ptr::null_mut();
        // SAFETY: self.0 is a valid descriptor.
        unsafe { GetSecurityDescriptorDacl(self.0, &mut present, &mut dacl, &mut defaulted)? };
        Ok(dacl)
    }

    /// Go's `SECURITY_DESCRIPTOR.String()`: every part, as SDDL.
    fn sddl(&self) -> String {
        let mut s = PWSTR::null();
        // SAFETY: s is LocalAlloc'd by Windows and freed here.
        unsafe {
            if ConvertSecurityDescriptorToStringSecurityDescriptorW(
                self.0,
                SDDL_REVISION_1,
                OBJECT_SECURITY_INFORMATION(0xff),
                &mut s,
                None,
            )
            .is_err()
            {
                return String::new();
            }
            let out = s.to_string().unwrap_or_default();
            LocalFree(Some(HLOCAL(s.0 as *mut _)));
            out
        }
    }
}

/// Restricts who may send the service commands (see `LOCKED_SDDL`) and sets
/// its description. Setup calls it as an administrator. The service calls it
/// on itself at every start, as SYSTEM: that's how an install made by an older
/// version gets it, on its first automatic update. Returns whether anything
/// had to be put right.
pub fn harden() -> anyhow::Result<bool> {
    harden_named(paths::SERVICE_NAME, paths::SERVICE_DESCRIPTION)
}

fn harden_named(name: &str, desc: &str) -> anyhow::Result<bool> {
    let want = SecurityDescriptor::from_sddl(LOCKED_SDDL)?;
    let dacl = want.dacl()?;
    let have = SecurityDescriptor::of_service(name, DACL_SECURITY_INFORMATION)
        .context("read the service's permissions")?;
    let mut changed = false;
    if aces(&have.sddl()) != aces(&want.sddl()) {
        let set = || {
            // SAFETY: dacl points into `want`, alive for the call.
            unsafe {
                SetNamedSecurityInfoW(
                    &HSTRING::from(name),
                    SE_SERVICE,
                    DACL_SECURITY_INFORMATION,
                    None,
                    None,
                    Some(dacl),
                    None,
                )
            }
            .ok()
        };
        let mut r = set();
        if r.as_ref()
            .is_err_and(|e| e.code() == ERROR_ACCESS_DENIED.to_hresult())
        {
            // SYSTEM normally owns the service and an owner may always change
            // permissions. Should something else own it: take it over, then retry.
            if take_ownership(name).is_ok() {
                r = set();
            }
        }
        r.context("restrict the service's permissions")?;
        changed = true;
    }

    let m = open_scm(SC_MANAGER_CONNECT)?;
    let s = open_service(&m, name, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)
        .context("open the service to set its description")?;
    if description(&s).is_ok_and(|d| d == desc) {
        return Ok(changed);
    }
    set_description(&s, desc).context("set the service's description")?;
    Ok(true)
}

/// The part of a security descriptor's text that lists who may do what,
/// without the flags in front of it (which Windows adds as it sees fit).
fn aces(sddl: &str) -> &str {
    sddl.find('(').map_or(sddl, |i| &sddl[i..])
}

/// Makes the account this runs as the owner of the service.
fn take_ownership(name: &str) -> anyhow::Result<()> {
    winsec::enable_privilege("SeTakeOwnershipPrivilege")?;
    let (sid, _) = winsec::current_user_sid()?;
    let mut psid = PSID::default();
    // SAFETY: psid is LocalAlloc'd by Windows and freed here.
    unsafe {
        ConvertStringSidToSidW(&HSTRING::from(sid), &mut psid)?;
        let r = SetNamedSecurityInfoW(
            &HSTRING::from(name),
            SE_SERVICE,
            OWNER_SECURITY_INFORMATION,
            Some(psid),
            None,
            None,
            None,
        );
        LocalFree(Some(HLOCAL(psid.0)));
        r.ok()?;
    }
    Ok(())
}

/// The SCM and the ABA service, with full access (admin only), as Go's `mgr`.
fn open() -> anyhow::Result<(Handle, Handle)> {
    let m = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let s = open_service(&m, paths::SERVICE_NAME, SERVICE_ALL_ACCESS)?;
    Ok((m, s))
}

pub fn start() -> anyhow::Result<()> {
    let (_m, s) = open()?;
    if status().ok() == Some(State::Running) {
        return Ok(());
    }
    // SAFETY: plain Win32 call.
    unsafe { StartServiceW(s.0, None)? };
    wait_for(SERVICE_RUNNING, Duration::from_secs(20))
}

pub fn stop() -> anyhow::Result<()> {
    let (_m, s) = match open() {
        Ok(h) => h,
        Err(e) if is_win32(&e, ERROR_SERVICE_DOES_NOT_EXIST) => return Ok(()),
        Err(e) => return Err(e),
    };
    if matches!(status(), Ok(State::Stopped | State::NotInstalled)) {
        return Ok(());
    }
    control_handle(&s, SERVICE_CONTROL_STOP)?;
    wait_for(SERVICE_STOPPED, Duration::from_secs(30))
}

pub fn delete() -> anyhow::Result<()> {
    let _ = stop();
    let m = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let s = match open_service(&m, paths::SERVICE_NAME, SERVICE_ALL_ACCESS) {
        Ok(s) => s,
        Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => return Ok(()),
        Err(e) => return Err(e.into()),
    };
    // SAFETY: plain Win32 call.
    unsafe { DeleteService(s.0)? };
    Ok(())
}

/// Tells the running service something (see [`Signal`]).
pub fn send(sig: Signal) -> anyhow::Result<()> {
    control(match sig {
        Signal::Reload => SERVICE_CONTROL_PARAMCHANGE,
        Signal::CheckNow => CONTROL_CHECK_NOW,
        Signal::Released => CONTROL_RELEASED,
    })
}

/// Sends a control code (e.g. `SERVICE_CONTROL_PARAMCHANGE` to reload config).
pub fn control(c: u32) -> anyhow::Result<()> {
    let (_m, s) = open()?;
    control_handle(&s, c)?;
    Ok(())
}

fn control_handle(s: &Handle, c: u32) -> windows::core::Result<()> {
    let mut st = SERVICE_STATUS::default();
    // SAFETY: st is a valid SERVICE_STATUS.
    unsafe { ControlService(s.0, c, &mut st) }
}

fn wait_for(want: SERVICE_STATUS_CURRENT_STATE, timeout: Duration) -> anyhow::Result<()> {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        let (_m, s) = open()?;
        if query(&s)? == want {
            return Ok(());
        }
        sleep(Duration::from_millis(250));
    }
    bail!(
        "service did not reach the expected state within {}s (see {})",
        timeout.as_secs(),
        paths::log_file()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::{HashMap, HashSet};

    const DELETE: u32 = 0x0001_0000;
    const SC_MANAGER_CREATE_SERVICE: u32 = 0x0002;

    /// Maps each account in an SDDL to the rights it's granted, as SDDL's
    /// two-letter codes.
    fn rights_of(sddl: &str) -> HashMap<String, HashSet<String>> {
        let mut out = HashMap::new();
        for ace in aces(sddl).trim_matches(['(', ')']).split(")(") {
            let f: Vec<&str> = ace.split(';').collect();
            assert!(
                f.len() == 6 && f[0] == "A" && f[2].len().is_multiple_of(2),
                "unexpected entry {ace:?} in {sddl}"
            );
            let r = (0..f[2].len())
                .step_by(2)
                .map(|i| f[2][i..i + 2].to_string())
                .collect();
            out.insert(f[5].to_string(), r);
        }
        out
    }

    /// Only SYSTEM and administrators may send the service commands, stop it or
    /// change it. Everyone else may see that it's there and whether it runs: the
    /// dashboard needs that without admin rights.
    #[test]
    fn only_admins_may_send_the_service_commands() {
        let sd = SecurityDescriptor::from_sddl(LOCKED_SDDL).expect("LOCKED_SDDL doesn't parse");
        assert!(aces(&sd.sddl()).starts_with('('), "{}", sd.sddl());
        let who = rights_of(LOCKED_SDDL);
        for admin in ["SY", "BA"] {
            // custom commands, start, stop, configure, permissions, status
            for need in ["CR", "RP", "WP", "DC", "WD", "LC"] {
                assert!(who[admin].contains(need), "{admin} lost {need}");
            }
        }
        let mut others = 0;
        for (acct, rights) in &who {
            if acct == "SY" || acct == "BA" {
                continue;
            }
            others += 1;
            for never in ["CR", "RP", "WP", "DT", "DC", "SD", "WD", "WO"] {
                assert!(
                    !rights.contains(never),
                    "{acct} may {never}: only SYSTEM and administrators should"
                );
            }
            assert!(
                rights.contains("LC"),
                "{acct} can't see whether the service runs: `aba status` needs that without admin rights"
            );
        }
        assert!(
            others > 0,
            "nobody but admins can see the service: `aba status` would break without admin rights"
        );
    }

    #[test]
    fn escape_arg_matches_go() {
        assert_eq!(escape_arg(r"C:\aba\aba.exe"), r"C:\aba\aba.exe");
        assert_eq!(
            escape_arg(r"C:\Program Files\ABA\aba.exe"),
            r#""C:\Program Files\ABA\aba.exe""#
        );
        assert_eq!(escape_arg(""), r#""""#);
        assert_eq!(escape_arg(r#"a "b""#), r#""a \"b\"""#);
        assert_eq!(escape_arg(r"a b\"), r#""a b\\""#);
        assert_eq!(escape_arg(r#"a"b\"#), r#"a\"b\"#);
        assert_eq!(escape_arg("a b"), r#""a b""#);
    }

    /// On a real service (needs admin rights): what Windows gives a new service
    /// lets signed-in users send it custom commands; harden takes that away and
    /// sets the description, and has nothing to do the second time.
    #[test]
    #[ignore = "VM only"]
    fn harden_a_real_service() {
        if !winsec::is_elevated() {
            eprintln!("skip: creating a service needs admin rights");
            return;
        }
        let m = open_scm(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE).unwrap();
        let exe = std::env::current_exe().unwrap();
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let name = format!("ABAHardenTest{}", nanos % 1_000_000_000);
        // SAFETY: plain Win32 call with valid strings.
        let s = Handle(
            unsafe {
                CreateServiceW(
                    m.0,
                    &HSTRING::from(name.as_str()),
                    &HSTRING::from(name.as_str()),
                    SERVICE_QUERY_CONFIG | DELETE,
                    SERVICE_WIN32_OWN_PROCESS,
                    windows::Win32::System::Services::SERVICE_DEMAND_START,
                    SERVICE_ERROR_IGNORE,
                    &HSTRING::from(escape_arg(&exe.to_string_lossy())),
                    PCWSTR::null(),
                    None,
                    PCWSTR::null(),
                    PCWSTR::null(),
                    PCWSTR::null(),
                )
            }
            .unwrap(),
        );
        struct Delete<'a>(&'a Handle);
        impl Drop for Delete<'_> {
            fn drop(&mut self) {
                // SAFETY: plain Win32 call.
                let _ = unsafe { DeleteService(self.0.0) };
            }
        }
        let _cleanup = Delete(&s);

        let before = SecurityDescriptor::of_service(&name, DACL_SECURITY_INFORMATION).unwrap();
        eprintln!("a new service: {}", before.sddl());
        if !rights_of(&before.sddl())
            .get("IU")
            .is_some_and(|r| r.contains("CR"))
        {
            eprintln!(
                "note: this Windows doesn't let interactive users send custom commands by default"
            );
        }

        assert!(
            harden_named(&name, "after").unwrap(),
            "harden changed nothing"
        );
        let after = SecurityDescriptor::of_service(&name, DACL_SECURITY_INFORMATION).unwrap();
        let want = SecurityDescriptor::from_sddl(LOCKED_SDDL).unwrap();
        assert_eq!(aces(&after.sddl()), aces(&want.sddl()));
        assert_eq!(description(&s).unwrap(), "after");
        assert!(
            !harden_named(&name, "after").unwrap(),
            "second harden: nothing should be left to do"
        );
    }
}
