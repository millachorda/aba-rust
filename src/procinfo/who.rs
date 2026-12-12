//! Who a process is: system, elevated, a user's or a service's.
//! (Go's `who_windows.go`.)

use super::*;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;

/// The idle process and the kernel ("System"). Never touched.
pub(crate) fn system_pid(pid: u32) -> bool {
    pid == 0 || pid == 4
}

/// Reports whether this process runs with an elevated admin token.
pub fn self_elevated() -> bool {
    crate::winsec::is_elevated()
}

/// Reports whether pid runs at high (admin) or system integrity, the same
/// line UAC draws. (TokenIsElevated isn't enough: restricted tokens made from
/// an admin, e.g. by `runas /trustlevel`, can still claim to be elevated.)
pub fn elevated(pid: u32) -> bool {
    // Can't inspect it: don't instant-freeze.
    integrity_level(pid).map_or(true, |lvl| lvl >= INTEGRITY_HIGH)
}

/// Reports whether pid is an ordinary user's program rather than part of
/// Windows' services. Normally that's "not in session 0". But a scheduled task
/// can run a program as you in session 0 too, without admin rights, and that
/// must not make a stealer count as a service: there, it's the account that
/// tells.
pub fn user_session(pid: u32) -> bool {
    let mut sid = 0u32;
    // SAFETY: plain Win32 call.
    if unsafe { ProcessIdToSessionId(pid, &mut sid) }.is_err() {
        return false;
    }
    if sid != 0 {
        return true;
    }
    user_id(pid).is_ok_and(|u| !service_account(&u))
}

/// Reports whether the account with this ID (a SID) is one services run as:
/// SYSTEM, LOCAL/NETWORK SERVICE and per-service accounts.
pub fn service_account(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || ["S-1-5-80-", "S-1-5-82-", "S-1-5-90-", "S-1-5-96-"]
            .iter()
            .any(|p| sid.starts_with(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Not in Go.
    #[test]
    fn accounts_and_self() {
        assert!(service_account("S-1-5-18") && service_account("S-1-5-80-1-2"));
        assert!(!service_account("S-1-5-21-1-2-3-1001"));
        assert!(system_pid(4) && !system_pid(8));
        assert!(user_session(std::process::id()));
        assert_eq!(
            elevated(std::process::id()),
            integrity_level(std::process::id()).unwrap() >= INTEGRITY_HIGH
        );
    }
}
