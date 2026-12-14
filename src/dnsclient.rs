//! Windows' DNS client (Go: internal/dnsclient): makes it read its rules
//! again after they changed.

use windows::Win32::System::GroupPolicy::{RP_FORCE, RefreshPolicyEx};
use windows::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW, SC_MANAGER_CONNECT,
    SERVICE_CONTROL_PARAMCHANGE, SERVICE_PAUSE_CONTINUE, SERVICE_STATUS,
};
use windows::core::{s, w};

/// refresh tells the DNS Client service (Dnscache) its parameters changed,
/// refreshes the machine's Group Policy too when policy is true, and empties
/// the resolver cache. Errors are ignored: each step is best effort.
pub fn refresh(policy: bool) {
    // SAFETY: plain Win32 calls; every handle opened here is closed here.
    unsafe {
        if let Ok(scm) = OpenSCManagerW(None, None, SC_MANAGER_CONNECT) {
            if let Ok(h) = OpenServiceW(scm, w!("Dnscache"), SERVICE_PAUSE_CONTINUE) {
                let mut st = SERVICE_STATUS::default();
                let _ = ControlService(h, SERVICE_CONTROL_PARAMCHANGE, &mut st);
                let _ = CloseServiceHandle(h);
            }
            let _ = CloseServiceHandle(scm);
        }
        if policy {
            let _ = RefreshPolicyEx(true, RP_FORCE); // the machine's policy
        }
        // Not in the SDK headers: looked up at run time, as Go does.
        if let Ok(dll) = LoadLibraryExW(w!("dnsapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
            && let Some(p) = GetProcAddress(dll, s!("DnsFlushResolverCache"))
        {
            let flush: unsafe extern "system" fn() -> i32 = std::mem::transmute(p);
            flush();
        }
    }
}
