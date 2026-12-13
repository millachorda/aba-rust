//! One window per Windows session (Go: appsec.SingleInstance,
//! findAppWindowInSession, bringForward).

use windows::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE};
use windows::Win32::System::Threading::CreateMutexW;
use windows::Win32::UI::WindowsAndMessaging::{
    FindWindowW, IsIconic, SW_RESTORE, SetForegroundWindow, ShowWindow,
};
use windows::core::w;

pub struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: our own handle.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

/// claim is None when the window is already open in this session.
pub fn claim() -> Option<Instance> {
    // SAFETY: named mutex in this session's namespace.
    unsafe {
        let h = CreateMutexW(None, false, w!(r"Local\ABAApp-app-session")).ok()?;
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let _ = CloseHandle(h);
            return None;
        }
        Some(Instance(h))
    }
}

pub fn bring_forward() {
    // SAFETY: plain window calls on a window we found by class.
    unsafe {
        if let Ok(h) = FindWindowW(w!("ABAAppWindow"), None) {
            if IsIconic(h).as_bool() {
                let _ = ShowWindow(h, SW_RESTORE);
            }
            let _ = SetForegroundWindow(h);
        }
    }
}
