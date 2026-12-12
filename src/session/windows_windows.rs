//! Which of a set of processes have windows someone can see (Go: `windows_windows.go`).

use std::collections::HashSet;

use windows::Win32::Foundation::{HWND, LPARAM, RECT};
use windows::Win32::Graphics::Gdi::{MONITOR_DEFAULTTONULL, MonitorFromRect};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowRect, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
};
use windows::core::BOOL;

struct State {
    want: HashSet<u32>,
    n: usize,
}

/// Counts the top-level windows of the processes pids on this process's
/// desktop that someone can see: shown, and either minimized to the taskbar
/// or with some part on a screen. (Windows on another desktop, or placed far
/// off every screen, don't count.) It must run in the person's session: see
/// the hidden `aba window-check`, which the service runs there.
pub fn visible_windows(pids: &[u32]) -> anyhow::Result<usize> {
    let mut st = State {
        want: pids.iter().copied().collect(),
        n: 0,
    };
    // SAFETY: st outlives the enumeration, which is synchronous.
    unsafe { EnumWindows(Some(count), LPARAM(&mut st as *mut State as isize))? };
    Ok(st.n)
}

unsafe extern "system" fn count(hwnd: HWND, lp: LPARAM) -> BOOL {
    // SAFETY: lp is the &mut State passed by visible_windows.
    let st = unsafe { &mut *(lp.0 as *mut State) };
    let mut pid = 0u32;
    // SAFETY: valid out pointer; hwnd comes from EnumWindows.
    unsafe {
        if GetWindowThreadProcessId(hwnd, Some(&mut pid)) == 0 || !st.want.contains(&pid) {
            return true.into();
        }
        if !IsWindowVisible(hwnd).as_bool() {
            return true.into();
        }
        if IsIconic(hwnd).as_bool() {
            st.n += 1; // minimized: still a window you have open
            return true.into();
        }
        let mut rc = RECT::default();
        if GetWindowRect(hwnd, &mut rc).is_err() {
            return true.into();
        }
        if rc.right <= rc.left || rc.bottom <= rc.top {
            return true.into();
        }
        if MonitorFromRect(&rc, MONITOR_DEFAULTTONULL).is_invalid() {
            return true.into();
        }
    }
    st.n += 1;
    true.into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    use windows::Win32::UI::WindowsAndMessaging::GetShellWindow;

    // The test itself has no window; Explorer, in a session someone is using,
    // has the taskbar at least.
    #[test]
    fn test_visible_windows() {
        assert_eq!(
            visible_windows(&[std::process::id()]).unwrap(),
            0,
            "a test without windows"
        );
        assert_eq!(visible_windows(&[]).unwrap(), 0, "nobody");
        let mut sid = 0u32;
        // SAFETY: valid out pointers.
        unsafe {
            let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut sid);
            if sid == 0 {
                eprintln!("no desktop in session 0");
                return;
            }
            let shell = GetShellWindow();
            if shell.is_invalid() {
                eprintln!("no shell (Explorer) on this desktop");
                return;
            }
            let mut explorer = 0u32;
            GetWindowThreadProcessId(shell, Some(&mut explorer));
            let n = visible_windows(&[explorer]).unwrap();
            assert!(n > 0, "Explorer's windows: {n}");
        }
    }
}
