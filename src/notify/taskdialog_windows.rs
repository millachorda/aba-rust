//! The autopsy popup on Windows is a task dialog: a message box whose
//! buttons can say what they do ("Show full report"), which MessageBox's
//! Yes/No/Cancel can't.
//!
//! Task dialogs are in version 6 of Windows' common controls, which a
//! program only gets when its manifest asks for it. aba.exe has no manifest,
//! so the popup borrows Windows' own for the length of the dialog (an
//! "activation context": the one Explorer uses, which asks for exactly
//! that). Where that doesn't work, the popup is a message box with Yes = Show
//! full report, No = Close.
//!
//! `TaskDialogIndirect` is looked up at run time, never linked: the
//! comctl32.dll a manifest-less program loads (version 5) doesn't export it,
//! and a static import would stop aba.exe from starting at all.

use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, S_OK, WPARAM};
use windows::Win32::System::ApplicationInstallationAndServicing::{
    ACTCTXW, ActivateActCtx, CreateActCtxW, DeactivateActCtx, ReleaseActCtx,
};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::UI::Controls::{
    TASKDIALOG_BUTTON, TASKDIALOG_FLAGS, TASKDIALOGCONFIG, TD_ERROR_ICON, TD_WARNING_ICON,
    TDCBF_CLOSE_BUTTON, TDF_ALLOW_DIALOG_CANCELLATION, TDF_USE_COMMAND_LINKS, TDN_CREATED,
};
use windows::Win32::UI::WindowsAndMessaging::{
    HWND_TOPMOST, SWP_NOMOVE, SWP_NOSIZE, SetForegroundWindow, SetWindowPos,
};
use windows::core::{BOOL, HRESULT, HSTRING, PCWSTR, s, w};

use super::desktop_windows::{message_box, ui_allowed};
use super::{ID_YES, MB_ICON_WARNING, MB_YES_NO, SHOW_REPORT_LABEL};

const ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID: u32 = 0x4;
const ACTCTX_FLAG_RESOURCE_NAME_VALID: u32 = 0x8;
const ID_SHOW_REPORT: i32 = 100;

/// An activated activation context; dropping it undoes it.
struct ActCtx {
    h: HANDLE,
    cookie: usize,
}

impl Drop for ActCtx {
    fn drop(&mut self) {
        // SAFETY: h and cookie come from a successful CreateActCtxW/ActivateActCtx
        // on this thread.
        unsafe {
            let _ = DeactivateActCtx(0, self.cookie);
            ReleaseActCtx(self.h);
        }
    }
}

/// commonControls6 activates an activation context that asks for common
/// controls 6, on this thread.
fn common_controls6() -> Option<ActCtx> {
    let win = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r"C:\Windows".into());
    let sys = crate::paths::join(&[&win, "System32"]);
    let manifest = HSTRING::from(crate::paths::join(&[&win, "WindowsShell.Manifest"]));
    let shell32 = HSTRING::from(crate::paths::join(&[&sys, "shell32.dll"]));
    let sys = HSTRING::from(sys);
    let tries = [
        // The manifest Explorer itself uses (asks for common controls 6).
        ACTCTXW {
            lpSource: PCWSTR(manifest.as_ptr()),
            ..Default::default()
        },
        // The same, as shell32.dll carries it (resource 124).
        ACTCTXW {
            dwFlags: ACTCTX_FLAG_RESOURCE_NAME_VALID | ACTCTX_FLAG_ASSEMBLY_DIRECTORY_VALID,
            lpSource: PCWSTR(shell32.as_ptr()),
            lpAssemblyDirectory: PCWSTR(sys.as_ptr()),
            lpResourceName: PCWSTR(124 as *const u16),
            ..Default::default()
        },
    ];
    for mut ac in tries {
        ac.cbSize = size_of::<ACTCTXW>() as u32;
        // SAFETY: ac and the strings it points to live through the calls.
        unsafe {
            let Ok(h) = CreateActCtxW(&ac) else { continue };
            if h.is_invalid() {
                continue;
            }
            let mut cookie = 0usize;
            if ActivateActCtx(Some(h), &mut cookie).is_err() {
                ReleaseActCtx(h);
                continue;
            }
            return Some(ActCtx { h, cookie });
        }
    }
    None
}

/// onTop puts the dialog on top of everything and in front when it appears,
/// like the message boxes (MB_TOPMOST | MB_SETFOREGROUND).
unsafe extern "system" fn on_top(hwnd: HWND, msg: u32, _: WPARAM, _: LPARAM, _: isize) -> HRESULT {
    if msg == TDN_CREATED.0 as u32 {
        // SAFETY: hwnd is the dialog Windows just created.
        unsafe {
            let _ = SetWindowPos(
                hwnd,
                Some(HWND_TOPMOST),
                0,
                0,
                0,
                0,
                SWP_NOSIZE | SWP_NOMOVE,
            );
            let _ = SetForegroundWindow(hwnd);
        }
    }
    S_OK
}

type TaskDialogIndirectFn =
    unsafe extern "system" fn(*const TASKDIALOGCONFIG, *mut i32, *mut i32, *mut BOOL) -> HRESULT;

/// taskDialog shows a task dialog with one command-link button (label, with
/// note as its second line) and Close. It returns whether the button was
/// clicked, or None when no task dialog could be shown.
fn task_dialog(
    title: &str,
    instruction: &str,
    content: &str,
    label: &str,
    note: &str,
    icon: u32,
) -> Option<bool> {
    if !ui_allowed() {
        return None;
    }
    let _ctx = common_controls6()?;
    // SAFETY: plain library lookups; the transmute is to TaskDialogIndirect's
    // documented signature.
    let proc: TaskDialogIndirectFn = unsafe {
        let cc = LoadLibraryW(w!("comctl32.dll")).ok()?;
        // None: common controls 5, no task dialogs.
        std::mem::transmute(GetProcAddress(cc, s!("TaskDialogIndirect"))?)
    };
    let (t, i, c) = (
        HSTRING::from(title),
        HSTRING::from(instruction),
        HSTRING::from(content),
    );
    let b = HSTRING::from(format!("{label}\n{note}"));
    let btn = TASKDIALOG_BUTTON {
        nButtonID: ID_SHOW_REPORT,
        pszButtonText: PCWSTR(b.as_ptr()),
    };
    let mut cfg = TASKDIALOGCONFIG {
        cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
        dwFlags: TASKDIALOG_FLAGS(TDF_ALLOW_DIALOG_CANCELLATION.0 | TDF_USE_COMMAND_LINKS.0),
        dwCommonButtons: TDCBF_CLOSE_BUTTON,
        pszWindowTitle: PCWSTR(t.as_ptr()),
        pszMainInstruction: PCWSTR(i.as_ptr()),
        pszContent: PCWSTR(c.as_ptr()),
        cButtons: 1,
        pButtons: &btn,
        nDefaultButton: ID_SHOW_REPORT,
        pfCallback: Some(on_top),
        ..Default::default()
    };
    cfg.Anonymous1.pszMainIcon = if icon == MB_ICON_WARNING {
        TD_WARNING_ICON
    } else {
        TD_ERROR_ICON
    };
    let mut pressed = 0i32;
    // SAFETY: cfg, the button and every string live until the dialog is gone.
    let hr = unsafe {
        proc(
            &cfg,
            &mut pressed,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if hr.is_err() {
        return None;
    }
    Some(pressed == ID_SHOW_REPORT)
}

/// askReport shows the autopsy popup: the headline, the text, a "Show full
/// report" button (the answer is true) and Close.
pub(super) fn ask_report(title: &str, headline: &str, text: &str, icon: u32) -> bool {
    if let Some(clicked) = task_dialog(
        title,
        headline,
        text,
        SHOW_REPORT_LABEL,
        "Opens everything ABA found in your web browser",
        icon,
    ) {
        return clicked;
    }
    message_box(
        title,
        &format!(
            "{headline}\n\n{text}\n\nShow the full report now?\nYes = {SHOW_REPORT_LABEL} (in your web browser)\nNo = Close"
        ),
        MB_YES_NO | icon,
    ) == ID_YES
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Go writes these by hand at fixed offsets (pshpack1.h, 64-bit).
    #[test]
    fn task_dialog_layout_matches_go() {
        assert_eq!(size_of::<TASKDIALOGCONFIG>(), 160);
        assert_eq!(size_of::<TASKDIALOG_BUTTON>(), 12);
        assert_eq!(std::mem::offset_of!(TASKDIALOGCONFIG, pfCallback), 140);
        assert_eq!(std::mem::offset_of!(TASKDIALOGCONFIG, pButtons), 64);
    }
}
