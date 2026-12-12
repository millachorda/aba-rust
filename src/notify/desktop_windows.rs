//! The Windows side of the desktop alert (Go: `desktop_windows.go`): the
//! notification, the message box and the UAC prompt.

use std::os::windows::process::CommandExt;
use std::process::{Command, Stdio};

use windows::Win32::UI::Shell::ShellExecuteW;
use windows::Win32::UI::WindowsAndMessaging::{MESSAGEBOX_STYLE, MessageBoxW, SW_SHOWNORMAL};
use windows::core::{HSTRING, w};

use super::{MB_SET_FOREGROUND, MB_TOPMOST};

/// Whether this build may put something on the real desktop. Never under
/// `cargo test` (a live ABA runs on the developer's PC), unless a manual test
/// is run on purpose with ABA_UI_TEST=1.
pub(super) fn ui_allowed() -> bool {
    !cfg!(test) || std::env::var("ABA_UI_TEST").is_ok_and(|v| v == "1")
}

/// toastScript shows a notification with the title and body it finds in the
/// ABA_TOAST_TITLE and ABA_TOAST_BODY environment variables. It is the same
/// text every time, in plain sight on PowerShell's command line: what an alert
/// says reaches it only as data (XML text nodes, so nothing in it is markup or
/// code), never as part of the command.
pub(super) const TOAST_SCRIPT: &str = concat!(
    "[void][Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime]; ",
    "[void][Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]; ",
    "$x = New-Object Windows.Data.Xml.Dom.XmlDocument; ",
    "$x.LoadXml('<toast><visual><binding template=''ToastGeneric''><text/><text/></binding></visual><audio src=''ms-winsoundevent:Notification.Looping.Alarm2''/></toast>'); ",
    "$t = $x.GetElementsByTagName('text'); ",
    "[void]$t.Item(0).AppendChild($x.CreateTextNode($env:ABA_TOAST_TITLE)); ",
    "[void]$t.Item(1).AppendChild($x.CreateTextNode($env:ABA_TOAST_BODY)); ",
    "$id = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\\WindowsPowerShell\\v1.0\\powershell.exe'; ",
    "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($id).Show([Windows.UI.Notifications.ToastNotification]::new($x))",
);

const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Toast shows a Windows notification (best effort, non-blocking: PowerShell
/// is started and not waited for). Go keeps a failed start in an unexported
/// `lastToastErr` that nothing reads; here it is dropped.
pub fn toast(title: &str, body: &str) {
    if ui_allowed() {
        let _ = toast_cmd(title, body).spawn();
    }
}

/// toastCmd is the PowerShell run that shows one notification.
pub(super) fn toast_cmd(title: &str, body: &str) -> Command {
    let mut cmd = Command::new("powershell.exe");
    cmd.args(["-NoProfile", "-NonInteractive", "-Command", TOAST_SCRIPT])
        .env("ABA_TOAST_TITLE", one_line(title))
        .env("ABA_TOAST_BODY", one_line(body))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW);
    cmd
}

/// oneLine keeps an environment variable's value on one line, without the
/// characters Windows can't carry in one.
fn one_line(s: &str) -> String {
    s.chars()
        .filter(|&r| r != '\0')
        .map(|r| if r < ' ' { ' ' } else { r })
        .collect()
}

/// Shows a message box (always on top, in front) and returns the button
/// pressed (IDYES...). 0 when nothing could be shown.
pub(super) fn message_box(title: &str, text: &str, flags: u32) -> i32 {
    if !ui_allowed() {
        return 0;
    }
    // SAFETY: both strings outlive the call; no owner window.
    unsafe {
        MessageBoxW(
            None,
            &HSTRING::from(text),
            &HSTRING::from(title),
            MESSAGEBOX_STYLE(flags | MB_TOPMOST | MB_SET_FOREGROUND),
        )
    }
    .0
}

/// RunElevated starts aba with args via a UAC prompt (the click is the proof
/// a human, not malware, asked for it).
pub fn run_elevated(exe: &str, args: &[&str]) -> anyhow::Result<()> {
    if !ui_allowed() {
        anyhow::bail!("no UAC prompts under test");
    }
    let params: Vec<String> = args.iter().map(|a| escape_arg(a)).collect();
    // SAFETY: the strings outlive the call; no window or directory.
    let h = unsafe {
        ShellExecuteW(
            None,
            w!("runas"),
            &HSTRING::from(exe),
            &HSTRING::from(params.join(" ")),
            None,
            SW_SHOWNORMAL,
        )
    };
    // Go's windows.ShellExecute: 32 or less is an error.
    if h.0 as isize <= 32 {
        return Err(windows::core::Error::from_thread().into());
    }
    Ok(())
}

/// Go's `syscall.EscapeArg`: quotes s for the Windows command-line parser
/// (CommandLineToArgvW rules). (A copy of the private one in `session`.)
fn escape_arg(s: &str) -> String {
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

/// vouchLabel names what vouches for a program, in an alert's details.
pub(super) const VOUCH_LABEL: &str = "Signature";
