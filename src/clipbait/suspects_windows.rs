//! Who a clipper Windows can't name could be (Go: `suspects_windows.go`).

use std::time::Duration;

use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::SystemInformation::{GetSystemWindowsDirectoryW, GetTickCount};
use windows::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};

use crate::{classify, paths, procinfo, provenance};

fn session_of(pid: u32) -> Option<u32> {
    let mut id = 0u32;
    // SAFETY: valid out pointer.
    unsafe { ProcessIdToSessionId(pid, &mut id) }.ok()?;
    Some(id)
}

fn windows_dir() -> String {
    let mut buf = [0u16; 260];
    // SAFETY: valid buffer.
    let n = unsafe { GetSystemWindowsDirectoryW(Some(&mut buf)) } as usize;
    if n == 0 || n > buf.len() {
        return String::new();
    }
    String::from_utf16_lossy(&buf[..n])
}

/// Lists the programs in this session that a clipper Windows can't name
/// could be, for `Guard::candidates`. It's only asked once a bait has been
/// swapped, so a clipper is known to be running.
///
/// In: programs nobody vouches for (unsigned, or a broken signature), then
/// Windows' own programs (malware likes to run inside one). Out: programs
/// signed by anyone else, games among them, whose anti-cheat would object to
/// being looked inside; the processes Windows can't run without; ABA.
pub fn suspects() -> Vec<u32> {
    let Ok(snap) = procinfo::snapshot() else {
        return Vec::new();
    };
    let me = std::process::id();
    let here = session_of(me).unwrap_or(0);
    let slf = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let cls = classify::Classifier {
        env: classify::default_env(),
        ..Default::default()
    };
    let win_dir = windows_dir();
    let (mut unsigned, mut system) = (Vec::new(), Vec::new());
    for &pid in snap.keys() {
        if pid == 0 || pid == 4 || pid == me {
            continue;
        }
        if session_of(pid) != Some(here) {
            continue;
        }
        let img = match procinfo::image_path(pid) {
            Ok(img) if !img.is_empty() => img,
            _ => continue,
        };
        if paths::same(&img, &slf) || cls.protected_process(&img) {
            continue;
        }
        let sig = provenance::verify(&img);
        if !sig.valid {
            unsigned.push(pid);
        } else if sig.signer.contains("Microsoft")
            && !win_dir.is_empty()
            && paths::under(&img, &win_dir)
            && !ui_critical(&img)
        {
            system.push(pid);
        }
    }
    unsigned.extend(system);
    unsigned
}

/// Pausing these for a few seconds would freeze the screen or the keyboard
/// for everyone, and malware doesn't hide in them.
fn ui_critical(img: &str) -> bool {
    matches!(
        procinfo::base_name(img).to_lowercase().as_str(),
        "dwm.exe"
            | "ctfmon.exe"
            | "textinputhost.exe"
            | "fontdrvhost.exe"
            | "winlogon.exe"
            | "logonui.exe"
            | "consent.exe"
    )
}

/// How long it's been since anyone typed, clicked or moved the mouse in this
/// session.
pub fn idle_time() -> Duration {
    let mut lii = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: valid, sized struct.
    if !unsafe { GetLastInputInfo(&mut lii) }.as_bool() {
        return Duration::ZERO;
    }
    // SAFETY: no arguments. The same clock, wrapping the same way.
    let now = unsafe { GetTickCount() };
    Duration::from_millis(now.wrapping_sub(lii.dwTime) as u64)
}
