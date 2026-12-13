//! The app's own files, in the data folder's `app` subfolder (Go:
//! paths.AppDir and friends): prefs, "welcomed", open requests, self-test.

use std::path::{Path, PathBuf};

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

use aba::paths;

/// AppDir (Go: paths.AppDir): admin-only, like the rest of the data folder.
pub fn app_dir() -> PathBuf {
    Path::new(&paths::data_dir()).join("app")
}

pub fn prefs_file() -> PathBuf {
    app_dir().join("prefs.json")
}

pub fn welcomed_file() -> PathBuf {
    app_dir().join("welcomed")
}

pub fn selftest_file() -> PathBuf {
    app_dir().join("selftest.json")
}

pub fn probe_file() -> PathBuf {
    app_dir().join("probe.json")
}

pub fn debug_log_file() -> PathBuf {
    app_dir().join("debug.log")
}

/// One request file per Windows session (Go: paths.AppOpenRequestFile).
fn open_request_file() -> PathBuf {
    app_dir().join(format!("open-request-{}.json", session_id()))
}

fn session_id() -> u32 {
    use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
    use windows::Win32::System::Threading::GetCurrentProcessId;
    let mut s = 0u32;
    // SAFETY: writes one u32.
    unsafe {
        let _ = ProcessIdToSessionId(GetCurrentProcessId(), &mut s);
    }
    s
}

/// write_atomic writes through a temporary file and a rename.
pub fn write_atomic(p: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let tmp = p.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, p).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// welcomed: the welcome tour was seen (or skipped).
pub fn welcomed() -> bool {
    std::fs::symlink_metadata(welcomed_file()).is_ok()
}

pub fn mark_welcomed(now: DateTime<Local>) -> bool {
    write_atomic(&welcomed_file(), now.to_rfc3339().as_bytes()).is_ok()
}

#[derive(Serialize, Deserialize)]
struct OpenRequest {
    alert: String,
    #[serde(with = "aba::gojson::gotime")]
    time: Option<DateTime<Local>>,
}

/// How long an open request waits for the running window.
const REQUEST_LIFE: chrono::TimeDelta = chrono::TimeDelta::seconds(60);

/// leave_open_request asks the window that is already open to show an alert
/// (Go: leaveOpenRequest).
pub fn leave_open_request(alert: &str) -> std::io::Result<()> {
    let r = OpenRequest {
        alert: alert.into(),
        time: Some(Local::now()),
    };
    write_atomic(&open_request_file(), &serde_json::to_vec(&r).unwrap_or_default())
}

/// take_open_request is Pending: the alert a second start asked for, once.
pub fn take_open_request() -> String {
    let p = open_request_file();
    let Ok(b) = std::fs::read(&p) else {
        return String::new();
    };
    let _ = std::fs::remove_file(&p);
    let Ok(r) = serde_json::from_slice::<OpenRequest>(&b) else {
        return String::new();
    };
    let fresh = r.time.is_some_and(|t| Local::now() - t < REQUEST_LIFE);
    if fresh && aba::appapi::valid_alert_id(&r.alert) {
        r.alert
    } else {
        String::new()
    }
}
