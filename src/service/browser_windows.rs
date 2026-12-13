//! Whether a caught program shows a window (Go: browser_windows.go).

use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde::Deserialize;
use windows::Win32::System::RemoteDesktop::ProcessIdToSessionId;
use windows::Win32::System::Threading::TerminateProcess;

use super::{Server, go_pids};
use crate::{logf, session};

/// WINDOW_CHECK_TIMEOUT is how long the service waits for `aba window-check`
/// before it takes the answer as unknown (which never counts as "hidden").
const WINDOW_CHECK_TIMEOUT: Duration = Duration::from_millis(1500);

#[derive(Default, Deserialize)]
struct Answer {
    #[serde(default)]
    visible: Option<bool>,
    #[serde(default)]
    windows: i64,
    #[serde(default)]
    error: String,
}

impl Server {
    /// visible_window asks, in the session pids run in, whether any of them
    /// has a window the person can see: a service in session 0 can't see the
    /// windows of another session, so `aba window-check` runs there, as
    /// SYSTEM, and says.
    pub(super) fn visible_window(&self, pids: &[u32]) -> (bool, bool) {
        let Some(&first) = pids.first() else {
            return (false, false);
        };
        let mut sid = 0u32;
        // SAFETY: valid out pointer.
        if unsafe { ProcessIdToSessionId(first, &mut sid) }.is_err() || sid == 0 {
            return (false, false);
        }
        let ps: Vec<String> = pids.iter().map(u32::to_string).collect();
        let mut args = vec!["window-check"];
        args.extend(ps.iter().map(String::as_str));
        let mut h = match session::start_system(sid, &self.cli_exe, &args) {
            Ok(h) => h,
            Err(e) => {
                logf!(self.log, "window check in session {sid}: {e:#}");
                return (false, false);
            }
        };
        drop(h.r#in.take());
        let (tx, rx) = mpsc::channel();
        match h.out.try_clone() {
            Ok(out) => {
                thread::spawn(move || {
                    let mut de = serde_json::Deserializer::from_reader(out);
                    let _ = tx.send(Answer::deserialize(&mut de).unwrap_or_default());
                });
            }
            Err(e) => logf!(self.log, "window check in session {sid}: {e}"),
        }
        match rx.recv_timeout(WINDOW_CHECK_TIMEOUT) {
            Ok(a) => {
                h.stop();
                let Some(v) = a.visible else {
                    logf!(
                        self.log,
                        "window check in session {sid}: no answer ({})",
                        a.error
                    );
                    return (false, false);
                };
                logf!(
                    self.log,
                    "window check in session {sid}: {} window(s) on screen for pids {}",
                    a.windows,
                    go_pids(pids)
                );
                (v, true)
            }
            Err(_) => {
                // SAFETY: the helper's own process handle.
                let _ = unsafe { TerminateProcess(h.process(), 1) };
                h.stop();
                logf!(
                    self.log,
                    "window check in session {sid}: no answer within {WINDOW_CHECK_TIMEOUT:?}"
                );
                (false, false)
            }
        }
    }
}
