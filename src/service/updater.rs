//! Automatic updates and the end of learning mode (Go: updater.go).

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::process::Command;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use chrono::Local;

use super::service_windows::detach;
use super::{Flag, Server, version};
use crate::{config, gojson, logf, notify, session};

// The module `update` is being ported alongside this one: each use of it goes
// through one of these, to be replaced when it's merged.

/// TODO(merge update): crate::update::updatable(v)
fn update_updatable(_v: &str) -> bool {
    false
}

/// The tag of the latest release.
/// TODO(merge update): crate::update::latest(cancel /* 15 min timeout */) -> Release; keep the
/// Release for update_download, which needs all of it.
fn update_latest(_cancel: &AtomicBool) -> anyhow::Result<String> {
    anyhow::bail!("update not merged yet")
}

/// TODO(merge update): crate::update::newer(current, tag)
fn update_newer(_current: &str, _tag: &str) -> bool {
    false
}

/// The downloaded, verified executable.
/// TODO(merge update): crate::update::download(cancel, &rel, &crate::update::dir())
fn update_download(_cancel: &AtomicBool, _tag: &str) -> anyhow::Result<String> {
    anyhow::bail!("update not merged yet")
}

/// TODO(merge update): crate::update::cleanup(keep)
fn update_cleanup(_keep: &str) {}

/// Go's `rand.N(max)`.
fn rand_n(max: Duration) -> Duration {
    let r = RandomState::new().build_hasher().finish();
    Duration::from_nanos(r % (max.as_nanos() as u64).max(1))
}

fn record_update(latest: &str, result: &str) {
    let _ = config::update_state(|st| {
        let u = st.update.get_or_insert_with(Default::default);
        u.last_check = Some(Local::now());
        if !latest.is_empty() {
            u.latest = latest.to_string();
        }
        u.last_result = result.to_string();
        Ok(())
    });
}

impl Server {
    /// update_loop checks for a new signed release a few minutes after
    /// start, then about once a day, when the user turned automatic updates on.
    pub(super) fn update_loop(&self, ctx: &Flag) {
        let mut wait = Duration::from_secs(5 * 60) + rand_n(Duration::from_secs(15 * 60));
        while !ctx.wait(wait) {
            self.safe("update check", || self.check_for_update(ctx));
            wait = Duration::from_secs(24 * 3600) + rand_n(Duration::from_secs(2 * 3600));
        }
    }

    /// learning_check announces, once, that learning mode has ended (only
    /// when it actually changes something, i.e. non-critical readers have
    /// responses).
    pub(super) fn learning_check(&self) {
        let Some(cfg) = self.cfg() else {
            return;
        };
        let Some(until) = cfg.learning_until else {
            return;
        };
        if cfg.learning(Local::now()) || !cfg.learning_matters() {
            return;
        }
        let Ok(st) = config::load_state() else {
            return;
        };
        if st.learning_notice == Some(until) {
            return;
        }
        if Local::now() - until > chrono::Duration::days(7) {
            // Ended long ago (service was off): just record it, no stale toast.
        } else {
            let env = notify::Envelope {
                learning_ended: true,
                trusted: cfg.ignore.len() as i64,
                ..Default::default()
            };
            let note = gojson::marshal(&env).unwrap_or_default();
            let (n, err) =
                session::launch_with_input(&self.cli_exe, Some(note.as_bytes()), &["notify"]);
            if err.is_some() || n == 0 {
                return; // nobody signed in yet: try again at the next check
            }
        }
        let _ = config::update_state(|st| {
            st.learning_notice = Some(until);
            Ok(())
        });
        logf!(
            self.log,
            "learning mode ended ({}); user notified",
            until.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        );
    }

    fn check_for_update(&self, ctx: &Flag) {
        let on = self.cfg().is_some_and(|c| c.auto_update);
        if !on || !update_updatable(version()) {
            return;
        }
        // Never touch the install while something is frozen or the PC is
        // isolated: a restart in the middle of an incident is the last thing
        // you want.
        if let Ok(st) = config::load_state()
            && (st.isolation.is_some() || !st.frozen.is_empty())
        {
            logf!(self.log, "update check skipped: an incident is in progress");
            return;
        }
        let tag = match update_latest(ctx.atomic()) {
            Ok(t) => t,
            Err(e) => {
                logf!(self.log, "update check: {e:#}");
                record_update("", &format!("check failed: {e:#}"));
                return;
            }
        };
        if !update_newer(version(), &tag) {
            record_update(&tag, "up to date");
            return;
        }
        logf!(
            self.log,
            "update: {tag} is available (running {}); downloading",
            version()
        );
        let exe = match update_download(ctx.atomic(), &tag) {
            Ok(exe) => exe,
            Err(e) => {
                logf!(self.log, "update: {e:#}");
                record_update(&tag, &format!("not installed: {e:#}"));
                return;
            }
        };
        update_cleanup(&exe);
        logf!(
            self.log,
            "update: {tag} verified (signature + checksum); handing over to it"
        );
        record_update(&tag, &format!("installing {tag}"));

        // The new binary stops this service, swaps the files and starts
        // itself. It must outlive us, so it runs detached.
        let mut cmd = Command::new(&exe);
        cmd.args(["update", "apply", "--file", &exe, "--from", version()]);
        detach(&mut cmd);
        if let Err(e) = cmd.spawn() {
            logf!(self.log, "update: could not start the installer: {e}");
            record_update(&tag, &format!("not installed: {e}"));
        }
    }
}
