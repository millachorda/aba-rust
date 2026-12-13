//! The clipboard bait on Windows: a helper (`aba clipboard-guard`) in each
//! session someone is using, run as SYSTEM so that what it watches can't
//! touch it. It reports clippers it catches here, over its output, and waits
//! for the engine to deal with each before letting it go (Go:
//! clipboard_windows.go).

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Write};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;

use super::{Server, lk, pending_test};
use crate::alerts::{self, BaitHit};
use crate::config::{self, TIER_CRITICAL};
use crate::detect::{Access, Op, Swap};
use crate::{clipbait, engine, gojson, logf, paths, procinfo, session};

/// A guard running in one session. Its input is shared with the thread that
/// listens to it, and closed (taken) before the guard is stopped, so the
/// guard sees the end of its input and puts the clipboard back.
pub(super) struct ClipGuard {
    h: session::Helper,
    input: Arc<Mutex<Option<File>>>,
}

impl ClipGuard {
    fn stop(self) {
        drop(lk(&self.input).take());
        self.h.stop();
    }
}

/// One line a guard writes.
#[derive(Deserialize)]
struct GuardMsg {
    #[serde(default)]
    log: String,
    #[serde(default)]
    finding: Option<clipbait::Finding>,
    #[serde(default)]
    test: Option<clipbait::TestResult>,
}

impl Server {
    /// clipboard_bait makes sure a clipboard guard runs in every active
    /// session when on is true, and none when it's false. It's called on
    /// every reload and every minute, as people log on and off.
    pub(super) fn clipboard_bait(self: &Arc<Self>, on: bool) {
        let mut running = lk(&self.clip_guards);
        let mut want = HashSet::new();
        if on {
            self.ensure_clipboard_seed();
            match session::active_sessions() {
                Ok(ids) => want.extend(ids),
                Err(e) => logf!(self.log, "clipboard bait: listing sessions: {e:#}"),
            }
        }
        let ids: Vec<u32> = running.keys().copied().collect();
        for id in ids {
            if (!want.contains(&id) || running[&id].h.exited())
                && let Some(g) = running.remove(&id)
            {
                g.stop(); // it puts the clipboard back before it goes
            }
        }
        for id in want {
            if running.contains_key(&id) {
                continue;
            }
            let mut h = match session::start_system(id, &self.cli_exe, &["clipboard-guard"]) {
                Ok(h) => h,
                Err(e) => {
                    let e = format!("{e:#}");
                    if self.once(
                        &format!("clipguard|{id}|{e}"),
                        Duration::from_secs(6 * 3600),
                    ) {
                        logf!(
                            self.log,
                            "clipboard bait: starting the guard in session {id}: {e}"
                        );
                    }
                    continue;
                }
            };
            logf!(
                self.log,
                "clipboard bait: guarding session {id} (pid {})",
                h.pid
            );
            let input = Arc::new(Mutex::new(h.r#in.take()));
            match h.out.try_clone() {
                Ok(out) => {
                    let input = input.clone();
                    self.go("clipboard guard", move |s| {
                        s.listen_clip_guard(id, out, &input)
                    });
                }
                Err(e) => logf!(self.log, "clipboard bait: session {id}: {e}"),
            }
            running.insert(id, ClipGuard { h, input });
        }
    }

    /// listen_clip_guard reads what a guard reports, until it ends.
    fn listen_clip_guard(self: &Arc<Self>, session: u32, out: File, input: &Mutex<Option<File>>) {
        // shortcut: Go's Scanner stopped at a 1 MiB line; the guard is ABA's
        // own SYSTEM helper, so lines aren't capped here.
        for line in BufReader::with_capacity(64 << 10, out).split(b'\n') {
            let Ok(mut line) = line else {
                break;
            };
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            let msg: GuardMsg = match serde_json::from_slice(&line) {
                Ok(m) => m,
                Err(_) => {
                    let mut text = String::from_utf8_lossy(&line).into_owned();
                    if text.len() > 300 {
                        let mut cut = 300;
                        while !text.is_char_boundary(cut) {
                            cut -= 1;
                        }
                        text.truncate(cut);
                        text.push('…');
                    }
                    logf!(self.log, "clipboard guard (session {session}): {text}");
                    continue;
                }
            };
            if !msg.log.is_empty() {
                logf!(self.log, "session {session}: {}", msg.log);
            }
            if let Some(t) = &msg.test {
                // For `aba clipboard test`, which is waiting for it.
                if let Ok(b) = gojson::marshal(t)
                    && let Err(e) = fs::write(paths::clipboard_test_file(), b)
                {
                    logf!(self.log, "clipboard bait: test: {e}");
                }
            }
            if let Some(f) = &msg.finding {
                self.safe("clipper", || self.on_clipper(f));
                // frozen (or not, as configured): the guard may let go
                if let Some(i) = lk(input).as_mut() {
                    let _ = writeln!(i, "done");
                }
            }
        }
    }

    /// on_clipper raises the alert for a clipper a guard caught, and responds
    /// as configured, like any critical stealer. The guard is keeping it
    /// paused meanwhile, so freezing it first isn't a race.
    fn on_clipper(&self, f: &clipbait::Finding) {
        let sw = Swap {
            coin: f.coin.to_string(),
            bait: f.bait.clone(),
            replacement: f.replacement.clone(),
            how: f.how.clone(),
            latency_ms: f.latency.as_millis() as i64,
            keyed: f.keyed,
        };
        logf!(
            self.log,
            "clipboard bait: {} bait {} swapped for {:?} in {:?} by pid {} ({})",
            f.coin,
            f.bait,
            f.replacement,
            f.latency,
            f.pid,
            f.how
        );
        if f.pid == 0 {
            if pending_test().is_some_and(|t| t.clipboard) {
                // `aba clipboard test`'s own fake clipper, most likely: the
                // test hears about it from the guard, and no alarm goes off.
                logf!(
                    self.log,
                    "clipboard bait: test: the swap wasn't pinned on a program (interrupted: {})",
                    f.interrupted
                );
                return;
            }
            // Swapped for an address, so a clipper is running, but nothing
            // could be pinned down (it was interrupted, or hides too well).
            let who: Vec<String> = f
                .suspects
                .iter()
                .map(|&pid| {
                    format!(
                        "{} (pid {pid})",
                        procinfo::image_path(pid).unwrap_or_default()
                    )
                })
                .collect();
            let mut summary = format!(
                "A program swapped the fake wallet address ABA put on the clipboard for {}, which only clippers do, but ABA couldn't tell which program it was. Until it's found, check every wallet address you paste, character by character, before you send anything.",
                f.replacement
            );
            if !who.is_empty() {
                summary += &format!(" Windows pointed at: {}.", who.join(", "));
            }
            self.eng.system_alert(
                alerts::KIND_CLIPPER,
                TIER_CRITICAL,
                "A clipper is running on this PC",
                &summary,
                vec![BaitHit {
                    id: engine::CLIPBOARD_BAIT.into(),
                    name: "Clipboard (a fake wallet address)".into(),
                    path: "the clipboard".into(),
                    access: "swap".into(),
                    time: f.time,
                }],
            );
            return;
        }
        let oa = Access {
            time: f.time,
            op: Op::Swap,
            pid: f.pid,
            swap: Some(sw),
            image: procinfo::image_path(f.pid).unwrap_or_default(),
            user_id: procinfo::user_id(f.pid).unwrap_or_default(),
            ..Default::default()
        };
        self.eng.handle_access(&oa);
    }

    /// clipboard_bait_now has every guard put a bait out right away (for `aba
    /// clipboard test`), instead of waiting for a quiet moment.
    pub(super) fn clipboard_bait_now(&self) {
        let running = lk(&self.clip_guards);
        for (id, g) in running.iter() {
            if let Some(i) = lk(&g.input).as_mut()
                && let Err(e) = writeln!(i, "bait")
            {
                logf!(
                    self.log,
                    "clipboard bait: asking the guard in session {id} for a bait: {e}"
                );
            }
        }
    }

    /// free_clipboard takes the clipboard from any of frozen that owns it, in
    /// every session (see clipbait::free_from_frozen). It waits for the
    /// helpers, which can take a few seconds: run it on its own.
    pub(super) fn free_clipboard(&self, frozen: &[u32]) {
        if frozen.is_empty() {
            return;
        }
        let Ok(ids) = session::active_sessions() else {
            return;
        };
        let pids: Vec<String> = frozen.iter().map(u32::to_string).collect();
        let mut args = vec!["clipboard-free"];
        args.extend(pids.iter().map(String::as_str));
        for id in ids {
            let mut h = match session::start_system(id, &self.cli_exe, &args) {
                Ok(h) => h,
                Err(e) => {
                    logf!(self.log, "clipboard: session {id}: {e:#}");
                    continue;
                }
            };
            drop(h.r#in.take());
            for line in BufReader::new(&h.out).lines() {
                let Ok(line) = line else {
                    break;
                };
                let line = line.trim();
                if !line.is_empty() {
                    logf!(self.log, "clipboard: session {id}: {line}");
                }
            }
            h.stop();
        }
    }

    /// ensure_clipboard_seed makes the seed the guards make bait addresses
    /// from, the first time the bait is on. (Here, not in the guards: there
    /// may be several.)
    fn ensure_clipboard_seed(&self) {
        let Ok(mut sec) = config::load_secrets() else {
            return;
        };
        if !sec.clipboard_seed.is_empty() {
            return;
        }
        sec.clipboard_seed = clipbait::new_seed()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if let Err(e) = config::save_secrets(&sec) {
            logf!(
                self.log,
                "clipboard bait: saving the seed: {e:#} (baits will be lookalikes)"
            );
        }
    }
}
