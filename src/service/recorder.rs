//! The flight recorder in the service: which real stores there are, keeping
//! them watched (through the operating system's way of doing it, in
//! service_windows.rs: watch_stores), and the autopsy that reads it after a
//! catch (Go: recorder.go).
//!
//! The recorder never raises an alert. What it notes stays in memory and is
//! only read by the autopsy of a program ABA has already caught.

use std::collections::{BTreeMap, HashSet};
use std::sync::{Arc, Weak};
use std::thread;
use std::time::Duration;

use chrono::Local;

use super::{Flag, Server, lk};
use crate::alerts::{self, Alert};
use crate::{autopsy, baits, config, gojson, logf, netrec, notify, platform, recorder, session};

const SWITCHED_OFF: &str = "it's switched off (`aba recorder on`)";

/// fmt_recorder is the flight recorder's line in the health check.
pub(super) fn fmt_recorder(st: &recorder::Status) -> String {
    if st.stores == 0 {
        return "on; ABA found none of your browsers, wallets or keys to watch".into();
    }
    format!(
        "on, watching {} of the {} places your passwords, cookies, wallets and keys are kept (it never alerts on its own)",
        st.watched,
        st.stores - st.absent
    )
}

/// The baits planted and not retired (IDs).
fn planted(st: &config::State) -> HashSet<String> {
    st.baits
        .iter()
        .filter(|(_, b)| b.status != "retired")
        .map(|(id, _)| id.clone())
        .collect()
}

impl Server {
    /// net_on starts the network record, if it isn't running.
    fn net_on(&self) {
        let mut net = lk(&self.net);
        if net.is_some() {
            return;
        }
        let ctx = Arc::new(Flag::default());
        let (c, rec, log) = (ctx.clone(), self.net_rec.clone(), self.log.clone());
        let h = thread::spawn(move || {
            loop {
                let r = netrec::watch(rec.clone(), c.atomic(), &|a| log.printf(a));
                if c.is_set() {
                    return;
                }
                if let Err(e) = &r
                    && e.chain().any(|x| x.is::<platform::Unsupported>())
                {
                    return;
                }
                logf!(
                    log,
                    "network record: {}; trying again in a minute",
                    super::go_err(&r)
                );
                if c.wait(Duration::from_secs(60)) {
                    return;
                }
            }
        });
        *net = Some((ctx, h));
    }

    /// net_off stops the network record.
    pub(super) fn net_off(&self, why: &str) {
        let stop = lk(&self.net).take();
        if let Some((ctx, h)) = stop {
            ctx.set();
            let _ = h.join();
            self.net_rec.stopped(Local::now(), why);
        }
    }

    /// sync_recorder works out the real stores again and makes sure they're
    /// watched. It runs after every reload and health check, in the
    /// background: putting watches on folders can take a moment (on Windows,
    /// an audit rule is passed on to every file in the folder).
    pub(super) fn sync_recorder(self: &Arc<Self>, st: &config::State) {
        let planted = planted(st);
        self.go("flight recorder", move |s| {
            let mut synced = lk(&s.rec_mu);
            let Some(cfg) = s.cfg() else {
                return;
            };
            if cfg.no_recorder {
                s.rec.set_stores(&[], None);
                s.watch_stores(&[]);
                s.net_off(SWITCHED_OFF);
                return;
            }
            s.net_on();
            let stores = baits::real_stores(&cfg.user, &planted);
            let w: Weak<Server> = s.me.clone();
            s.rec.set_stores(
                &stores,
                Some(Arc::new(move |p: &str| {
                    w.upgrade().is_some_and(|s| s.eng.is_bait(p).is_some())
                })),
            );
            let now = Local::now();
            let (why, gap) = s.watch_stores(&stores);
            for store in &stores {
                if store.dirs().is_empty() {
                    s.rec.absent(&store.id, now);
                } else if !s.rec_why.is_empty() {
                    s.rec.not_watching(&store.id, now, &s.rec_why);
                } else if let Some(w) = why.get(&store.id) {
                    s.rec.not_watching(&store.id, now, w);
                } else {
                    if let (Some(g), Some(since)) = (gap.get(&store.id), *synced) {
                        // Opens between the last check and now may have been
                        // missed: the watch ends there, and starts again now.
                        s.rec.not_watching(&store.id, since, g);
                    }
                    s.rec.watching(&store.id, store.resolve().len() as i64, now);
                }
            }
            *synced = Some(now);
            s.rec.prune();
        });
    }

    /// recorder_health says how the recorder is doing, for `aba doctor`.
    pub(super) fn recorder_health(&self, add: &mut dyn FnMut(&str, bool, &str)) {
        let Some(cfg) = self.cfg() else {
            return;
        };
        if cfg.no_recorder {
            add(
                "Flight recorder",
                true,
                "off (`aba recorder on` to switch it on): after a catch, ABA can't say whether the program had been at your real data",
            );
            return;
        }
        if !self.rec_why.is_empty() {
            add("Flight recorder", false, &self.rec_why);
            return;
        }
        let st = self.rec.status();
        add(
            "Flight recorder",
            st.stores == 0 || st.watched > 0,
            &fmt_recorder(&st),
        );
        let ns = self.net_rec.status();
        if ns.running {
            add(
                "Network record",
                true,
                &format!(
                    "on since {}: notes which programs send data off this {}, so after a catch ABA can say whether anything left (it never alerts on its own)",
                    ns.since.map(super::jan2).unwrap_or_default(),
                    platform::PC
                ),
            );
        } else {
            add(
                "Network record",
                false,
                &format!(
                    "not running: {}. After a catch, ABA can't say whether anything left this {}",
                    ns.why,
                    platform::PC
                ),
            );
        }
    }

    /// autopsy is engine::Ops::autopsy.
    pub(super) fn autopsy(&self, mut c: autopsy::Case) -> Option<alerts::Autopsy> {
        let cfg = self.cfg()?;
        c.user = cfg.user.clone();
        let st = config::load_state().ok();
        c.bait_files = BTreeMap::new();
        if let Some(st) = &st {
            for bs in st.baits.values() {
                for f in &bs.files {
                    c.bait_files.insert(f.path.clone(), bs.name.clone());
                }
            }
        }
        c.stores = self.rec.stores();
        if c.stores.is_empty()
            && let Some(st) = &st
        {
            c.stores = baits::real_stores(&cfg.user, &planted(st));
        }
        let mut h = autopsy::system_hooks(!cfg.no_memory_image);
        let (rec, off, why) = (self.rec.clone(), cfg.no_recorder, self.rec_why.clone());
        h.recorder = Some(Arc::new(move |q| {
            let res = rec.query(q);
            if off {
                return (res, SWITCHED_OFF.into());
            }
            (res, why.clone())
        }));
        let net = self.net_rec.clone();
        h.network = Some(Arc::new(move |q| {
            let res = net.query(q);
            (
                res,
                if off {
                    SWITCHED_OFF.into()
                } else {
                    String::new()
                },
            )
        }));
        h.settle = super::service_windows::SETTLE;
        let log = self.log.clone();
        h.logf = Some(Arc::new(move |a| log.printf(a)));
        Some(autopsy::run(c, &h))
    }

    /// notify_autopsy tells the person, on the desktop and the phone, that
    /// the caught program had read real data, and what to do first.
    pub(super) fn notify_autopsy(&self, a: &Alert) {
        let env = notify::Envelope {
            alert: Some(a.clone()),
            autopsy: true,
            ..Default::default()
        };
        if let Ok(b) = gojson::marshal(&env)
            && let (_, Some(e)) =
                session::launch_with_input(&self.cli_exe, Some(b.as_bytes()), &["notify"])
        {
            logf!(self.log, "desktop notify (autopsy): {e:#}");
        }
        let (sec, dial) = {
            let g = lk(&self.mu);
            (g.secrets.clone(), g.dial.clone())
        };
        let Some(sec) = sec.filter(|s| s.phone.enabled()) else {
            return;
        };
        let msg = notify::from_autopsy(a);
        let (id, log) = (a.id.clone(), self.log.clone());
        thread::spawn(move || {
            let snd = notify::new_sender(sec.phone, dial);
            let sent =
                crate::httpx::with_deadline(None, Duration::from_secs(30), |c| snd.send(c, msg));
            if let Err(e) = sent {
                logf!(log, "phone alert (autopsy) failed for {id}: {e:#}");
            }
        });
    }
}
