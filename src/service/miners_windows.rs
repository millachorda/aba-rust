//! The miner trap on Windows (module minertrap): the service runs the DNS
//! responder and the fake pool, keeps the redirect in place, and hands each
//! program caught logging in to mine to the engine (Go: miners_windows.go).

use std::fs;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::thread;
use std::time::Duration;

use super::{Server, lk, pending_test, version};
use crate::alerts::{self, BaitHit};
use crate::config::TIER_CRITICAL;
use crate::detect::{Access, Mine, Op};
use crate::{engine, logf, minertrap, platform, procinfo};

/// What the service keeps about the trap (Go's `miners` global).
#[derive(Default)]
pub(super) struct Miners {
    trap: Option<Arc<minertrap::Trap>>,
    /// why the list of pools couldn't be read, last time
    list_err: Option<String>,
}

const HOUR: Duration = Duration::from_secs(3600);
const SIX_HOURS: Duration = Duration::from_secs(6 * 3600);

/// TODO(merge update): crate::update::updatable(v)
fn update_updatable(_v: &str) -> bool {
    false
}

/// TODO(merge update): crate::update::pools(&cancel /* 2 min timeout */, tag)
fn update_pools(_tag: &str) -> anyhow::Result<Vec<u8>> {
    anyhow::bail!("update not merged yet")
}

/// fetch_pools downloads this version's list of mining pools and installs it.
fn fetch_pools() -> anyhow::Result<()> {
    let b = update_pools(version())?;
    minertrap::parse_pools(&b)?;
    let tmp = format!("{}.part", minertrap::pools_file());
    fs::write(&tmp, &b)?;
    fs::rename(&tmp, minertrap::pools_file())?;
    Ok(())
}

impl Server {
    /// miner_trap makes the trap run when on is true, and takes it away (the
    /// redirect too) when it's false. It's called on every reload and every
    /// minute, so a redirect that was removed, or a listener that couldn't
    /// start, is put right.
    pub(super) fn miner_trap(self: &Arc<Self>, on: bool) {
        let mut m = lk(&self.miners);
        if !on {
            if let Some(t) = m.trap.take() {
                t.stop();
                logf!(self.log, "miner trap: off");
            }
            let (n, r) = minertrap::remove();
            if n > 0 || r.is_err() {
                logf!(
                    self.log,
                    "miner trap: removed {n} redirect rule(s) ({})",
                    super::go_err(&r)
                );
            }
            return;
        }
        let listed = self.load_pools(&mut m);
        if m.trap.is_none() {
            let mut t = minertrap::Trap::new(minertrap::ADDR_IP, 53, minertrap::PORTS.to_vec());
            let w = self.me.clone();
            t.on_catch = Some(Box::new(move |c| {
                if let Some(s) = w.upgrade() {
                    s.on_miner(c);
                }
            }));
            let w = self.me.clone();
            t.on_query = Some(Box::new(move |q: minertrap::Query| {
                if let Some(s) = w.upgrade()
                    && !q.pool.is_empty()
                    && s.once(&format!("miner-lookup|{}", q.name), HOUR)
                {
                    logf!(
                        s.log,
                        "miner trap: {} was looked up (sent to the fake pool)",
                        q.name
                    );
                }
            }));
            let l = self.log.clone();
            t.logf = Some(Box::new(move |a| l.printf(a)));
            let t = Arc::new(t);
            match t.start() {
                Err(e) => {
                    let e = format!("{e:#}");
                    if self.once(&format!("miner-start|{e}"), SIX_HOURS) {
                        logf!(self.log, "miner trap: can't start: {e}");
                    }
                }
                Ok(()) => {
                    let st = t.status();
                    logf!(
                        self.log,
                        "miner trap: on: DNS at {}, fake pool on {} ports",
                        st.dns,
                        st.pool.len()
                    );
                    if !st.failed.is_empty() {
                        logf!(
                            self.log,
                            "miner trap: couldn't listen on: {}",
                            st.failed.join("; ")
                        );
                    }
                    m.trap = Some(t);
                }
            }
        }
        if !listed {
            return; // the redirect stays as it is until there's a list to check it against
        }
        match minertrap::apply() {
            Err(e) => {
                let e = format!("{e:#}");
                if self.once(&format!("miner-nrpt|{e}"), SIX_HOURS) {
                    logf!(self.log, "miner trap: redirect: {e}");
                }
            }
            Ok(true) => logf!(
                self.log,
                "miner trap: {} pool names now lead to the fake pool",
                minertrap::pools().len()
            ),
            Ok(false) => {}
        }
    }

    /// load_pools reads the list of mining pools installed next to ABA, and
    /// says whether there was one. Without it (an update from a version that
    /// had the list built in, or an install from the bare exe), the trap goes
    /// on with the names its redirect already sends to it, and the service
    /// fetches the list of its own release, checked against the release's
    /// signed checksums.
    fn load_pools(self: &Arc<Self>, m: &mut Miners) -> bool {
        match minertrap::load_pools() {
            Ok(_) => {
                m.list_err = None;
                return true;
            }
            Err(e) => {
                let e = format!("{e:#}");
                if self.once(&format!("miner-pools|{e}"), SIX_HOURS) {
                    logf!(self.log, "miner trap: {e}");
                }
                m.list_err = Some(e);
            }
        }
        if minertrap::pools().is_empty() {
            let old = minertrap::installed_pools();
            if !old.is_empty() {
                minertrap::set_pools(&old);
                logf!(
                    self.log,
                    "miner trap: answering for the {} pool names already in the redirect until the list is back",
                    old.len()
                );
            }
        }
        if update_updatable(version())
            && self.once("miner-pools-fetch", HOUR)
            && self
                .miners_fetching
                .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            let s = self.clone();
            thread::spawn(move || {
                let r = fetch_pools();
                s.miners_fetching.store(false, Ordering::SeqCst);
                match r {
                    Err(e) => logf!(
                        s.log,
                        "miner trap: fetching the list of mining pools of {}: {e:#}",
                        version()
                    ),
                    Ok(()) => logf!(
                        s.log,
                        "miner trap: fetched the list of mining pools of {} (signature and checksum verified)",
                        version()
                    ),
                }
            });
        }
        false
    }

    /// miner_trap_stop stops listening as the service stops. The redirect
    /// stays: until the service is back, pool names lead nowhere.
    pub(super) fn miner_trap_stop(&self) {
        if let Some(t) = lk(&self.miners).trap.take() {
            t.stop();
        }
    }

    /// on_miner reports a program caught logging in to mine. The fake pool
    /// holds its connection meanwhile and gives it nothing to do.
    fn on_miner(&self, c: minertrap::Catch) {
        let _one = lk(&self.miners_caught);
        let (pool, sure) = c.pool();
        let m = Mine {
            pool: pool.clone(),
            pool_sure: sure,
            port: i32::from(c.server.port()),
            tls: c.tls,
            method: c.login.method.clone(),
            wallet: c.login.wallet.clone(),
            pass: c.login.pass.clone(),
            agent: c.login.agent.clone(),
            algo: c.login.algo.clone(),
        };
        let (pid, err) = match procinfo::conn_owner(c.client, c.server) {
            Ok(p) => (p, Ok(())),
            Err(e) => (0, Err(e)),
        };
        logf!(
            self.log,
            "miner trap: {} logged in to mine (pid {pid}, pool {pool:?}, port {}, tls {}, wallet {:?}, agent {:?})",
            c.client,
            m.port,
            c.tls,
            m.wallet,
            m.agent
        );
        if pid == std::process::id() {
            return;
        }
        if pid == 0 {
            if pending_test().is_some_and(|t| t.miner) {
                logf!(
                    self.log,
                    "miner trap: test: the login wasn't pinned on a program ({})",
                    super::go_err(&err)
                );
                return;
            }
            // Gone already, between its login and the look-up.
            let mut summary = format!(
                "A program logged in to mine cryptocurrency at ABA's fake mining pool, but it was gone before ABA could tell which one it was. A miner is running on this {}.",
                platform::PC
            );
            if !m.wallet.is_empty() {
                summary += &format!(" The wallet it mines for: {}.", m.wallet);
            }
            self.eng.system_alert(
                alerts::KIND_MINER,
                TIER_CRITICAL,
                &format!("A crypto miner is running on this {}", platform::PC),
                &summary,
                vec![BaitHit {
                    id: engine::MINER_TRAP.into(),
                    name: engine::MINER_TRAP_NAME.into(),
                    path: engine::mine_place(Some(&m)),
                    access: "mine".into(),
                    time: Some(c.time),
                }],
            );
            return;
        }
        let oa = Access {
            time: Some(c.time),
            op: Op::Mine,
            pid,
            mine: Some(m),
            image: procinfo::image_path(pid).unwrap_or_default(),
            user_id: procinfo::user_id(pid).unwrap_or_default(),
            ..Default::default()
        };
        self.eng.handle_access(&oa);
    }

    /// miner_health is the trap's line in the health check.
    pub(super) fn miner_health(&self, add: &mut dyn FnMut(&str, bool, &str)) {
        let (t, list_err) = {
            let m = lk(&self.miners);
            (m.trap.clone(), m.list_err.clone())
        };
        let installed = minertrap::installed();
        let expected = minertrap::expected();
        match (list_err, t) {
            (Some(e), _) => add(
                "Miner trap",
                false,
                &format!(
                    "{e} (the service fetches it again every hour; ABA-Setup.exe brings it too)"
                ),
            ),
            (None, None) => add(
                "Miner trap",
                false,
                "the fake pool isn't running (see the service log)",
            ),
            (None, Some(t)) if t.status().dns.is_empty() => add(
                "Miner trap",
                false,
                &format!(
                    "its DNS responder couldn't start on {} port 53 (something else holds it): pool names lead nowhere, but nothing is caught",
                    minertrap::ADDR
                ),
            ),
            (None, Some(_)) if installed.as_ref().ok() != Some(&expected) => add(
                "Miner trap",
                false,
                &format!(
                    "the redirect isn't fully in place ({} of {expected} rules)",
                    installed.as_ref().map_or(0, |n| *n)
                ),
            ),
            (None, Some(t)) => add(
                "Miner trap",
                true,
                &format!(
                    "{} pool names lead to the fake pool ({} ports)",
                    minertrap::pools().len(),
                    t.status().pool.len()
                ),
            ),
        }
    }
}
