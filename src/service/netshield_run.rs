//! NetShield in the service (Go: the netShield* methods of service): keeps
//! the resolver, its DNS listener and Windows' rule in step with the config.
//!
//! Go keeps one DNS listener for the miner trap and NetShield. Here, while
//! the miner trap answers DNS on 127.97.98.97:53, NetShield doesn't listen
//! itself: the trap hands it every question that isn't for a pool.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};

use super::{Server, lk};
use crate::config::Config;
use crate::netshield::{self as ns, Resolver};
use crate::{logf, notify};

/// Go's shield* package globals, under shieldMu.
#[derive(Default)]
struct Shield {
    r: Option<Arc<Resolver>>,
    last_ids: Option<Vec<String>>,
    last_index_mod: Option<std::time::SystemTime>,
    last_stamp: String,
    engaged: bool,
    why_off: String,
    last_check: Option<Instant>,
    last_check_ok: bool,
    check_fails: u32,
    retry_at: Option<DateTime<Local>>,
    check_running: bool,
    conflict_off: bool,
    watch: Option<Arc<AtomicBool>>,
}

/// The DNS listener and why it last failed (Go: dnsMu, dnsSrv, dnsErr).
#[derive(Default)]
struct Dns {
    srv: Option<Arc<ns::Server>>,
    err: String,
}

static SHIELD: Mutex<Option<Shield>> = Mutex::new(None);
static DNS: Mutex<Option<Dns>> = Mutex::new(None);
static FETCHING: AtomicBool = AtomicBool::new(false);
/// The resolver the listener asks (Go: dnsResolver).
static RESOLVER: Mutex<Option<Arc<Resolver>>> = Mutex::new(None);

fn shield() -> MutexGuard<'static, Option<Shield>> {
    SHIELD.lock().unwrap_or_else(PoisonError::into_inner)
}

fn dns() -> MutexGuard<'static, Option<Dns>> {
    DNS.lock().unwrap_or_else(PoisonError::into_inner)
}

fn resolver() -> Option<Arc<Resolver>> {
    RESOLVER
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .clone()
}

fn set_resolver(r: Option<Arc<Resolver>>) {
    *RESOLVER.lock().unwrap_or_else(PoisonError::into_inner) = r;
}

const MSG_NOT_REACHED: &str = "lookups through the system didn't reach it (see the service log)";

/// shieldWanted reads the config from disk.
fn shield_wanted() -> bool {
    crate::config::load_config()
        .is_ok_and(|c| c.net_shield.on && !c.net_shield.categories.is_empty())
}

impl Server {
    /// net_shield puts NetShield in step with cfg; called on every reload
    /// and every minute.
    pub(super) fn net_shield(self: &Arc<Self>, cfg: &Config) {
        let c = &cfg.net_shield;
        if c.on && !c.categories.is_empty() {
            // Go's listener is already up here (the miner trap's step starts
            // it); without it the self check below would fail and be cached.
            self.dns_listen(true);
            ns::conflict(); // warms its cache outside the lock, as Go
        }
        let mut g = shield();
        let st = g.get_or_insert_with(Shield::default);
        if !c.on || c.categories.is_empty() {
            self.shield_off_locked(st, "off");
            self.dns_listen(false);
            return;
        }
        if st.r.is_none() {
            let r = Arc::new(Resolver::new(ns::self_ip()));
            if let Ok(up) = ns::discover() {
                r.set_upstreams(&up);
            }
            if let Some(v) = ns::load_stats() {
                r.stats.restore(&v);
            }
            st.r = Some(r);
        }
        let r = st.r.clone().expect("set above");
        set_resolver(Some(r.clone()));
        if std::fs::metadata(ns::forget_file()).is_ok() {
            r.stats.clear();
            let _ = std::fs::remove_file(ns::forget_file());
            save_stats_locked(st);
        }
        r.set_on(true);
        r.set_allow(&c.allow);
        r.set_paused(c.paused_until.map_or(0, |t| t.timestamp()));
        if let Some(sec) = lk(&self.mu).secrets.clone() {
            ns::protect(&notify::new_sender(sec.phone.clone(), None).hosts());
        }

        let ids: Vec<String> = ns::categories()
            .iter()
            .filter(|k| c.categories.iter().any(|x| x == k.id))
            .map(|k| k.id.to_string())
            .collect();
        let mt = std::fs::metadata(ns::index_file())
            .and_then(|m| m.modified())
            .ok();
        let stamp = ns::lists_stamp(&ids);
        let reload =
            st.last_ids.as_ref() != Some(&ids) || stamp != st.last_stamp || r.set().is_none();
        if reload {
            let (set, _missing) = ns::load_set(&ids);
            logf!(
                self.log,
                "netshield: {} names blocked ([{}]); {:.1} MB",
                set.len(),
                ids.join(" "),
                set.bytes() as f64 / 1e6
            );
            r.set_set(Some(Arc::new(set)));
            st.last_stamp = stamp;
        }
        if reload || mt != st.last_index_mod {
            ns::set_route_tlds(&ns::route_tlds(&ids, 240).0);
            st.last_ids = Some(ids.clone());
            st.last_index_mod = mt;
        }
        self.fetch_lists(&ids);
        if st.watch.is_none() {
            let stop = Arc::new(AtomicBool::new(false));
            st.watch = Some(stop.clone());
            let s = self.clone();
            thread::spawn(move || s.watch_upstreams(&stop));
        }
        let at = self.dns_listen(true);
        self.engage_locked(st, at);
    }

    fn fetch_lists(self: &Arc<Self>, ids: &[String]) {
        let idx = ns::load_index();
        let now = Local::now();
        let due = ns::list::sources_of(ids).iter().any(|s| {
            ns::due(&idx.sources.get(&s.id).cloned().unwrap_or_default(), now)
                || !ns::have_list(&s.id)
        });
        if !due || FETCHING.swap(true, Ordering::SeqCst) {
            return;
        }
        let (s, ids) = (self.clone(), ids.to_vec());
        thread::spawn(move || {
            let log = s.log.clone();
            let logf = move |m: String| logf!(log, "{m}");
            let (n, r) = crate::httpx::with_deadline(None, Duration::from_secs(15 * 60), |c| {
                ns::update(c, &ids, false, Some(&logf))
            });
            FETCHING.store(false, Ordering::SeqCst);
            if let Err(e) = r
                && s.once(
                    &format!("netshield-fetch|{e:#}"),
                    Duration::from_secs(6 * 3600),
                )
            {
                logf!(s.log, "netshield: lists: {e:#}");
            }
            if n > 0
                && let Some(cfg) = s.cfg()
            {
                s.net_shield(&cfg);
            }
        });
    }

    fn engage_locked(self: &Arc<Self>, st: &mut Shield, at: Option<String>) {
        let Some(r) = st.r.clone() else {
            return;
        };
        let up = r.upstreams();
        st.conflict_off = false;
        let why = if at.is_none() {
            let e = dns().as_ref().map(|d| d.err.clone()).unwrap_or_default();
            format!(
                "its DNS listener couldn't start on {} port 53 ({e})",
                ns::SELF_ADDR
            )
        } else if r.set().is_none_or(|s| s.is_empty()) {
            "its block lists aren't downloaded yet".into()
        } else if up.default.is_empty() {
            "no DNS server is known for this network yet".into()
        } else if let Some(t) = st.retry_at.filter(|t| Local::now() < *t) {
            format!(
                "lookups through the system didn't reach it; it tries again at {}",
                t.format("%H:%M")
            )
        } else {
            let w = ns::conflict();
            st.conflict_off = !w.is_empty();
            w
        };
        if !why.is_empty() {
            self.disengage_locked(st, &why);
            return;
        }
        let addrs: Vec<_> = up.default.iter().map(|a| a.ip()).collect();
        let changed = match ns::engage(&addrs) {
            Ok(c) => c,
            Err(e) => {
                self.disengage_locked(st, &format!("couldn't switch it on: {e:#}"));
                return;
            }
        };
        if changed || !st.engaged {
            logf!(
                self.log,
                "netshield: lookups now go through NetShield (then to {})",
                go_addrs(&up.default)
            );
            st.last_check = None;
        }
        st.engaged = true;
        st.why_off.clear();
        let stale = st
            .last_check
            .is_none_or(|t| t.elapsed() > Duration::from_secs(300));
        if (stale || !st.last_check_ok) && !st.check_running {
            st.check_running = true;
            let s = self.clone();
            thread::spawn(move || s.check_path());
        }
    }

    fn disengage_locked(&self, st: &mut Shield, why: &str) {
        if why != st.why_off
            && self.once(&format!("netshield-why|{why}"), Duration::from_secs(3600))
        {
            logf!(self.log, "netshield: not filtering: {why}");
        }
        st.why_off = why.to_string();
        match ns::disengage() {
            Ok(false) => {}
            r => logf!(
                self.log,
                "netshield: lookups go straight to this PC's DNS servers again ({})",
                go_err(&r)
            ),
        }
        st.engaged = false;
    }

    fn shield_off_locked(&self, st: &mut Shield, why: &str) {
        if let Some(w) = st.watch.take() {
            w.store(true, Ordering::SeqCst);
        }
        st.why_off = why.to_string();
        match ns::disengage() {
            Ok(false) => {}
            r => logf!(self.log, "netshield: switched out ({})", go_err(&r)),
        }
        st.engaged = false;
        if let Some(r) = &st.r {
            r.set_on(false);
            save_stats_locked(st);
            st.r = None;
            set_resolver(None);
            st.last_ids = None;
            logf!(self.log, "netshield: off");
        }
    }

    /// check_path looks the check name up the way every program does; if it
    /// doesn't come back as NetShield's address 3 times running, NetShield
    /// stands back for 30 minutes.
    fn check_path(self: &Arc<Self>) {
        let mut ok = false;
        let mut res = String::new();
        for i in 0..3 {
            if ok {
                break;
            }
            if i > 0 {
                thread::sleep(Duration::from_secs(1));
            }
            // shortcut: std's lookup has no 5 s timeout as Go's context gives
            match std::net::ToSocketAddrs::to_socket_addrs(&(ns::CHECK_NAME, 0)) {
                Ok(a) => {
                    let ips: Vec<String> = a.map(|x| x.ip().to_string()).collect();
                    ok = ips.iter().any(|x| x == ns::SELF_ADDR);
                    res = format!("[{}], <nil>", ips.join(" "));
                }
                Err(e) => res = format!("[], {e}"),
            }
        }
        let mut g = shield();
        let Some(st) = g.as_mut() else {
            return;
        };
        st.check_running = false;
        st.last_check = Some(Instant::now());
        st.last_check_ok = ok;
        if ok {
            st.check_fails = 0;
            return;
        }
        st.check_fails += 1;
        logf!(
            self.log,
            "netshield: a lookup through the system didn't reach NetShield ({res}); try {} of 3",
            st.check_fails
        );
        if st.check_fails >= 3 && st.engaged {
            st.retry_at = Some(Local::now() + chrono::Duration::minutes(30));
            st.check_fails = 0;
            self.disengage_locked(st, MSG_NOT_REACHED);
        }
    }

    fn watch_upstreams(self: &Arc<Self>, stop: &AtomicBool) {
        while !stop.load(Ordering::SeqCst) {
            let up = ns::discover();
            ns::conflict();
            {
                let mut g = shield();
                if let Some(st) = g.as_mut()
                    && st.r.is_some()
                    && !stop.load(Ordering::SeqCst)
                {
                    if st.engaged {
                        if !ns::conflict().is_empty() {
                            let at = self.dns_at();
                            self.engage_locked(st, at);
                        }
                    } else if st.conflict_off && ns::conflict().is_empty() && shield_wanted() {
                        logf!(
                            self.log,
                            "netshield: the other program's DNS setting is gone; switching back in"
                        );
                        let at = self.dns_at();
                        self.engage_locked(st, at);
                    }
                    let r = st.r.clone().expect("checked above");
                    match up {
                        Err(e) => {
                            if self.once(
                                &format!("netshield-discover|{e:#}"),
                                Duration::from_secs(3600),
                            ) {
                                logf!(self.log, "netshield: {e:#}");
                            }
                        }
                        Ok(up) if !up.default.is_empty() && up != *r.upstreams() => {
                            r.set_upstreams(&up);
                            logf!(
                                self.log,
                                "netshield: this PC's DNS servers: {}",
                                go_addrs(&r.upstreams().default)
                            );
                            if shield_wanted() {
                                let at = self.dns_at();
                                self.engage_locked(st, at);
                            }
                        }
                        Ok(_) => {}
                    }
                }
            }
            for _ in 0..25 {
                if stop.load(Ordering::SeqCst) {
                    return;
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    pub(super) fn save_shield_stats(&self) {
        if let Some(st) = shield().as_ref() {
            save_stats_locked(st);
        }
    }

    /// net_shield_stop takes Windows' rule away as the service stops.
    pub(super) fn net_shield_stop(&self) {
        let mut g = shield();
        if let Some(st) = g.as_mut() {
            if let Some(w) = st.watch.take() {
                w.store(true, Ordering::SeqCst);
            }
            match ns::disengage() {
                Ok(false) => {}
                r => logf!(
                    self.log,
                    "netshield: switched out as the service stops ({})",
                    go_err(&r)
                ),
            }
            st.engaged = false;
            save_stats_locked(st);
        }
        drop(g);
        self.dns_listen(false);
    }

    pub(super) fn net_shield_health(&self, add: &mut dyn FnMut(&str, bool, &str)) {
        let g = shield();
        let st = g.as_ref();
        match st.filter(|s| s.r.is_some()) {
            None => add("NetShield", false, "not running (see the service log)"),
            Some(s) if !s.engaged => {
                add("NetShield", false, &format!("not filtering: {}", s.why_off))
            }
            Some(s) if !s.last_check_ok && s.last_check.is_some() => add(
                "NetShield",
                false,
                "lookups through the system don't reach it yet",
            ),
            Some(s) => {
                let r = s.r.as_ref().expect("filtered");
                let n = r.set().map_or(0, |x| x.len());
                let v = r.stats.snapshot();
                add(
                    "NetShield",
                    true,
                    &format!(
                        "{n} names blocked; {} lookups blocked today",
                        v.blocked_total
                    ),
                );
            }
        }
    }

    /// dns_listen starts (or stops) the DNS listener; where it listens, or None.
    fn dns_listen(&self, want: bool) -> Option<String> {
        let mut g = dns();
        let d = g.get_or_insert_with(Dns::default);
        if !want {
            crate::minertrap::set_fallback(None);
            if let Some(srv) = d.srv.take() {
                srv.stop();
                logf!(self.log, "DNS listener on {}: closed", ns::SELF_ADDR);
            }
            return None;
        }
        let handle: ns::server::Handler = Arc::new(|q: &[u8], tcp: bool| match resolver() {
            Some(r) => r.handle(q, tcp),
            None => ns::resolver::refuse_with(q, 5),
        });
        crate::minertrap::set_fallback(Some(handle.clone()));
        if d.srv.is_none() {
            if let Some(at) = crate::minertrap::dns_at() {
                // The miner trap holds the port and passes NetShield's questions on.
                d.err.clear();
                return Some(at);
            }
            if self.cfg().is_some_and(|c| c.miner_trap) {
                // The trap is about to take the port: NetShield goes through it.
                return None;
            }
            let log = self.log.clone();
            let srv = ns::Server::new(
                ns::self_ip(),
                53,
                handle,
                Some(Arc::new(move |m: String| logf!(log, "{m}"))),
            );
            if let Err(e) = srv.start() {
                let e = e.to_string();
                if e != d.err {
                    logf!(self.log, "DNS listener on {} port 53: {e}", ns::SELF_ADDR);
                }
                d.err = e;
                return None;
            }
            d.err.clear();
            logf!(
                self.log,
                "DNS listener on {}",
                srv.addr_port().map(|a| a.to_string()).unwrap_or_default()
            );
            d.srv = Some(Arc::new(srv));
        }
        d.srv
            .as_ref()
            .and_then(|s| s.addr_port())
            .map(|a| a.to_string())
    }

    fn dns_at(&self) -> Option<String> {
        let own = dns()
            .as_ref()
            .and_then(|d| d.srv.as_ref()?.addr_port())
            .map(|a| a.to_string());
        own.or_else(crate::minertrap::dns_at)
    }
}

fn save_stats_locked(st: &Shield) {
    let Some(r) = &st.r else {
        return;
    };
    if !r.stats.take_dirty() {
        return;
    }
    let _ = ns::save_stats(&r.stats.snapshot());
}

/// Go's %v of a []netip.AddrPort.
fn go_addrs(a: &[std::net::SocketAddr]) -> String {
    let v: Vec<String> = a.iter().map(|x| x.to_string()).collect();
    format!("[{}]", v.join(" "))
}

/// Go's %v of an error that may be nil.
fn go_err<T>(r: &anyhow::Result<T>) -> String {
    match r {
        Ok(_) => "<nil>".into(),
        Err(e) => format!("{e:#}"),
    }
}
