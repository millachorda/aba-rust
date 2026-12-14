//! The health check (Go: health.go).

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use chrono::Local;

use super::{RETIRE_LIMIT, Server, lk, retire::app_running};
use crate::alerts::{self, BaitHit};
use crate::config::{self, HealthItem, TIER_CRITICAL, TIER_WARN};
use crate::{baits, logf, netguard, platform, procinfo};

/// Stale ends a state update that has nothing to write (see health_check).
#[derive(Debug)]
struct Stale;

impl fmt::Display for Stale {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("nothing to save")
    }
}

impl std::error::Error for Stale {}

/// A deferred system alert (Go's `raised []func()`).
type Raise<'a> = Box<dyn FnOnce() + 'a>;

impl Server {
    /// health_check keeps the tripwire armed: auditing on, baits present with
    /// their audit rules, decoys retired when the real app appears, Recent
    /// files clean.
    pub(super) fn health_check(self: &Arc<Self>, startup: bool) {
        let (cfg, sec) = {
            let g = lk(&self.mu);
            (g.cfg.clone(), g.secrets.clone())
        };
        let Some(mut cfg) = cfg else {
            return;
        };
        // Before the browsers get to a fake profile's name for one you add.
        if self.move_crowded_profiles(cfg.clone())
            && let Some(c) = self.cfg()
        {
            cfg = c;
        }
        // Decoys whose real app had them open when they were to be retired:
        // now, unless it still runs (see retire_decoy).
        let later: Vec<(String, String)> = lk(&self.mu)
            .retire_later
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        for (id, why) in later {
            self.retire_decoy(&id, &why);
        }
        let mut health: Vec<HealthItem> = Vec::new();
        let mut add = |name: &str, ok: bool, detail: &str| {
            health.push(HealthItem {
                name: name.to_string(),
                ok,
                detail: detail.to_string(),
            })
        };

        // 1. What the operating system needs switched on to notice bait reads
        // at all (on Windows, the system audit policy).
        self.detection_health(startup, &mut add);

        // 2. Baits.
        let mut retire: Vec<String> = Vec::new();
        let mut raised: Vec<Raise<'_>> = Vec::new();
        let (mut ok, mut total) = (0usize, 0usize);
        // Work on a snapshot: checking and repairing ~40 files is slow (each
        // open also passes through instant freeze), and holding the state
        // lock that long once made `aba release` time out. Results are saved
        // briefly at the end.
        let mut st = config::load_state().unwrap_or_else(|_| config::new_state());
        let mut g = baits::gen_from_persona(&st.persona);
        if let Some(sec) = &sec {
            for t in &sec.canary.tokens {
                g.canary.insert(t.kind.clone(), t.data.clone());
            }
        }
        let mut retiring = baits::recently_retired(&st, RETIRE_LIMIT);
        let ids: Vec<String> = st.baits.keys().cloned().collect();
        for id in ids {
            // Go's bs points into st: the copy is put back after each round.
            let Some(mut bs) = st.baits.get(&id).cloned() else {
                continue;
            };
            if bs.status == "retired" {
                continue;
            }
            total += 1;
            let spec = baits::spec_by_id(&cfg, &id);
            'one: {
                // A fake profile inside a real browser that the browser has now
                // taken as one of its own (it reached that profile number): out
                // of its way.
                if let Some(spec) = &spec
                    && baits::adopted(spec, &cfg.user)
                    && self.may_retire(retiring, &id, &bs.name)
                {
                    retiring += 1;
                    retire.push(id.clone());
                    let name = bs.name.clone();
                    raised.push(Box::new(move || {
                        self.eng.system_alert(
                            alerts::KIND_DECOY_RETIRED,
                            TIER_WARN,
                            &format!("Retired bait: {name}"),
                            "The browser now uses that profile folder itself, so ABA removed its fake data from it. If you didn't just create a browser profile, something else registered it, to switch this bait off.",
                            Vec::new(),
                        );
                    }));
                    break 'one;
                }
                if let Some(spec) = &spec
                    && spec.kind != baits::KIND_FILE
                {
                    let (m, genuine) = baits::installed(spec, &cfg.user);
                    if !m.is_empty() {
                        let name = bs.name.clone();
                        if !genuine {
                            // Something that looks like the app's program but
                            // isn't: the cheap way to get ABA to remove a decoy
                            // by itself. Keep it.
                            if self.once(
                                &format!("fake|{}", m.to_lowercase()),
                                Duration::from_secs(24 * 3600),
                            ) {
                                raised.push(Box::new(move || {
                                    self.eng.system_alert(
                                        alerts::KIND_TAMPER,
                                        TIER_CRITICAL,
                                        &format!("Something tried to get a decoy retired: {name}"),
                                        &format!("{m} appeared, but it isn't the genuine app (it isn't signed by its publisher). A file like that is what you'd plant to make ABA remove its fake {name} data by itself, so ABA kept the decoy. If it's a build of the app you installed yourself, remove the decoy with `aba configure`."),
                                        Vec::new(),
                                    );
                                }));
                            }
                        } else if app_running(spec) {
                            // The real app is running with the decoy's files as
                            // its own (it moved into it): retired once it has
                            // closed, not from under it. Not checked or put
                            // right meanwhile either: it's the app's to change.
                            ok += 1;
                            break 'one;
                        } else if !self.may_retire(retiring, &id, &name) {
                            // A second one within a day: refused, and said so.
                        } else {
                            retiring += 1;
                            retire.push(id.clone());
                            raised.push(Box::new(move || {
                                // A warning, so it reaches you (popup and phone): a bait is gone.
                                self.eng.system_alert(
                                    alerts::KIND_DECOY_RETIRED,
                                    TIER_WARN,
                                    &format!("Retired decoy: {name}"),
                                    &format!("The real app is now installed ({m}), so ABA removed its fake data to stay out of its way. If you didn't install it, something else did, to switch this bait off."),
                                    Vec::new(),
                                );
                            }));
                            break 'one;
                        }
                    }
                }
                if startup && let Some(spec) = &spec {
                    baits::blend(&mut bs, spec, &cfg.user, &g); // installs from older versions: see baits::blend
                }
                let mut probs = baits::check(&bs);
                bs.last_check = Some(Local::now());
                if !probs.is_empty() {
                    // Something's wrong: put it right, but only if it's still
                    // on record as it was when this check took its snapshot. A
                    // bait removed (or planted anew) since isn't this check's
                    // to put back: doing that left a decoy on disk that nothing
                    // knew about. Decided under the state lock, which `aba
                    // bait remove` holds while it deletes.
                    let (mut rerr, mut stale, mut now) = (None, false, None);
                    let (created, last) = (bs.created_at, bs.last_check);
                    let err = config::update_state(|cur| {
                        let Some(c) = cur.baits.get_mut(&id).filter(|c| c.created_at == created)
                        else {
                            stale = true;
                            return Err(Stale.into());
                        };
                        c.last_check = last;
                        probs = baits::check(c);
                        let Some(spec) = spec.as_ref().filter(|_| !probs.is_empty()) else {
                            now = Some(c.clone()); // put right meanwhile, or nothing to repair it from
                            return Err(Stale.into());
                        };
                        rerr = baits::repair(c, spec, &cfg.user, &g, &probs).err();
                        now = Some(c.clone()); // what's saved with the rest below
                        Ok(())
                    });
                    if let Some(c) = now {
                        bs = c;
                    }
                    if stale {
                        total -= 1;
                        break 'one;
                    }
                    if let Err(e) = err
                        && !e.is::<Stale>()
                    {
                        (bs.status, bs.status_note) = ("error".into(), format!("{e:#}"));
                        break 'one;
                    }
                    if let Some(e) = rerr {
                        (bs.status, bs.status_note) = ("error".into(), format!("{e:#}"));
                        break 'one;
                    }
                }
                if probs.is_empty() {
                    (bs.status, bs.status_note) = ("ok".into(), String::new());
                    ok += 1;
                    break 'one;
                }
                let mut hits = Vec::new();
                let (mut kind, mut title) = ("", String::new());
                for p in &probs {
                    match p.kind.as_str() {
                        "missing" => {
                            (kind, title) = (
                                alerts::KIND_BAIT_MISSING,
                                format!("A bait disappeared: {}", bs.name),
                            );
                        }
                        "no-audit" if kind.is_empty() => {
                            (kind, title) = (
                                alerts::KIND_AUDIT_REMOVED,
                                format!("A bait lost its tripwire: {}", bs.name),
                            );
                        }
                        _ => {}
                    }
                    hits.push(BaitHit {
                        id: id.clone(),
                        name: bs.name.clone(),
                        path: p.file.clone(),
                        access: p.kind.clone(),
                        time: Some(Local::now()),
                    });
                }
                (bs.status, bs.status_note) = (
                    "ok".into(),
                    format!("repaired {}", super::jan2(Local::now())),
                );
                ok += 1;
                if !kind.is_empty() && !startup {
                    raised.push(Box::new(move || {
                        self.eng.system_alert(
                            kind,
                            TIER_WARN,
                            &title,
                            "ABA restored it. If you didn't delete or edit it, something else did.",
                            hits,
                        );
                    }));
                }
            }
            st.baits.insert(id, bs);
        }
        if !retire.is_empty() {
            self.guard(&[]); // let go of the files about to be removed; reload re-arms the rest
        }
        for id in &retire {
            baits::retire(&mut st, &cfg.user, id, "real app installed");
        }
        let checked = st;
        let persona = g.persona();
        let _ = config::update_state(|st| {
            for (id, bs) in &checked.baits {
                // Skip baits added, removed or replaced while we were checking.
                if st
                    .baits
                    .get(id)
                    .is_some_and(|cur| cur.created_at == bs.created_at)
                {
                    st.baits.insert(id.clone(), bs.clone());
                }
            }
            // Forget frozen processes that no longer exist.
            st.frozen.retain(|f| procinfo::alive(f.pid, f.create_time));
            if st.persona.is_empty() {
                st.persona = persona;
            }
            Ok(())
        });
        for f in raised {
            f();
        }
        if !retire.is_empty() {
            let _ = self.reload();
        } else {
            self.baits_changed(&checked); // a repaired bait is a new file
            self.sync_recorder(&checked); // new browser profiles, a wallet installed…
        }
        self.recorder_health(&mut add);
        add("Baits", ok == total, &format!("{ok} of {total} healthy"));
        if cfg.instant_freeze {
            // A guard is down for a moment after each open (and during this
            // check), so "most of them" is healthy; one that stays down is
            // reported by on_blocked.
            let (armed, want) = self.guard_counts();
            add(
                "Instant freeze",
                want > 0,
                &format!("on, guarding {armed} of {want} bait files"),
            );
        } else {
            add("Instant freeze", true, "off");
        }

        // 3. Recent files: shortcuts to baits invite apps like Copilot to read them.
        if cfg.clean_recent
            && let Ok(st) = config::load_state()
        {
            let removed = baits::clean_recent(&cfg.user.roaming_app_data, &baits::index(&st));
            if !removed.is_empty() {
                logf!(
                    self.log,
                    "removed {} Recent-files shortcut(s) to baits",
                    removed.len()
                );
            }
        }

        // 4. Network guard visibility.
        match netguard::get_status() {
            Err(e) => add("Network guard", false, &format!("{e:#}")),
            Ok(ns) if ns.isolated => add(
                "Network guard",
                true,
                &format!(
                    "{} is ISOLATED (run `aba release` when safe)",
                    platform::capital(platform::PC)
                ),
            ),
            Ok(ns) => add(
                "Network guard",
                true,
                &format!("ready ({} active rules)", ns.rules),
            ),
        }
        if cfg.miner_trap {
            self.miner_health(&mut add);
        }
        if cfg.net_shield.on {
            self.net_shield_health(&mut add);
        }
        if let Some(h) = self.undo_health(&cfg) {
            add(&h.name, h.ok, &h.detail);
        }

        let _ = config::update_state(|st| {
            st.health = health;
            st.heartbeat = Some(Local::now());
            Ok(())
        });
        self.reconcile_holds();
        self.publish();
    }
}
