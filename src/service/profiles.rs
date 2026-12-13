//! Fake profiles inside real browsers, kept out of their way (Go: profiles.go).
//!
//! A fake profile inside a real browser has to stay out of that browser's
//! way. A Chromium browser names the profile you add "Profile N", N from how
//! many it has ever made, and walks right into a folder of that name: it
//! wipes the fake profile and makes the folder a real one (see
//! baits::crowded, baits::taken_over). So when that count comes near a fake
//! profile's number, or the browser has taken its folder all the same, the
//! fake profile is planted afresh under a name further out. Quietly: nothing
//! happened that you need to act on, and the bait stays.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::{Server, lk};
use crate::config::{self, Config, State};
use crate::{baits, logf};

/// profiles_to_move lists the fake profiles that are to be moved, and why.
pub(super) fn profiles_to_move(cfg: &Config, st: &State) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (id, bs) in &st.baits {
        if bs.status == "retired" {
            continue;
        }
        let Some(spec) = baits::spec_by_id(cfg, id).filter(|s| s.inside.is_some()) else {
            continue;
        };
        if baits::adopted(&spec, &cfg.user) || baits::taken_over(&spec, &cfg.user) {
            out.insert(
                id.clone(),
                "the browser made its folder a profile of its own".into(),
            );
        } else if baits::crowded(&spec, &cfg.user) {
            out.insert(
                id.clone(),
                "the browser is about to name a new profile after its folder".into(),
            );
        }
    }
    out
}

impl Server {
    /// move_crowded_profiles moves every fake profile that's in a browser's
    /// way (see above). It reports whether it moved any (the configuration
    /// and the baits were reloaded).
    pub(super) fn move_crowded_profiles(self: &Arc<Self>, cfg: Arc<Config>) -> bool {
        // one at a time: the health check, an alert and a held-open bait can all ask
        let _one = lk(&self.moving);
        let cfg = self.cfg().unwrap_or(cfg); // another move may have just changed it
        let Ok(st) = config::load_state() else {
            return false;
        };
        self.move_profiles(&profiles_to_move(&cfg, &st))
    }

    /// move_profiles plants the fake profiles ids (id -> why) afresh under new
    /// names and takes the old ones away. Only what ABA made and that is as it
    /// made it is removed: a profile the browser made in that folder stays.
    fn move_profiles(self: &Arc<Self>, ids: &BTreeMap<String, String>) -> bool {
        if ids.is_empty() {
            return false;
        }
        let mut c2 = match config::load_config() {
            Ok(c) => c,
            Err(e) => {
                logf!(
                    self.log,
                    "moving fake profiles out of the browsers' way: {e:#}"
                );
                return false;
            }
        };
        let mut from = BTreeMap::new();
        for id in ids.keys() {
            let Some(spec) = baits::spec_by_id(&c2, id).filter(|s| s.inside.is_some()) else {
                continue;
            };
            let old = baits::profile_folder(&c2.user, id);
            let name = baits::free_profile(&spec, &c2.user);
            if name.to_lowercase() == old.to_lowercase() {
                continue;
            }
            from.insert(id.clone(), old);
            c2.user.embedded.insert(id.clone(), name);
        }
        if from.is_empty() {
            return false;
        }
        if let Err(e) = config::save_config(&c2) {
            logf!(
                self.log,
                "moving fake profiles out of the browsers' way: {e:#}"
            );
            return false;
        }
        self.guard(&[]); // let go of the files about to be removed; reload re-arms the rest
        let _ = config::update_state(|st| {
            let g = baits::gen_from_persona(&st.persona);
            for (id, old) in &from {
                let Some(spec) = baits::spec_by_id(&c2, id) else {
                    continue;
                };
                let Some(bs) = st.baits.get_mut(id).filter(|b| b.status != "retired") else {
                    continue;
                };
                let to = c2.user.embedded.get(id).cloned().unwrap_or_default();
                if let Err(e) = baits::remove(bs) {
                    logf!(
                        self.log,
                        "moving the fake {}: taking away {old}: {e:#} (it stays for now)",
                        bs.name
                    );
                }
                let name = bs.name.clone();
                let (nb, err) = baits::create(&spec, &c2.user, &g);
                if let Err(e) = err {
                    logf!(self.log, "moving the fake {name} to {to}: {e:#}");
                }
                if !nb.files.is_empty() {
                    st.baits.insert(id.clone(), nb);
                }
                logf!(
                    self.log,
                    "{old} ({}): moved the fake {name} to {to}",
                    ids[id]
                );
            }
            Ok(())
        });
        if let Err(e) = self.reload() {
            logf!(self.log, "reload after moving fake profiles: {e:#}");
        }
        true
    }

    /// took_profile reports whether path is a file of a fake profile whose
    /// folder the real browser has made its own: the browser holding it open
    /// is just the browser using its own profile (see on_blocked).
    pub(super) fn took_profile(&self, path: &str, st: Option<&State>) -> bool {
        let (Some(id), Some(cfg), Some(st)) = (self.eng.is_bait(path), self.cfg(), st) else {
            return false;
        };
        if !st.baits.contains_key(&id) {
            return false;
        }
        baits::spec_by_id(&cfg, &id).is_some_and(|spec| {
            spec.inside.is_some()
                && (baits::adopted(&spec, &cfg.user) || baits::taken_over(&spec, &cfg.user))
        })
    }
}
