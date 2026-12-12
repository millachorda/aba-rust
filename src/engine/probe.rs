//! Go: `probe.go`.
//!
//! Reads that never count toward a sweep, besides the genuine browser going
//! through its fake profile (`host_read`):
//!
//!   - The genuine app at home in a decoy: the real app moved in where ABA had
//!     put fake data for it (classify's DecoyOwner), and uses what's in that
//!     folder, the baits that live inside the decoy included (the MetaMask
//!     wallet inside a fake browser). ABA retires the decoy; meanwhile the app
//!     reading and writing its own folder is nothing to report.
//!   - A genuine browser opening another browser's `Local State`. Chromium
//!     browsers do that on their first start, and Brave on every start, to
//!     offer to import from the browsers they find: it says which profiles
//!     there are, nothing more. A newly installed Brave opened the fake
//!     Vivaldi, Opera and Yandex `Local State` files one after another and was
//!     frozen as a stealer sweeping three apps' data.
//!
//! A stealer running inside a genuine browser still sweeps as soon as it goes
//! for what's worth taking (Login Data, Cookies, Web Data: each app counts as
//! before), and a read of one of those is still the read that completes it.

use super::{Engine, embedded};
use crate::baits::{self, Spec};
use crate::provenance::Provenance;
use crate::{gofs, paths};

/// localStateProbe reports whether path is the `Local State` file of a fake
/// browser profile (baitID): the file a browser's import probe opens.
pub(super) fn local_state_probe(bait_id: &str, path: &str) -> bool {
    if !gofs::base(path).eq_ignore_ascii_case("Local State") {
        return false;
    }
    baits::by_id(bait_id).is_some_and(|s| s.category == "Browsers" && s.inside.is_none())
}

/// signedBy reports whether sig is a valid signature whose signer names one
/// of specs' makers.
pub(super) fn signed_by(sig: &Provenance, specs: &[&Spec]) -> bool {
    if !sig.valid {
        return false;
    }
    let signer = sig.signer.to_lowercase();
    specs
        .iter()
        .any(|s| signer.contains(&s.signer.to_lowercase()))
}

impl Engine {
    /// browserCandidates are the catalog's browsers that image could be: its
    /// program's name, where that browser installs (signature not checked).
    pub(super) fn browser_candidates(&self, image: &str) -> Vec<&'static Spec> {
        let Some(cls) = self.lock().classifier.clone() else {
            return Vec::new();
        };
        if image.is_empty() {
            return Vec::new();
        }
        baits::CATALOG
            .iter()
            .filter(|s| {
                s.category == "Browsers"
                    && !s.signer.is_empty()
                    && !s.owner_exes.is_empty()
                    && cls.owner_candidate(image, &self.bait_ref(&s.id))
            })
            .collect()
    }

    /// importProbe reports whether image (signature sig) opening path (of
    /// bait baitID) is a genuine browser's import probe (see above).
    pub(super) fn import_probe(
        &self,
        image: &str,
        bait_id: &str,
        path: &str,
        sig: &Provenance,
    ) -> bool {
        local_state_probe(bait_id, path) && signed_by(sig, &self.browser_candidates(image))
    }

    /// homeCandidates are the decoys whose folder path (of baitID) is in and
    /// whose genuine app image could be (by its name and where it lives;
    /// signature not checked).
    pub(super) fn home_candidates(
        &self,
        image: &str,
        bait_id: &str,
        path: &str,
    ) -> Vec<&'static Spec> {
        let (cls, cfg) = {
            let g = self.lock();
            (g.classifier.clone(), g.cfg.clone())
        };
        let (Some(cls), Some(cfg)) = (cls, cfg) else {
            return Vec::new();
        };
        if image.is_empty() || embedded(bait_id) {
            return Vec::new();
        }
        baits::CATALOG
            .iter()
            .filter(|s| {
                let Some(root) = &s.root else {
                    return false;
                };
                if s.inside.is_some() || s.signer.is_empty() || s.owner_exes.is_empty() {
                    return false;
                }
                let root = root(&cfg.user);
                !root.is_empty()
                    && paths::under(path, &root)
                    && cls.owner_candidate(image, &self.bait_ref(&s.id))
            })
            .collect()
    }

    /// atHome reports whether image (signature sig) is the genuine app at home
    /// in the decoy that path is in (see above).
    pub(super) fn at_home(&self, image: &str, bait_id: &str, path: &str, sig: &Provenance) -> bool {
        signed_by(sig, &self.home_candidates(image, bait_id, path))
    }

    /// quietAccess reports whether pid (running image) opening path (of
    /// baitID) is an access that never counts toward a sweep (see above). home
    /// is the decoy it's the genuine app of, when it's at home in that decoy's
    /// folder ("" if not). The signature is only checked for a program that
    /// could be either.
    pub(super) fn quiet_access(
        &self,
        image: &str,
        pid: u32,
        bait_id: &str,
        path: &str,
    ) -> (bool, String) {
        let mut image = image.to_string();
        if let Ok(live) = self.ops.image_path(pid)
            && !live.is_empty()
        {
            image = live;
        }
        let probe = local_state_probe(bait_id, path) && !self.browser_candidates(&image).is_empty();
        let homes = self.home_candidates(&image, bait_id, path);
        if !probe && homes.is_empty() {
            return (false, String::new());
        }
        let sig = self.ops.verify(&image);
        for s in &homes {
            if signed_by(&sig, &[s]) {
                return (true, s.id.clone());
            }
        }
        (
            probe && self.import_probe(&image, bait_id, path, &sig),
            String::new(),
        )
    }
}
