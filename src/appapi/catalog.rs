//! The `Catalog` view: every bait ABA knows, whether it fits this PC and
//! whether it's planted (Go: appapi.(*Source).Catalog and LoadPlan).

use std::collections::HashSet;

use super::Source;
use super::baits::{WAITING_REASON, bait_info, health_of};
use super::types::{Catalog, CatalogItem};
use crate::baits;

impl Source {
    /// Go: appapi.(*Source).LoadPlan: which catalog baits fit this user, the
    /// planted ones (not retired) counting as ABA's own.
    pub fn load_plan(&self) -> Vec<baits::Availability> {
        let planted: HashSet<String> = self
            .state
            .baits
            .iter()
            .filter(|(_, bs)| bs.status != "retired")
            .map(|(id, _)| id.clone())
            .collect();
        baits::plan(&self.cfg.user, &planted)
    }

    /// The `Catalog` view, plan included (Go: LoadPlan then Catalog).
    pub fn catalog_view(&self) -> Catalog {
        self.catalog_from(&self.load_plan())
    }

    /// Go: appapi.(*Source).Catalog over a plan.
    pub fn catalog_from(&self, plan: &[baits::Availability]) -> Catalog {
        let st = &self.state;
        let mut c = Catalog {
            schema: super::SCHEMA,
            ..Default::default()
        };
        for av in plan {
            let sp = &av.spec;
            if !c.categories.contains(&sp.category) {
                c.categories.push(sp.category.clone());
            }
            let info = bait_info(&sp.id, &sp.name);
            let mut it = CatalogItem {
                id: sp.id.clone(),
                label: info.label,
                icon: info.icon,
                name: sp.name.clone(),
                category: sp.category.clone(),
                kind: sp.kind.clone(),
                description: sp.description.clone(),
                caveat: sp.caveat.clone(),
                synced: sp
                    .synced
                    .as_ref()
                    .map(|f| f(&self.cfg.user))
                    .unwrap_or_default(),
                recommended: sp.default,
                available: av.available,
                reason: av.reason.clone(),
                ..Default::default()
            };
            if let Some(bs) = st.baits.get(&sp.id)
                && bs.status != "retired"
            {
                it.planted = true;
                it.available = true;
                it.reason.clear();
                it.health = health_of(&bs.status).into();
            }
            if st.waiting.contains_key(&sp.id) && !it.planted {
                it.available = false;
                it.reason = WAITING_REASON.into();
            }
            c.items.push(it);
        }
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    #[test]
    fn planted_and_waiting() {
        let mut state = config::State::default();
        state.baits.insert(
            "aws".into(),
            config::BaitState {
                status: "missing".into(),
                ..Default::default()
            },
        );
        state.waiting.insert("discord".into(), Default::default());
        let s = Source {
            version: String::new(),
            now: chrono::Local::now(),
            cfg: config::default(),
            state,
            alerts: Vec::new(),
            service_running: false,
            secrets: None,
            app_dir: Default::default(),
        };
        let spec = |id: &str| baits::by_id(id).expect(id);
        let plan = vec![
            baits::Availability {
                spec: spec("aws"),
                available: false,
                reason: "x".into(),
            },
            baits::Availability {
                spec: spec("discord"),
                available: true,
                reason: String::new(),
            },
        ];
        let c = s.catalog_from(&plan);
        assert_eq!(c.categories, vec!["Credentials", "Apps"]);
        let aws = &c.items[0];
        assert!(aws.planted && aws.available && aws.reason.is_empty());
        assert_eq!(aws.health, "missing");
        assert!(!c.items[1].available);
        assert_eq!(c.items[1].reason, WAITING_REASON);
    }
}
