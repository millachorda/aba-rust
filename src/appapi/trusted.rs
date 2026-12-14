//! The `Trusted` view (Go: appapi.(*Source).Trusted).

use std::collections::HashMap;

use super::Source;
use super::types::{BaitRef, Learning, TrustRule, TrustSuggestion, Trusted};
use super::views_rows::{after_slash, bait_info};
use super::views_trust::{rule_id, suggest};
use crate::trust;

const BUILTIN: &str = "Windows Defender and Windows Search are always left alone.";

impl Source {
    pub fn trusted_view(&self) -> Trusted {
        let cfg = &self.cfg;
        let names: HashMap<String, String> = self
            .state
            .baits
            .iter()
            .map(|(id, b)| (id.clone(), b.name.clone()))
            .collect();
        let bait_refs = |ids: &[String]| -> Vec<BaitRef> {
            ids.iter()
                .map(|id| BaitRef {
                    id: id.clone(),
                    label: bait_info(id, names.get(id).map_or("", String::as_str)).label,
                })
                .collect()
        };
        let hide = self.bait_paths();
        let mut t = Trusted {
            schema: super::SCHEMA,
            builtin: BUILTIN.into(),
            ..Default::default()
        };
        for r in &cfg.ignore {
            t.rules.push(TrustRule {
                id: rule_id(r),
                path: r.path.clone(),
                signer: r.signer.clone(),
                sha256: r.sha256.clone(),
                command_line: hide(&r.command_line),
                dir: hide(&r.dir),
                baits: bait_refs(&r.baits),
                tricks: r.tricks,
                note: r.note.clone(),
                says: hide(&trust::describe(r, &names)),
            });
        }
        for s in suggest(&self.alerts, &cfg.ignore) {
            t.suggestions.push(TrustSuggestion {
                program: after_slash(&s.rule.path).into(),
                path: s.rule.path.clone(),
                signer: s.rule.signer.clone(),
                count: s.count,
                last: s.last,
                baits: bait_refs(&s.rule.baits),
                says: trust::describe(&s.rule, &names),
                // A signed program that only ever raised info alerts.
                recommended: s.tier == "info" && !s.rule.signer.is_empty(),
                id: s.id,
                tier: s.tier,
                alerts: s.alerts,
            });
        }
        let on = cfg.learning_until.is_some_and(|u| self.now < u);
        t.learning = Learning {
            on,
            until: cfg.learning_until.filter(|_| on),
            matters: cfg.learning_matters(),
        };
        t
    }
}
