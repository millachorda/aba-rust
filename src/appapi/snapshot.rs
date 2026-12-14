//! The `Snapshot` view (Go: appapi.(*Source).Snapshot).

use chrono::Duration;

use super::Source;
use super::types::{
    BaitTag, BaitsSummary, FrozenItem, HealthItem, KindCount, PresetView, Protection, Snapshot,
    Switchable, Traps,
};
use super::views_rows::{after_slash, answers, bait_info, caught};
use crate::alerts::Alert;
use crate::config::State;
use crate::paths;

/// How long the service may go without checking in before the window says so.
pub(crate) const STALE: i64 = 5 * 60;

/// The order bait groups are listed in.
const GROUPS: [&str; 6] = [
    "Files",
    "Browsers",
    "Wallets",
    "Apps",
    "Credentials",
    "Custom",
];

/// How many harmless touches the home screen lists.
const RECENT_QUIET: usize = 10;

/// alerts.CutOff: whether the program of an open alert is cut off from the
/// internet.
pub(crate) fn cut_off(a: &Alert, st: &State) -> bool {
    let Some(p) = a.process.as_ref().filter(|p| !p.image.is_empty()) else {
        return false;
    };
    a.status == "open" && !a.test && st.blocked.iter().any(|b| paths::same(&b.path, &p.image))
}

fn preset_view(preset: &str) -> PresetView {
    let (id, name, says) = match preset {
        "alert" => ("alert", "Alert only", "On a catch: tell you, stop nothing"),
        "strict" => (
            "strict",
            "Strict",
            "On a catch: freeze it, take the PC offline",
        ),
        "balanced" => (
            "balanced",
            "Balanced",
            "On a catch: freeze it, cut its internet",
        ),
        _ => (
            "custom",
            "Custom",
            "Your own responses (set with aba configure)",
        ),
    };
    PresetView {
        id: id.into(),
        name: name.into(),
        says: says.into(),
    }
}

impl Source {
    /// baitIDs: the planted baits, in the window's order.
    pub(crate) fn bait_ids(&self) -> Vec<&str> {
        let mut ids: Vec<&str> = self
            .state
            .baits
            .iter()
            .filter(|(_, b)| b.status != "retired")
            .map(|(id, _)| id.as_str())
            .collect();
        ids.sort_by_key(|id| (bait_info(id, "").rank, *id));
        ids
    }

    fn baits_summary(&self) -> BaitsSummary {
        let mut s = BaitsSummary::default();
        for id in self.bait_ids() {
            let b = &self.state.baits[id];
            let info = bait_info(id, &b.name);
            let health = match b.status.as_str() {
                "ok" | "missing" => b.status.as_str(),
                _ => "error",
            };
            let ok = health == "ok";
            s.total += 1;
            let i = match s.by_kind.iter().position(|k| k.category == info.group) {
                Some(i) => i,
                None => {
                    s.by_kind.push(KindCount {
                        category: info.group.clone(),
                        ..Default::default()
                    });
                    s.by_kind.len() - 1
                }
            };
            s.by_kind[i].total += 1;
            if ok {
                s.healthy += 1;
                s.by_kind[i].healthy += 1;
            }
            if b.last_check > s.last_check {
                s.last_check = b.last_check;
            }
            s.tags.push(BaitTag {
                id: id.into(),
                label: info.label,
                icon: info.icon,
                health: health.into(),
            });
        }
        s.by_kind.sort_by_key(|k| {
            GROUPS
                .iter()
                .position(|g| *g == k.category)
                .unwrap_or(GROUPS.len())
        });
        s
    }

    pub(crate) fn protection(&self, total: i64, healthy: i64) -> Protection {
        let st = &self.state;
        let mut p = Protection {
            service_running: self.service_running,
            heartbeat: st.heartbeat,
            health: st
                .health
                .iter()
                .map(|h| HealthItem {
                    name: h.name.clone(),
                    ok: h.ok,
                    detail: h.detail.clone(),
                })
                .collect(),
            isolated_since: st.isolation.as_ref().and_then(|i| i.since),
            ..Default::default()
        };
        if let Some(until) = self.cfg.learning_until.filter(|u| self.now < *u) {
            p.learning = true;
            p.learning_until = Some(until);
        }
        let stale = st
            .heartbeat
            .is_none_or(|h| self.now - h > Duration::seconds(STALE));
        let service_problem = if !self.service_running {
            Some("The ABA service isn't running.")
        } else if stale {
            Some("The ABA service hasn't checked in for a while.")
        } else {
            None
        };
        p.problems.extend(service_problem.map(String::from));
        match total - healthy {
            0 => {}
            1 => p.problems.push("1 bait isn't in place.".into()),
            n => p.problems.push(format!("{n} baits aren't in place.")),
        }
        if total == 0 {
            p.problems.push("No baits are planted.".into());
        }
        for h in st.health.iter().filter(|h| !h.ok) {
            p.problems.push(if h.detail.is_empty() {
                h.name.clone()
            } else {
                format!("{}: {}", h.name, h.detail)
            });
        }
        let frozen = !st.frozen.is_empty() || self.alerts.iter().any(|a| cut_off(a, st));
        let (state, headline) = if service_problem.is_some() {
            ("stopped", "Not running")
        } else if st.isolation.is_some() {
            ("isolated", "Offline: something was caught")
        } else if frozen {
            ("frozen", "Something is frozen")
        } else if !p.problems.is_empty() {
            ("attention", "Needs a look")
        } else {
            ("protected", "Protected")
        };
        p.state = state.into();
        p.headline = headline.into();
        p
    }

    pub fn snapshot_view(&self) -> Snapshot {
        let (cfg, st) = (&self.cfg, &self.state);
        let baits = self.baits_summary();
        let mut sn = Snapshot {
            schema: super::SCHEMA,
            mode: "full".into(),
            version: self.version.clone(),
            now: Some(self.now),
            quiet_days: -1,
            preset: preset_view(&cfg.preset),
            traps: Traps {
                baits: baits.total,
                instant: cfg.instant_freeze,
                recorder: !cfg.no_recorder,
                clipboard: Switchable {
                    on: cfg.clipboard_bait,
                    supported: self.clipboard_supported(),
                },
                miners: Switchable {
                    on: cfg.miner_trap,
                    supported: self.miners_supported(),
                },
                net_shield: self.net_shield_summary(),
                undo: Switchable {
                    on: cfg.undo.on,
                    supported: self.undo_supported(),
                },
            },
            update: self.update_view(),
            frozen: st
                .frozen
                .iter()
                .map(|f| FrozenItem {
                    alert_id: f.alert_id.clone(),
                    program: after_slash(&f.image).into(),
                    pid: f.pid,
                    since: f.since,
                })
                .collect(),
            ..Default::default()
        };
        for a in &self.alerts {
            let row = self.row(a);
            let catch = !a.test && a.process.is_some() && caught(&row.outcome, a.tier.as_str());
            if sn.last_catch.is_none() && catch {
                sn.last_catch = a.time;
            }
            if a.status == "open" && !answers(a, st).is_empty() {
                sn.waiting.push(row);
            } else if row.outcome == "noted" && sn.recent_quiet.len() < RECENT_QUIET {
                sn.recent_quiet.push(row);
            }
        }
        if let Some(since) = sn.last_catch.or(cfg.installed_at)
            && self.now >= since
        {
            sn.quiet_days = (self.now - since).num_days();
        }
        sn.protection = self.protection(baits.total, baits.healthy);
        sn.baits = baits;
        match self.activity() {
            Some(log) => sn.touches = Some(self.touch_chart(&log)),
            None => sn.absent.push("touchChart".into()),
        }
        sn
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::BaitState;
    use chrono::{Local, TimeZone};

    fn src() -> Source {
        Source {
            version: "v0.12.3".into(),
            now: Local.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap(),
            cfg: Default::default(),
            state: Default::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        }
    }

    fn bait(status: &str) -> BaitState {
        BaitState {
            status: status.into(),
            ..Default::default()
        }
    }

    #[test]
    fn baits_counted_and_grouped() {
        let mut s = src();
        for (id, status) in [
            ("aws", "ok"),
            ("discord", "missing"),
            ("telegram", "ok"),
            ("metamask", "weird"),
            ("exodus", "retired"),
        ] {
            s.state.baits.insert(id.into(), bait(status));
        }
        let b = s.baits_summary();
        assert_eq!((b.total, b.healthy), (4, 2));
        let ids: Vec<_> = b.tags.iter().map(|t| t.id.as_str()).collect();
        assert_eq!(ids, ["discord", "metamask", "telegram", "aws"]);
        assert_eq!(b.tags[1].health, "error");
        let kinds: Vec<_> = b
            .by_kind
            .iter()
            .map(|k| (k.category.as_str(), k.total, k.healthy))
            .collect();
        assert_eq!(
            kinds,
            [("Wallets", 1, 0), ("Apps", 2, 1), ("Credentials", 1, 1)]
        );
    }

    #[test]
    fn protection_states() {
        let mut s = src();
        s.state.heartbeat = Some(s.now - Duration::seconds(30));
        s.state.baits.insert("aws".into(), bait("ok"));
        let p = s.protection(1, 1);
        assert_eq!((p.state.as_str(), p.problems.len()), ("protected", 0));

        let p = s.protection(3, 1);
        assert_eq!(p.state, "attention");
        assert_eq!(p.problems, ["2 baits aren't in place."]);

        s.state.heartbeat = Some(s.now - Duration::seconds(STALE + 1));
        assert_eq!(s.protection(1, 1).headline, "Not running");
        s.service_running = false;
        assert_eq!(
            s.protection(0, 0).problems,
            ["The ABA service isn't running.", "No baits are planted."]
        );
    }

    #[test]
    fn quiet_days_from_install() {
        let mut s = src();
        s.cfg.installed_at = Some(s.now - Duration::hours(24 * 3 + 5));
        let sn = s.snapshot_view();
        assert_eq!(sn.quiet_days, 3);
        assert_eq!(sn.mode, "full");
        assert_eq!(sn.absent, ["touchChart"]);
        assert_eq!(src().snapshot_view().quiet_days, -1);
    }
}
