//! NetShield, the DNS filter, as the window sees it (Go: appapi.LoadShield,
//! (*Source).NetShield, netShieldSummary, NetShieldView.WhatsNewFacts, and
//! the closed netshield package's list catalog and file locations).

use std::collections::BTreeMap;

use super::Source;
use super::types::{
    CategoryCount, NetShieldHit, NetShieldList, NetShieldSummary, NetShieldToday, NetShieldView,
    NsIndex, NsStatsView, WnChoice,
};
use crate::paths;

/// The credit the window shows for the lists.
pub const SOURCE: &str = "HaGeZi's DNS blocklists (github.com/hagezi/dns-blocklists, GPL-3.0)";
/// How many names may be let through.
pub const MAX_ALLOW: i64 = 500;

/// One block list the person can switch on (Go: netshield.Category).
pub struct Category {
    pub id: &'static str,
    pub label: &'static str,
    pub says: &'static str,
    pub caveat: &'static str,
    pub warn: &'static str,
    pub recommended: bool,
    /// The HaGeZi list names behind it (Go keeps whole Sources; the window
    /// only needs their IDs, "hagezi-" + name, to look them up in lists.json).
    pub sources: &'static [&'static str],
}

/// The block lists, in the window's order (Go: netshield's static catalog).
pub const CATEGORIES: &[Category] = &[
    Category {
        id: "malware",
        label: "Malware, phishing & scams",
        says: "Sites that spread malware, steal logins, or run scams and fake shops. Adds to Defender's SmartScreen: it also covers programs that aren't browsers.",
        caveat: "",
        warn: "",
        recommended: true,
        sources: &["tif", "fake"],
    },
    Category {
        id: "ads",
        label: "Ads & trackers",
        says: "Ad servers, pop-ups, trackers and analytics, in browsers and in apps.",
        caveat: "A site that won't work without its ads may break: unblock it with one click.",
        warn: "",
        recommended: true,
        sources: &["multi", "popupads"],
    },
    Category {
        id: "telemetry",
        label: "Device telemetry",
        says: "What Windows, Office, Apple and smart TVs report about you to their makers.",
        caveat: "Some Microsoft and Apple features that rely on it may stop working.",
        warn: "",
        recommended: false,
        sources: &[
            "native.winoffice",
            "native.apple",
            "native.amazon",
            "native.samsung",
            "native.lgwebos",
        ],
    },
    Category {
        id: "adult",
        label: "Adult content (NSFW)",
        says: "Pornography and other adult sites.",
        caveat: "",
        warn: "",
        recommended: false,
        sources: &["nsfw"],
    },
    Category {
        id: "gambling",
        label: "Gambling",
        says: "Betting, casino and lottery sites.",
        caveat: "",
        warn: "",
        recommended: false,
        sources: &["gambling"],
    },
    Category {
        id: "social",
        label: "Social media",
        says: "Facebook, Instagram, TikTok, X, Snapchat and other social networks.",
        caveat: "Blocks their apps too. A server your phone alerts use stays open.",
        warn: "",
        recommended: false,
        sources: &["social"],
    },
    Category {
        id: "piracy",
        label: "Piracy",
        says: "Pirated software, film and music sites, where cracked programs often carry malware.",
        caveat: "",
        warn: "",
        recommended: false,
        sources: &["anti.piracy"],
    },
    Category {
        id: "bypass",
        label: "DNS bypass (encrypted DNS, VPNs, proxies)",
        says: "Services that let browsers and apps skip NetShield: public encrypted DNS, free VPNs and proxies, Tor.",
        caveat: "Can stop your own VPN app from connecting or signing in (it blocks VPN providers' sites), and iCloud Private Relay. Use a VPN? Leave this off, or unblock your VPN's site in Lately blocked.",
        warn: "can stop VPN apps",
        recommended: false,
        sources: &["doh-vpn-proxy-bypass"],
    },
];

/// The NRPT rule that sends DNS to NetShield (Go: netshield.Engaged reads it).
const POLICY_KEY: &str = r"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\{ABA0A0A0-4E45-5453-4849-454C44000001}";

/// Go: netshield's data folder: `<DataDir>\netshield`.
pub fn dir() -> String {
    paths::join(&[&paths::data_dir(), "netshield"])
}

/// Go: netshield.IndexFile: what each list has (names, when fetched, errors).
pub fn index_file() -> String {
    paths::join(&[&dir(), "lists.json"])
}

/// Go: netshield.StatsFile: today's counts and the latest blocks.
pub fn stats_file() -> String {
    paths::join(&[&dir(), "stats.json"])
}

/// What the views read of NetShield (Go: appapi.ShieldData).
#[derive(Clone, Debug, Default)]
pub struct ShieldData {
    pub supported: bool,
    pub why: String,
    pub stats: NsStatsView,
    pub index: NsIndex,
    pub engaged: bool,
}

/// Go's json.Unmarshal leaves a field alone when the JSON has null, and keeps
/// what it filled before an error; serde fails the whole value instead. Nulls
/// are dropped so the defaults apply.
fn drop_nulls(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            m.retain(|_, x| !x.is_null());
            m.values_mut().for_each(drop_nulls);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(drop_nulls),
        _ => {}
    }
}

fn read_json<T: serde::de::DeserializeOwned + Default>(path: &str) -> T {
    let Ok(b) = std::fs::read(path) else {
        return T::default();
    };
    let Ok(mut v) = serde_json::from_slice::<serde_json::Value>(&b) else {
        return T::default(); // guess: Go keeps a partial fill of broken JSON; this keeps none
    };
    drop_nulls(&mut v);
    serde_json::from_value(v).unwrap_or_default()
}

/// Go: netshield.Engaged: the NRPT rule is in place.
#[cfg(windows)]
pub fn engaged() -> bool {
    use windows::Win32::System::Registry::{
        HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, RegCloseKey, RegOpenKeyExW,
    };
    use windows::core::HSTRING;
    let mut k = HKEY::default();
    // SAFETY: a valid key, a NUL-terminated name and an out handle we close.
    unsafe {
        if RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            &HSTRING::from(POLICY_KEY),
            None,
            KEY_QUERY_VALUE,
            &mut k,
        )
        .is_err()
        {
            return false;
        }
        let _ = RegCloseKey(k);
    }
    true
}

#[cfg(not(windows))]
pub fn engaged() -> bool {
    false
}

/// Go: appapi.LoadShield.
pub fn load_shield() -> ShieldData {
    ShieldData {
        supported: true,
        why: String::new(),
        index: read_json(&index_file()),
        stats: read_json(&stats_file()),
        engaged: engaged(),
    }
}

/// Go: netshield.SafeName: a DNS name as the window may show it (byte-wise).
pub fn safe_name(s: &str) -> String {
    let b = &s.as_bytes()[..s.len().min(253)];
    b.iter()
        .map(|&c| match c {
            b'A'..=b'Z' => (c + 32) as char,
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => c as char,
            _ => '?',
        })
        .collect()
}

/// What the What's-new cards know of NetShield (Go: whatsnew.NetShieldFacts).
#[derive(Clone, Debug, Default)]
pub struct NetShieldFacts {
    pub supported: bool,
    pub on: bool,
    pub lists: Vec<WnChoice>,
}

/// Go: appapi.NetShieldView.WhatsNewFacts.
pub fn whats_new_facts(v: &NetShieldView) -> NetShieldFacts {
    NetShieldFacts {
        supported: v.supported,
        on: v.on,
        lists: v
            .lists
            .iter()
            .map(|l| WnChoice {
                id: l.id.clone(),
                label: l.label.clone(),
                on: l.on,
            })
            .collect(),
    }
}

impl Source {
    /// The NetShield part of Settings (Go: appapi.(*Source).NetShield),
    /// reading NetShield's files now.
    pub fn net_shield_view(&self) -> NetShieldView {
        self.net_shield_from(&load_shield())
    }

    /// Go: appapi.(*Source).statsToday: stats of another day count as none.
    fn stats_today(&self, sh: &ShieldData) -> NsStatsView {
        let mut st = sh.stats.clone();
        if st.day != self.now.format("%Y-%m-%d").to_string() {
            st.blocked = BTreeMap::new();
            st.blocked_total = 0;
            st.answered = 0;
            st.upstream_avg_ms = 0.0;
        }
        st
    }

    /// Go: appapi.(*Source).NetShield over loaded data.
    pub fn net_shield_from(&self, sh: &ShieldData) -> NetShieldView {
        let ns = &self.cfg.net_shield;
        let mut v = NetShieldView {
            supported: sh.supported,
            on: ns.on && sh.supported,
            allow: ns.allow.clone(),
            source: SOURCE.into(),
            max_allow: MAX_ALLOW,
            ..Default::default()
        };
        if !sh.supported {
            v.why = sh.why.clone();
        }
        if let Some(p) = ns.paused_until
            && self.now < p
        {
            v.paused_until = Some(p);
        }
        let st = self.stats_today(sh);
        v.today = NetShieldToday {
            blocked: st.blocked_total,
            answered: st.answered,
            avg_ms: st.upstream_avg_ms,
        };
        for c in CATEGORIES {
            let mut l = NetShieldList {
                id: c.id.into(),
                label: c.label.into(),
                says: c.says.into(),
                caveat: c.caveat.into(),
                warn: c.warn.into(),
                on: ns.categories.iter().any(|x| x == c.id),
                recommended: c.recommended,
                blocked_today: st.blocked.get(c.id).copied().unwrap_or(0),
                ..Default::default()
            };
            for name in c.sources {
                let Some(ss) = sh.index.sources.get(&format!("hagezi-{name}")) else {
                    continue;
                };
                l.names += ss.count;
                // the oldest list of the category says how fresh it is
                if ss.fetched.is_some() && (l.updated.is_none() || ss.fetched < l.updated) {
                    l.updated = ss.fetched;
                }
                if !ss.last_error.is_empty() && l.problem.is_empty() {
                    l.problem = ss.last_error.clone();
                }
            }
            if l.on {
                v.names += l.names;
            }
            v.lists.push(l);
        }
        v.recent = st
            .recent
            .iter()
            .rev()
            .map(|b| NetShieldHit {
                time: b.time,
                name: safe_name(&b.name),
                listed: safe_name(&b.listed),
                category: safe_name(&b.category),
                count: b.count,
            })
            .collect();
        if !v.on {
            return v;
        }
        let hi = self.state.health.iter().find(|h| h.name == "NetShield");
        v.filtering = sh.engaged && hi.is_none_or(|h| h.ok);
        if v.filtering {
            return v;
        }
        let detail = hi.map(|h| h.detail.as_str()).unwrap_or("");
        v.problem = detail
            .strip_prefix("not filtering: ")
            .unwrap_or(detail)
            .to_string();
        if v.problem.is_empty() {
            v.problem = "starting up: the block lists are downloading".into();
        }
        v
    }

    /// Go: appapi.(*Source).netShieldSummary (the home screen's traps).
    pub fn net_shield_summary(&self) -> NetShieldSummary {
        summary_of(&self.net_shield_view())
    }
}

/// netShieldSummary over a view.
pub fn summary_of(v: &NetShieldView) -> NetShieldSummary {
    let mut sum = NetShieldSummary {
        supported: v.supported,
        on: v.on,
        filtering: v.filtering,
        paused: v.paused_until.is_some(),
        blocked_today: v.today.blocked,
        ..Default::default()
    };
    for l in &v.lists {
        if l.on {
            sum.lists += 1;
        }
        if l.blocked_today > 0 {
            sum.by_category.push(CategoryCount {
                id: l.id.clone(),
                label: l.label.clone(),
                count: l.blocked_today,
            });
        }
    }
    sum.by_category.sort_by_key(|c| std::cmp::Reverse(c.count)); // stable
    sum
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::appapi::types::{NsBlock, NsSourceState};
    use crate::config;
    use chrono::{Duration, Local};

    fn src() -> Source {
        let mut cfg = config::default();
        cfg.net_shield.on = true;
        cfg.net_shield.categories = vec!["malware".into(), "ads".into()];
        Source {
            version: String::new(),
            now: Local::now(),
            cfg,
            state: config::State::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        }
    }

    #[test]
    fn view_counts_lists_and_today() {
        let s = src();
        let mut sh = ShieldData {
            supported: true,
            engaged: true,
            ..Default::default()
        };
        let old = Local::now() - Duration::days(2);
        sh.index.sources.insert(
            "hagezi-tif".into(),
            NsSourceState {
                count: 10,
                fetched: Some(Local::now()),
                ..Default::default()
            },
        );
        sh.index.sources.insert(
            "hagezi-fake".into(),
            NsSourceState {
                count: 5,
                fetched: Some(old),
                last_error: "boom".into(),
                ..Default::default()
            },
        );
        sh.index.sources.insert(
            "hagezi-nsfw".into(),
            NsSourceState {
                count: 99,
                ..Default::default()
            },
        );
        sh.stats.day = s.now.format("%Y-%m-%d").to_string();
        sh.stats.blocked_total = 3;
        sh.stats.blocked.insert("ads".into(), 2);
        sh.stats.blocked.insert("malware".into(), 1);
        sh.stats.recent = vec![
            NsBlock {
                name: "A.example".into(),
                ..Default::default()
            },
            NsBlock {
                name: "b ex".into(),
                ..Default::default()
            },
        ];
        let v = s.net_shield_from(&sh);
        assert!(v.on && v.filtering && v.problem.is_empty());
        assert_eq!(v.names, 15);
        assert_eq!(v.lists.len(), 8);
        assert_eq!(v.lists[0].updated, Some(old));
        assert_eq!(v.lists[0].problem, "boom");
        assert_eq!(v.recent[0].name, "b?ex");
        assert_eq!(v.recent[1].name, "a.example");
        let sum = summary_of(&v);
        assert_eq!((sum.lists, sum.blocked_today), (2, 3));
        assert_eq!(sum.by_category[0].id, "ads");

        // another day: today's counts go
        sh.stats.day = "2000-01-01".into();
        assert_eq!(s.net_shield_from(&sh).today.blocked, 0);
    }

    #[test]
    fn not_filtering_says_why() {
        let mut s = src();
        let sh = ShieldData {
            supported: true,
            ..Default::default()
        };
        assert_eq!(
            s.net_shield_from(&sh).problem,
            "starting up: the block lists are downloading"
        );
        s.state.health.push(config::HealthItem {
            name: "NetShield".into(),
            ok: false,
            detail: "not filtering: no lists".into(),
        });
        let sh = ShieldData {
            engaged: true,
            ..sh
        };
        assert_eq!(s.net_shield_from(&sh).problem, "no lists");
    }

    #[test]
    fn json_with_nulls_loads() {
        let mut v: serde_json::Value =
            serde_json::from_str(r#"{"day":"x","blocked":null,"recent":null}"#).unwrap();
        drop_nulls(&mut v);
        let st: NsStatsView = serde_json::from_value(v).unwrap();
        assert_eq!(st.day, "x");
    }
}
