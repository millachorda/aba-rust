//! The report's timeline (Go: appapi.timeline, readWhat, readLabel, amount,
//! browserCut).

use chrono::{DateTime, Local};

use crate::alerts::{Alert, StoreRead};
use crate::config::{ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_KILL};
use crate::procinfo;

use super::alert::bait_info;
use super::alert_program::injector_names;
use super::types::TimelineEvent;

/// Milliseconds from `base` to `t`; 0 when either is unknown.
pub fn offset_ms(t: Option<DateTime<Local>>, base: Option<DateTime<Local>>) -> i64 {
    match (t, base) {
        (Some(t), Some(b)) => (t - b).num_milliseconds(),
        _ => 0,
    }
}

/// amount: a size in words.
pub fn amount(n: i64) -> String {
    if n <= 0 {
        "something".into()
    } else if n < 1024 {
        format!("{n} bytes")
    } else if n < 1024 * 1024 {
        format!("{:.1} KB", n as f64 / 1024.0)
    } else {
        format!("{:.1} MB", n as f64 / 1048576.0)
    }
}

/// Who a store belongs to: "your Chrome" -> "Chrome".
pub fn read_who(r: &StoreRead) -> String {
    r.name.strip_prefix("your ").unwrap_or(&r.name).to_string()
}

/// readWhat: what kind of thing the read file holds.
// guess: key4.db (Firefox's key store) counted with passwords.
pub fn read_what(r: &StoreRead) -> &'static str {
    let b = procinfo::base_name(&r.path).to_lowercase();
    match b.as_str() {
        "cookies" => "cookies",
        "login data" | "logins.json" | "key4.db" => "passwords",
        "local state" => "key",
        _ if r.kind == "wallet" => "wallet",
        _ => "data",
    }
}

/// readLabel: the read in a sentence.
pub fn read_label(r: &StoreRead) -> String {
    let what = match read_what(r) {
        "cookies" => "cookies",
        "passwords" => "saved passwords",
        "key" => "key to its passwords",
        "wallet" => "wallet",
        _ => "data",
    };
    format!("Read your real {} {what}", read_who(r))
}

/// browserCut: the kept-running browser had its internet cut.
pub fn browser_cut(a: &Alert) -> bool {
    let image = a.process.as_ref().map(|p| p.image.as_str()).unwrap_or("");
    a.actions
        .iter()
        .any(|r| r.action == ACTION_BLOCK_PROGRAM && r.ok && r.detail.eq_ignore_ascii_case(image))
}

/// timeline: what happened, in time order.
pub fn timeline(a: &Alert, frozen_at: Option<DateTime<Local>>) -> Vec<TimelineEvent> {
    let Some(ap) = &a.autopsy else {
        return Vec::new();
    };
    let base = ap.bait_at.or(a.time);
    let ev = |at: Option<DateTime<Local>>, kind: &str, label: String| TimelineEvent {
        at,
        offset_ms: offset_ms(at, base),
        kind: kind.into(),
        label,
        ..Default::default()
    };
    let mut out = Vec::new();
    if ap.process_start.is_some() {
        out.push(TimelineEvent {
            who: a.exe_name(),
            ..ev(ap.process_start, "start", "It started".into())
        });
    }
    // One event per store and file, at its first read.
    let mut reads: Vec<&StoreRead> = Vec::new();
    for r in &ap.reads {
        match reads
            .iter_mut()
            .find(|x| x.store == r.store && x.name == r.name)
        {
            Some(x) => {
                if r.at.is_some() && (x.at.is_none() || r.at < x.at) {
                    *x = r;
                }
            }
            None => reads.push(r),
        }
    }
    for r in reads {
        out.push(TimelineEvent {
            bad: true,
            what: read_what(r).into(),
            who: read_who(r),
            ..ev(r.at, "read", read_label(r))
        });
    }
    for s in &ap.sends {
        let host = if !s.name.is_empty() {
            s.name.clone()
        } else if !s.to.is_empty() {
            s.to.clone()
        } else {
            "other addresses".into()
        };
        out.push(TimelineEvent {
            bad: s.after,
            bytes: s.bytes,
            host: if s.name.is_empty() {
                s.to.clone()
            } else {
                s.name.clone()
            },
            ..ev(
                s.first,
                "send",
                format!("Sent {} to {host}", amount(s.bytes)),
            )
        });
    }
    {
        let first = a.baits.first();
        let what = first
            .map(|b| format!("the {} bait", bait_info(&b.id, &b.name).0))
            .unwrap_or_else(|| "the bait".into());
        let label = match first.map(|b| b.access.as_str()) {
            Some("inject") => "Wrote its code into Discord".to_string(),
            Some("inject-hide") => "Wrote into Discord, then hid the file from ABA".to_string(),
            Some("inject-load") => "Made Discord load a file ABA doesn't know".to_string(),
            _ => format!("Opened {what}"),
        };
        out.push(TimelineEvent {
            bait: first.map(|b| b.id.clone()).unwrap_or_default(),
            ..ev(ap.bait_at, "bait", label)
        });
    }
    if frozen_at.is_some() {
        let (label, what) = if a.verdict.keep_running {
            let (l, w) = if browser_cut(a) {
                ("Kept running, its internet cut", "keptCut")
            } else {
                ("Kept running", "kept")
            };
            let inj = injector_names(a);
            let l = if inj.is_empty() {
                l.to_string()
            } else {
                format!("{l}; froze {}", inj.join(", "))
            };
            (l, w)
        } else if a.did(&ACTION_FREEZE) {
            ("Frozen".into(), "frozen")
        } else if a.did(&ACTION_KILL) {
            ("Killed".into(), "killed")
        } else {
            ("Cut off".into(), "cut")
        };
        out.push(TimelineEvent {
            what: what.into(),
            ..ev(frozen_at, "frozen", label)
        });
    }
    // Go's zero time sorts first, as None does.
    out.sort_by_key(|e| e.at);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{Autopsy, BaitHit, NetSend};
    use chrono::TimeZone;

    fn t(s: u32) -> Option<DateTime<Local>> {
        Some(Local.with_ymd_and_hms(2026, 1, 1, 12, 0, s).unwrap())
    }

    #[test]
    fn amounts() {
        assert_eq!(amount(0), "something");
        assert_eq!(amount(500), "500 bytes");
        assert_eq!(amount(1536), "1.5 KB");
        assert_eq!(amount(3 * 1048576), "3.0 MB");
    }

    #[test]
    fn read_labels() {
        let r = StoreRead {
            name: "your Chrome".into(),
            path: r"C:\u\Chrome\User Data\Default\Network\Cookies".into(),
            ..Default::default()
        };
        assert_eq!(read_what(&r), "cookies");
        assert_eq!(read_label(&r), "Read your real Chrome cookies");
        let k = StoreRead {
            name: "your Edge".into(),
            path: r"C:\u\Edge\User Data\Local State".into(),
            ..Default::default()
        };
        assert_eq!(read_label(&k), "Read your real Edge key to its passwords");
    }

    #[test]
    fn ordered_and_deduped() {
        let mut a = Alert {
            baits: vec![BaitHit {
                id: "discord".into(),
                ..Default::default()
            }],
            autopsy: Some(Autopsy {
                bait_at: t(10),
                process_start: t(1),
                reads: vec![
                    StoreRead {
                        store: "chrome".into(),
                        name: "your Chrome".into(),
                        path: "Cookies".into(),
                        at: t(20),
                        ..Default::default()
                    },
                    StoreRead {
                        store: "chrome".into(),
                        name: "your Chrome".into(),
                        path: "Cookies".into(),
                        at: t(15),
                        ..Default::default()
                    },
                ],
                sends: vec![NetSend {
                    to: "1.2.3.4:443".into(),
                    first: t(25),
                    bytes: 2048,
                    after: true,
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        a.add_action(ACTION_FREEZE, None, "");
        let tl = timeline(&a, t(30));
        let kinds: Vec<&str> = tl.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(kinds, ["start", "bait", "read", "send", "frozen"]);
        assert_eq!(tl[0].offset_ms, -9000);
        assert_eq!(tl[2].offset_ms, 5000);
        assert_eq!(tl[1].label, "Opened the Discord login bait");
        assert_eq!(tl[3].label, "Sent 2.0 KB to 1.2.3.4:443");
        assert_eq!(tl[4].what, "frozen");
    }
}
