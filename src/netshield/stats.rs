//! What NetShield did today, for the window and `aba netshield status`
//! (Go: `netshield.Stats`). The service saves [`StatsView`] to stats.json.

use std::collections::BTreeMap;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use chrono::Local;

pub use crate::appapi::types::{NsBlock as Block, NsStatsView as StatsView};

/// How many recent blocks are kept.
pub const MAX_RECENT: usize = 50;

/// The day as stats.json keeps it (local time).
pub fn today() -> String {
    Local::now().format("%Y-%m-%d").to_string()
}

/// A name as stored: at most 253 bytes, lower case, anything but
/// [a-z0-9._-] turned into '?' (it came from a lookup some program made).
fn clean(s: &str) -> String {
    let b = &s.as_bytes()[..s.len().min(253)];
    b.iter()
        .map(|&c| match c {
            b'A'..=b'Z' => (c + 0x20) as char,
            b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' => c as char,
            _ => '?',
        })
        .collect()
}

#[derive(Default)]
struct Inner {
    day: String,
    blocked: BTreeMap<String, i64>,
    answered: i64,
    failed: i64,
    upstream_n: i64,
    upstream_ms: f64,
    recent: Vec<Block>,
    dirty: bool,
}

#[derive(Default)]
pub struct Stats(Mutex<Inner>);

impl Inner {
    fn reset_day(&mut self, t: String) {
        self.blocked = BTreeMap::new();
        self.day = t;
        self.answered = 0;
        self.failed = 0;
        self.upstream_n = 0;
        self.upstream_ms = 0.0;
    }
    fn roll(&mut self) {
        let t = today();
        if self.day != t {
            self.reset_day(t);
            self.dirty = true;
        }
    }
}

impl Stats {
    pub fn new() -> Stats {
        let s = Stats::default();
        s.lock().day = today();
        s
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// block notes a blocked lookup of name, which the list has as listed
    /// (name or a parent of it), in category. A repeat within a minute among
    /// the last 5 entries counts on that entry.
    pub fn block(&self, name: &str, listed: &str, category: &str) {
        let mut s = self.lock();
        s.roll();
        *s.blocked.entry(category.to_string()).or_insert(0) += 1;
        let listed = if listed == name { "" } else { listed };
        let now = Local::now();
        let cn = clean(name);
        let n = s.recent.len();
        for i in (n.saturating_sub(5)..n).rev() {
            let r = &mut s.recent[i];
            let fresh = r
                .time
                .is_some_and(|t| now.signed_duration_since(t) < chrono::Duration::minutes(1));
            if r.name == cn && fresh {
                r.count += 1;
                return;
            }
        }
        s.recent.push(Block {
            time: Some(now),
            name: cn,
            listed: clean(listed),
            category: clean(category),
            count: 1,
        });
        if s.recent.len() > MAX_RECENT {
            let extra = s.recent.len() - MAX_RECENT;
            s.recent.drain(..extra);
        }
    }

    /// forwarded notes a lookup passed on to the PC's DNS servers: answered
    /// in d, or failed.
    pub fn forwarded(&self, d: Duration, ok: bool) {
        let mut s = self.lock();
        s.roll();
        if ok {
            s.answered += 1;
            s.upstream_n += 1;
            s.upstream_ms += (d.as_micros() as i64) as f64 / 1000.0;
        } else {
            s.failed += 1;
        }
    }

    /// A copy of today's figures.
    pub fn snapshot(&self) -> StatsView {
        let mut s = self.lock();
        let t = today();
        if s.day != t {
            s.reset_day(t); // not dirty: Go's Snapshot doesn't roll
        }
        let mut v = StatsView {
            day: s.day.clone(),
            blocked: s.blocked.clone(),
            answered: s.answered,
            failed: s.failed,
            recent: s.recent.clone(),
            ..Default::default()
        };
        v.blocked_total = s.blocked.values().sum();
        if s.upstream_n > 0 {
            v.upstream_avg_ms = s.upstream_ms / s.upstream_n as f64;
        }
        v
    }

    /// restore takes back what stats.json had: the recent blocks always, the
    /// counts only if they are today's.
    pub fn restore(&self, v: &StatsView) {
        let mut s = self.lock();
        let r = &v.recent[v.recent.len().saturating_sub(MAX_RECENT)..];
        s.recent = r
            .iter()
            .map(|b| Block {
                name: clean(&b.name),
                listed: clean(&b.listed),
                category: clean(&b.category),
                ..b.clone()
            })
            .collect();
        if v.day != today() {
            return;
        }
        s.day = v.day.clone();
        s.answered = v.answered;
        s.failed = v.failed;
        s.blocked = v.blocked.clone();
        s.upstream_n = v.answered;
        s.upstream_ms = v.answered as f64 * v.upstream_avg_ms;
    }

    /// clear forgets the recent blocks (`aba netshield forget`).
    pub fn clear(&self) {
        let mut s = self.lock();
        s.recent.clear();
        s.dirty = true;
    }

    /// take_dirty reports whether there's something new to save, and resets it.
    pub fn take_dirty(&self) -> bool {
        std::mem::take(&mut self.lock().dirty)
    }
}

/// How many lookups v blocked today (0 if v is another day's).
pub fn blocked_today(v: &StatsView) -> i64 {
    if v.day == today() { v.blocked_total } else { 0 }
}

/// stats.json as Go writes it (compact `json.Marshal`).
pub fn marshal_view(v: &StatsView) -> anyhow::Result<String> {
    crate::gojson::marshal(v)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn block_merges_repeats_and_cleans() {
        let s = Stats::new();
        s.block("Ads.Example.com", "example.com", "ads");
        s.block("ads.example.com", "example.com", "ads");
        s.block("x y.example.com", "x y.example.com", "ads");
        let v = s.snapshot();
        assert_eq!(v.blocked_total, 3);
        assert_eq!(v.recent.len(), 2);
        assert_eq!(v.recent[0].name, "ads.example.com");
        assert_eq!(v.recent[0].count, 2);
        assert_eq!(v.recent[1].name, "x?y.example.com");
        assert_eq!(v.recent[1].listed, "");
    }

    #[test]
    fn recent_keeps_the_newest_50() {
        let s = Stats::new();
        for i in 0..60 {
            s.block(&format!("n{i}.example.com"), "", "malware");
        }
        let v = s.snapshot();
        assert_eq!(v.recent.len(), MAX_RECENT);
        assert_eq!(v.recent[0].name, "n10.example.com");
    }

    #[test]
    fn stats_file_round_trip() {
        let s = Stats::new();
        s.block("a.example.com", "example.com", "ads");
        s.forwarded(Duration::from_millis(20), true);
        s.forwarded(Duration::from_millis(40), true);
        s.forwarded(Duration::ZERO, false);
        let v = s.snapshot();
        let j = marshal_view(&v).unwrap();
        assert!(j.starts_with(&format!(
            "{{\"day\":\"{}\",\"blocked\":{{\"ads\":1}}",
            today()
        )));
        assert!(j.contains("\"blockedTotal\":1,\"answered\":2,\"failed\":1,\"upstreamAvgMs\":30"));
        let back: StatsView = serde_json::from_str(&j).unwrap();
        let t = Stats::new();
        t.restore(&back);
        let w = t.snapshot();
        assert_eq!(w.answered, 2);
        assert_eq!(w.upstream_avg_ms, 30.0);
        assert_eq!(w.recent.len(), 1);
        assert_eq!(blocked_today(&w), 1);
    }

    #[test]
    fn restore_of_another_day_keeps_only_recent() {
        let v = StatsView {
            day: "2001-01-01".into(),
            answered: 9,
            recent: vec![Block {
                name: "a.b.com".into(),
                ..Default::default()
            }],
            ..Default::default()
        };
        let s = Stats::new();
        s.restore(&v);
        let w = s.snapshot();
        assert_eq!(w.answered, 0);
        assert_eq!(w.recent.len(), 1);
        assert_eq!(blocked_today(&v), 0);
    }
}
