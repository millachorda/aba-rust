//! Go: closed package `internal/activity` (re-implemented from ABA 0.12.3's
//! aba.exe; aba-app.exe has the read side).
//!
//! A day-by-day count of what touched the baits: harmless touches ABA only
//! noted (quiet), alerts, and sites NetShield blocked. The window's touch
//! chart reads it. The service records into it (`Recorder`) and writes it
//! now and then (`Flush`) to `activity.json` in ABA's data folder.

use std::sync::Mutex;

use chrono::{DateTime, Duration, Local, NaiveDate};
use serde::{Deserialize, Serialize};

/// The file's layout version.
pub const VERSION: i64 = 1;

/// How many days the log keeps.
pub const DAYS: usize = 35;

/// No count goes above this.
const MAX_COUNT: i64 = 10_000_000;

/// The biggest file Load reads.
const MAX_FILE: usize = 1 << 16;

const DATE: &str = "%Y-%m-%d";

/// Go: `activity.Day`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Day {
    #[serde(rename = "date")]
    pub date: String,
    #[serde(rename = "quiet", skip_serializing_if = "is_zero", default)]
    pub quiet: i64,
    #[serde(rename = "alerts", skip_serializing_if = "is_zero", default)]
    pub alerts: i64,
    #[serde(rename = "blocked", skip_serializing_if = "is_zero", default)]
    pub blocked: i64,
}

fn is_zero(n: &i64) -> bool {
    *n == 0
}

fn is_false(b: &bool) -> bool {
    !*b
}

impl Day {
    /// Touches is every bait touch of the day (Go: `Day.Touches`).
    pub fn touches(&self) -> i64 {
        self.quiet + self.alerts
    }
}

/// Go: `activity.Log`.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Log {
    #[serde(rename = "version", default)]
    pub version: i64,
    #[serde(rename = "since", with = "crate::gojson::gotime", default)]
    pub since: Option<DateTime<Local>>,
    /// The first days came from the alerts already there, not from counting.
    #[serde(rename = "seeded", skip_serializing_if = "is_false", default)]
    pub seeded: bool,
    #[serde(
        rename = "days",
        deserialize_with = "crate::gojson::null_default",
        default
    )]
    pub days: Vec<Day>,
}

/// File is where the log lives (Go: `activity.File`).
pub fn file() -> String {
    crate::paths::join(&[&crate::paths::data_dir(), "activity.json"])
}

fn date(t: &DateTime<Local>) -> String {
    t.format(DATE).to_string()
}

fn valid_date(d: &str) -> bool {
    d.len() == 10 && NaiveDate::parse_from_str(d, DATE).is_ok()
}

/// `t.AddDate(0, 0, -n)`.
fn days_before(t: &DateTime<Local>, n: i64) -> DateTime<Local> {
    let d = t.date_naive() - Duration::days(n);
    d.and_time(t.time())
        .and_local_timezone(Local)
        .earliest()
        .unwrap_or(*t - Duration::days(n))
}

/// Load reads the log at `path` (Go: `activity.Load`).
pub fn load(path: &str) -> std::io::Result<Log> {
    use std::io::Read;
    let f = std::fs::File::open(path)?;
    let mut b = Vec::new();
    f.take(MAX_FILE as u64 + 1).read_to_end(&mut b)?;
    if b.len() > MAX_FILE {
        return Err(std::io::Error::other(format!(
            "{path} is too big to be ABA's ({MAX_FILE} bytes or more)"
        )));
    }
    let mut l: Log = serde_json::from_slice(&b).map_err(|e| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, format!("{path}: {e}"))
    })?;
    if l.version != VERSION {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("{path}: version {}, not {VERSION}", l.version),
        ));
    }
    l.tidy(Local::now());
    Ok(l)
}

/// Save writes the log through a temporary file (Go: `activity.Save`).
pub fn save(path: &str, l: &Log) -> anyhow::Result<()> {
    let b = crate::gojson::marshal(l)?;
    std::fs::create_dir_all(crate::gofs::dir(path))?;
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, b)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Seed starts a log from the alerts already there: the bait touches of the
/// last 35 days, quiet ("noted") or alerts (Go: `activity.Seed`).
pub fn seed(alerts: &[crate::alerts::Alert], now: DateTime<Local>) -> Log {
    let mut l = Log {
        version: VERSION,
        since: Some(now),
        ..Default::default()
    };
    let from = days_before(&now, DAYS as i64);
    for a in alerts {
        let Some(t) = a.time else { continue };
        if a.test || t < from || t > now || a.baits.is_empty() {
            continue;
        }
        let n = a.baits.len() as i64;
        if a.status == "noted" {
            l.add(t, n, 0);
        } else {
            l.add(t, 0, n);
        }
    }
    l.seeded = true;
    l
}

impl Log {
    /// day is the day `date`, added (in order) if the log hasn't got it.
    fn day(&mut self, date: &str) -> &mut Day {
        let i = match self.days.iter().position(|d| d.date == date) {
            Some(i) => i,
            None => {
                self.days.push(Day {
                    date: date.to_string(),
                    ..Default::default()
                });
                self.days.sort_by(|a, b| a.date.cmp(&b.date));
                self.days
                    .iter()
                    .position(|d| d.date == date)
                    .expect("just added")
            }
        };
        &mut self.days[i]
    }

    /// Add counts touches on `t`'s day (Go: `(*Log).Add`).
    pub fn add(&mut self, t: DateTime<Local>, quiet: i64, alerts: i64) {
        let d = self.day(&date(&t));
        if quiet >= 0 {
            d.quiet = (d.quiet + quiet).min(MAX_COUNT);
        }
        if alerts >= 0 {
            d.alerts = (d.alerts + alerts).min(MAX_COUNT);
        }
        self.tidy(t);
    }

    /// SetBlocked raises the day's blocked count to `n`; it never lowers it
    /// (Go: `(*Log).SetBlocked`).
    pub fn set_blocked(&mut self, day: &str, n: i64, now: DateTime<Local>) {
        if n <= 0 || !valid_date(day) {
            return;
        }
        let d = self.day(day);
        if d.blocked < n {
            d.blocked = n.min(MAX_COUNT);
        }
        self.tidy(now);
    }

    /// tidy drops bad and old days (older than 34 days before `now`), clamps
    /// the counts, merges days that appear twice and keeps the last 35.
    fn tidy(&mut self, now: DateTime<Local>) {
        let cutoff = date(&days_before(&now, DAYS as i64 - 1));
        let mut keep: Vec<Day> = self
            .days
            .drain(..)
            .filter(|d| valid_date(&d.date) && d.date >= cutoff)
            .map(|d| Day {
                quiet: d.quiet.clamp(0, MAX_COUNT),
                alerts: d.alerts.clamp(0, MAX_COUNT),
                blocked: d.blocked.clamp(0, MAX_COUNT),
                ..d
            })
            .collect();
        keep.sort_by(|a, b| a.date.cmp(&b.date));
        let mut out: Vec<Day> = Vec::with_capacity(keep.len());
        for d in keep {
            match out.last_mut() {
                Some(last) if last.date == d.date => {
                    last.quiet = (last.quiet + d.quiet).min(MAX_COUNT);
                    last.alerts = (last.alerts + d.alerts).min(MAX_COUNT);
                    last.blocked = last.blocked.max(d.blocked);
                }
                _ => out.push(d),
            }
        }
        if out.len() > DAYS {
            out.drain(..out.len() - DAYS);
        }
        self.days = out;
    }

    /// Last is the last `n` days up to `now`, oldest first, with the days the
    /// log hasn't got as zero (Go: `(*Log).Last`).
    pub fn last(&self, n: usize, now: DateTime<Local>) -> Vec<Day> {
        (0..n)
            .rev()
            .map(|i| {
                let key = date(&days_before(&now, i as i64));
                let mut d = self
                    .days
                    .iter()
                    .find(|d| d.date == key)
                    .cloned()
                    .unwrap_or_default();
                // guess: the zero days carry their date (the chart labels them).
                d.date = key;
                d
            })
            .collect()
    }
}

/// Recorder is the service's log: counts in memory, written by Flush
/// (Go: `activity.Recorder`).
pub struct Recorder {
    path: String,
    inner: Mutex<Inner>,
    /// Errf reports a failure to write the log (Go: `Recorder.Errf`).
    pub errf: Option<Box<dyn Fn(String) + Send + Sync>>,
}

struct Inner {
    log: Log,
    dirty: bool,
}

/// Open loads the log at `path`; with no log yet, it's seeded from
/// `history` (the alerts); a log that can't be read starts again
/// (Go: `activity.Open`).
pub fn open(
    path: &str,
    history: Option<&dyn Fn() -> Vec<crate::alerts::Alert>>,
    now: DateTime<Local>,
    errf: Option<Box<dyn Fn(String) + Send + Sync>>,
) -> Recorder {
    let (log, dirty) = match load(path) {
        Ok(l) => (l, false),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let h = history.map(|h| h()).unwrap_or_default();
            (seed(&h, now), true)
        }
        Err(e) => {
            if let Some(f) = &errf {
                f(format!("activity log: {e}: starting it again"));
            }
            let l = Log {
                version: VERSION,
                since: Some(now),
                ..Default::default()
            };
            (l, true)
        }
    };
    Recorder {
        path: path.to_string(),
        inner: Mutex::new(Inner { log, dirty }),
        errf,
    }
}

impl Recorder {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Touch counts one bait touch at `t`: quiet (only noted) or an alert
    /// (Go: `(*Recorder).Touch`).
    pub fn touch(&self, t: DateTime<Local>, quiet: bool) {
        let mut g = self.lock();
        if quiet {
            g.log.add(t, 1, 0);
        } else {
            g.log.add(t, 0, 1);
        }
        g.dirty = true;
    }

    /// Blocked records that NetShield blocked `n` sites on `day` so far
    /// (Go: `(*Recorder).Blocked`).
    pub fn blocked(&self, day: &str, n: i64) {
        let mut g = self.lock();
        if g.log.days.iter().any(|d| d.date == day && d.blocked >= n) {
            return;
        }
        g.log.set_blocked(day, n, Local::now());
        g.dirty = true;
    }

    /// Flush writes the log if it changed (Go: `(*Recorder).Flush`).
    pub fn flush(&self) {
        let mut g = self.lock();
        if !g.dirty {
            return;
        }
        g.log.tidy(Local::now());
        match save(&self.path, &g.log) {
            Ok(()) => g.dirty = false,
            Err(e) => {
                if let Some(f) = &self.errf {
                    f(format!("activity log: {e}"));
                }
            }
        }
    }

    /// Snapshot is a copy of the log (Go: `(*Recorder).Snapshot`).
    pub fn snapshot(&self) -> Log {
        self.lock().log.clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    fn at(y: i32, m: u32, d: u32) -> DateTime<Local> {
        Local.with_ymd_and_hms(y, m, d, 12, 0, 0).unwrap()
    }

    #[test]
    fn add_tidy_last() {
        let now = at(2026, 3, 10);
        let mut l = Log {
            version: VERSION,
            since: Some(now),
            ..Default::default()
        };
        l.add(now, 2, 0);
        l.add(at(2026, 3, 9), 0, 1);
        l.add(at(2025, 1, 1), 5, 5); // too old: tidied away
        l.set_blocked("2026-03-10", 7, now);
        l.set_blocked("2026-03-10", 3, now); // never lowers
        l.set_blocked("bad", 3, now);
        assert_eq!(l.days.len(), 2);
        assert_eq!(l.days[0].date, "2026-03-09");
        assert_eq!(l.days[1].touches(), 2);
        assert_eq!(l.days[1].blocked, 7);
        let last = l.last(3, now);
        let dates: Vec<_> = last.iter().map(|d| d.date.as_str()).collect();
        assert_eq!(dates, ["2026-03-08", "2026-03-09", "2026-03-10"]);
        assert_eq!(last[0].touches(), 0);

        l.days.push(Day {
            date: s("2026-03-09"),
            quiet: 1,
            alerts: -4,
            blocked: 2,
        });
        l.tidy(now);
        assert_eq!(l.days.len(), 2);
        assert_eq!(
            (l.days[0].quiet, l.days[0].alerts, l.days[0].blocked),
            (1, 1, 2)
        );
    }

    fn s(v: &str) -> String {
        v.to_string()
    }

    #[test]
    fn keeps_35_days() {
        let now = at(2026, 3, 10);
        let mut l = Log::default();
        for i in 0..50 {
            l.days.push(Day {
                date: date(&days_before(&now, i)),
                quiet: 1,
                ..Default::default()
            });
        }
        l.tidy(now);
        assert_eq!(l.days.len(), 35);
        assert_eq!(l.days[34].date, "2026-03-10");
    }

    #[test]
    fn file_round_trip_and_recorder() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("sub").join("activity.json");
        let p = p.to_str().unwrap();
        let now = Local::now();
        let hist = || {
            let mut a = crate::alerts::Alert {
                time: Some(now - Duration::minutes(1)),
                status: s("noted"),
                ..Default::default()
            };
            a.baits = vec![Default::default(), Default::default()];
            let mut b = a.clone();
            b.status = s("open");
            let mut t = a.clone();
            t.test = true;
            vec![a, b, t]
        };
        let r = open(p, Some(&hist), now, None);
        let snap = r.snapshot();
        assert!(snap.seeded);
        assert_eq!((snap.days[0].quiet, snap.days[0].alerts), (2, 2));
        r.touch(Local::now(), false);
        r.flush();
        let text = std::fs::read_to_string(p).unwrap();
        assert!(
            text.contains(r#""seeded":true,"days":[{"date":""#),
            "{text}"
        );
        assert!(!text.ends_with('\n'));
        let l = load(p).unwrap();
        assert_eq!(l.days[0].alerts, 3);
        std::fs::write(p, r#"{"version":2}"#).unwrap();
        let e = load(p).unwrap_err();
        assert!(e.to_string().ends_with("version 2, not 1"), "{e}");
        let r = open(p, None, Local::now(), None);
        assert!(!r.snapshot().seeded);
    }
}
