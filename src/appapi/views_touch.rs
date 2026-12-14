//! The home screen's "bait touches, last 30 days" (Go: appapi.touchChart and
//! activity.(*Log).Last).

use chrono::{DateTime, Days, Local};

use super::Source;
use super::types::{ActivityDay, ActivityLog, TouchCatch, TouchChart, TouchDay};
use super::views_rows::caught;

const DAYS: u64 = 30;

fn day(t: DateTime<Local>) -> String {
    t.format("%Y-%m-%d").to_string()
}

/// activity.(*Log).Last: the last `n` days up to `now`, oldest first, a
/// zero day for each the log has nothing for.
pub(crate) fn last(log: &ActivityLog, now: DateTime<Local>, n: u64) -> Vec<ActivityDay> {
    (0..n)
        .rev()
        .map(|i| {
            let date = day(now.checked_sub_days(Days::new(i)).unwrap_or(now));
            log.days
                .iter()
                .rev()
                .find(|d| d.date == date)
                .cloned()
                .unwrap_or(ActivityDay {
                    date,
                    ..Default::default()
                })
        })
        .collect()
}

impl Source {
    pub(crate) fn touch_chart(&self, log: &ActivityLog) -> TouchChart {
        let days = last(log, self.now, DAYS);
        let mut tc = TouchChart::default();
        for d in &days {
            tc.days.push(TouchDay {
                date: d.date.clone(),
                quiet: d.quiet,
                alerts: d.alerts,
            });
            tc.total += d.quiet + d.alerts;
            tc.quiet += d.quiet;
        }
        let (first, end) = (&days[0].date, &days[days.len() - 1].date);
        // The day ABA was installed, when it falls inside the chart.
        if let Some(at) = self.cfg.installed_at {
            let from = day(at);
            if &from > first && &from <= end {
                tc.from = from;
            }
        }
        for a in self.alerts.iter().rev() {
            let Some(t) = a.time else { continue };
            let date = day(t);
            if &date < first || &date > end || a.test || a.process.is_none() {
                continue;
            }
            let r = self.row(a);
            if !caught(&r.outcome, a.tier.as_str()) {
                continue;
            }
            let who = match r.category.as_str() {
                "stealer" => "Stealer",
                "miner" => "Hidden miner",
                "clipper" => "Clipper",
                _ if !r.program.is_empty() => r.program.as_str(),
                _ => "Program",
            };
            let what = match r.outcome.as_str() {
                "frozen" => " frozen",
                "killed" => " killed",
                "cut-off" => " cut off",
                "resumed" => " let go",
                "stopped" => " stopped",
                _ => " caught",
            };
            tc.catches.push(TouchCatch {
                alert_id: a.id.clone(),
                date,
                time: a.time,
                label: format!("{who}{what}"),
                icon: r.icon,
            });
        }
        tc
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{Alert, Process};
    use chrono::TimeZone;

    fn src(now: DateTime<Local>) -> Source {
        Source {
            version: "v0.12.3".into(),
            now,
            cfg: Default::default(),
            state: Default::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        }
    }

    #[test]
    fn buckets_thirty_days() {
        let now = Local.with_ymd_and_hms(2026, 3, 10, 12, 0, 0).unwrap();
        let log = ActivityLog {
            days: vec![
                ActivityDay {
                    date: "2026-03-10".into(),
                    quiet: 2,
                    alerts: 1,
                    blocked: 0,
                },
                ActivityDay {
                    date: "2026-02-09".into(), // today-29, the first day
                    quiet: 4,
                    alerts: 0,
                    blocked: 0,
                },
                ActivityDay {
                    date: "2026-02-08".into(), // too old
                    quiet: 9,
                    alerts: 9,
                    blocked: 0,
                },
            ],
            ..Default::default()
        };
        let mut s = src(now);
        s.cfg.installed_at = Some(Local.with_ymd_and_hms(2026, 3, 1, 9, 0, 0).unwrap());
        let mut a = Alert {
            id: "20260305-101010-abcd".into(),
            time: Some(Local.with_ymd_and_hms(2026, 3, 5, 10, 10, 10).unwrap()),
            kind: "miner".into(),
            process: Some(Process {
                image: r"C:\x\xmrig.exe".into(),
                ..Default::default()
            }),
            status: "open".into(),
            ..Default::default()
        };
        a.tier = crate::config::TIER_CRITICAL;
        let mut old = a.clone();
        old.time = Some(Local.with_ymd_and_hms(2026, 1, 1, 0, 0, 0).unwrap());
        s.alerts = vec![a, old];

        let tc = s.touch_chart(&log);
        assert_eq!(tc.days.len(), 30);
        assert_eq!(tc.days[0].date, "2026-02-09");
        assert_eq!(tc.days[0].quiet, 4);
        assert_eq!(tc.days[29].date, "2026-03-10");
        assert_eq!((tc.days[29].quiet, tc.days[29].alerts), (2, 1));
        assert_eq!(tc.days[15].quiet, 0);
        assert_eq!((tc.total, tc.quiet), (7, 6));
        assert_eq!(tc.from, "2026-03-01");
        assert_eq!(tc.catches.len(), 1);
        assert_eq!(tc.catches[0].date, "2026-03-05");
    }
}
