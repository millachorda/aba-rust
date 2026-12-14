//! Go: closed package `internal/weekly` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! The weekly summary sent to the phone: when it is due (Sunday evening), what
//! it counts, and how it reads.

use chrono::{DateTime, Datelike, Duration, Local, NaiveDate, TimeZone, Timelike, Weekday};

use crate::alerts::Alert;
use crate::config::{
    ACTION_BLOCK_PROGRAM, ACTION_FREEZE, ACTION_ISOLATE, ACTION_KILL, State, TIER_CRITICAL,
    WeeklyState,
};

/// What a week held (Go: the struct `This` returns and `Message` takes).
// guess: type and field names; the order and types are the binary's.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Summary {
    /// Baits planted (not retired).
    pub baits: i64,
    /// Baits whose status is "ok".
    pub armed: i64,
    /// Catches in the last 7 days.
    pub catches: i64,
    /// Harmless touches noted (activity days' Quiet).
    pub touches: i64,
    /// Alerts waiting for the user's answer.
    pub waiting: i64,
    /// NetShield is on.
    pub net_shield: bool,
    /// Unwanted sites NetShield blocked.
    pub blocked: i64,
    /// The computer's name for the title; This leaves it empty, the service fills it.
    pub name: String,
}

/// Slot is this week's send time: the last Sunday 18:00 (local time) at or before now.
pub fn slot(now: DateTime<Local>) -> DateTime<Local> {
    let mut day = now.date_naive();
    loop {
        if day.weekday() == Weekday::Sun
            && let Some(s) = at_six(day)
            && s <= now
        {
            return s;
        }
        day = day.pred_opt().unwrap_or(day);
    }
}

/// 18:00 local on day (Go's time.Date normalises a DST gap; the earliest time
/// that exists is close enough).
fn at_six(day: NaiveDate) -> Option<DateTime<Local>> {
    let t = day.and_hms_opt(18, 0, 0)?;
    Local.from_local_datetime(&t).earliest().or_else(|| {
        Local
            .from_local_datetime(&(t + Duration::hours(1)))
            .earliest()
    })
}

/// Due says whether to send the summary now. since is when the summary was
/// turned on (None: off); st is what was sent and tried.
pub fn due(now: DateTime<Local>, since: Option<DateTime<Local>>, st: &WeeklyState) -> bool {
    let Some(since) = since else {
        return false;
    };
    let s = slot(now);
    // Turned on after this week's slot, or the slot is over 3 days old.
    if since > s || now - s > Duration::hours(78) {
        return false;
    }
    let h = now.hour();
    if !(9..21).contains(&h) {
        return false;
    }
    let day = Duration::hours(24);
    // Already sent this week (a send time past slot+24h is a clock that moved: send again).
    if st.sent.is_some_and(|t| t >= s && t <= s + day) {
        return false;
    }
    match st.tried {
        Some(t) if t >= s && t <= s + day => st.tries < 4 && now - t >= Duration::hours(1),
        _ => true,
    }
}

/// Tried records an attempt at now (sent: it went out). Tries restart each week.
pub fn tried(st: WeeklyState, now: DateTime<Local>, sent: bool) -> WeeklyState {
    let mut st = st;
    let s = slot(now);
    if st
        .tried
        .is_none_or(|t| t < s || t > s + Duration::hours(24))
    {
        st.tries = 0;
    }
    st.tried = Some(now);
    st.tries += 1;
    if sent {
        st.sent = Some(now);
    }
    st
}

/// Message is the summary's title and body. where_ names the place the
/// reports are in ("PC").
pub fn message(s: &Summary, where_: &str) -> (String, String) {
    let title = if s.name.is_empty() {
        "ABA weekly summary".to_string()
    } else {
        format!("ABA weekly summary ({})", s.name)
    };
    let mut parts = Vec::new();
    if s.baits == 0 {
        parts.push("no baits planted".to_string());
    } else if s.armed >= s.baits {
        parts.push(plural(s.baits, "bait armed", "baits armed"));
    } else {
        parts.push(format!(
            "{} of {} baits armed ({})",
            num(s.armed),
            num(s.baits),
            plural(s.baits - s.armed, "needs a look", "need a look")
        ));
    }
    parts.push(plural(s.catches, "catch", "catches"));
    if s.touches > 0 {
        parts.push(plural(
            s.touches,
            "harmless touch noted",
            "harmless touches noted",
        ));
    }
    if s.net_shield {
        parts.push(format!(
            "NetShield blocked {}",
            plural(s.blocked, "unwanted site", "unwanted sites")
        ));
    }
    let quiet = s.catches == 0 && s.waiting == 0 && s.armed == s.baits && s.baits > 0;
    let lead = if quiet {
        "All quiet this week: "
    } else {
        "This week: "
    };
    let mut body = format!("{lead}{}.", parts.join(", "));
    if s.waiting > 0 {
        body = format!(
            "{body} {} for your answer on the {where_}.",
            plural(s.waiting, "alert waits", "alerts wait")
        );
    } else if s.catches > 0 {
        body = format!("{body} The reports are in ABA on the {where_}.");
    }
    (title, body)
}

/// "1 one" or "n many" (Go: inlined `plural`).
fn plural(n: i64, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{} {many}", num(n))
    }
}

/// num writes n with thousands commas (negative numbers as they are).
fn num(n: i64) -> String {
    let mut s = n.to_string();
    if n < 0 {
        return s;
    }
    let mut i = s.len() as i64 - 3;
    while i > 0 {
        s.insert(i as usize, ',');
        i -= 3;
    }
    s
}

/// Caught says whether an alert is a real catch: not a test, with a program,
/// not noted or trusted by the user, and critical or acted on.
pub fn caught(a: &Alert) -> bool {
    if a.test || a.process.is_none() || a.status == "noted" {
        return false;
    }
    let note = a.note.to_lowercase();
    if note.contains("trusted this program") || note.contains("said it was yours") {
        return false;
    }
    a.tier == TIER_CRITICAL
        || [
            ACTION_FREEZE,
            ACTION_BLOCK_PROGRAM,
            ACTION_ISOLATE,
            ACTION_KILL,
        ]
        .iter()
        .any(|act| a.actions.iter().any(|r| r.action == *act && r.ok))
}

/// This counts the week before now. days are the last days of activity;
/// waiting says if an alert waits for an answer.
///
/// Go: `This(now, st, list, days, netShield)` calls `alerts.Answers(a, st)`;
/// that isn't ported yet, so the caller passes it in
/// (`|a| !alerts::answers(a, st).is_empty()`).
pub fn this(
    now: DateTime<Local>,
    st: &State,
    list: &[Alert],
    net_shield: bool,
    days: &[crate::activity::Day],
    waiting: impl Fn(&Alert) -> bool,
) -> Summary {
    let mut s = Summary {
        net_shield,
        ..Default::default()
    };
    for b in st.baits.values() {
        if b.status == "retired" {
            continue;
        }
        s.baits += 1;
        if b.status == "ok" {
            s.armed += 1;
        }
    }
    let start = now - Duration::days(7);
    for a in list {
        if a.time.is_some_and(|t| t > start && t <= now) && caught(a) {
            s.catches += 1;
        }
        if waiting(a) {
            s.waiting += 1;
        }
    }
    for d in days {
        s.touches += d.quiet;
        s.blocked += d.blocked;
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: &str) -> DateTime<Local> {
        let t = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M").unwrap();
        Local.from_local_datetime(&t).earliest().unwrap()
    }

    #[test]
    fn slot_is_last_sunday_six() {
        // 2026-12-13 is a Sunday.
        assert_eq!(slot(at("2026-12-13 18:00")), at("2026-12-13 18:00"));
        assert_eq!(slot(at("2026-12-13 17:59")), at("2026-12-06 18:00"));
        assert_eq!(slot(at("2026-12-16 10:00")), at("2026-12-13 18:00"));
    }

    #[test]
    fn due_rules() {
        let on = Some(at("2026-01-01 00:00"));
        let st = WeeklyState::default();
        assert!(!due(at("2026-12-13 19:00"), None, &st));
        assert!(due(at("2026-12-13 19:00"), on, &st));
        assert!(!due(
            at("2026-12-13 19:00"),
            Some(at("2026-12-13 18:30")),
            &st
        ));
        assert!(!due(at("2026-12-13 21:00"), on, &st), "too late in the day");
        assert!(!due(at("2026-12-14 08:59"), on, &st), "too early");
        assert!(
            due(at("2026-12-16 20:59"), on, &st),
            "3 days late is still fine"
        );
        assert!(
            !due(at("2026-12-17 09:00"), on, &st),
            "over 78 h after the slot"
        );
        let sent = WeeklyState {
            sent: Some(at("2026-12-13 18:05")),
            ..Default::default()
        };
        assert!(!due(at("2026-12-13 19:00"), on, &sent));
        let st = tried(WeeklyState::default(), at("2026-12-13 19:00"), false);
        assert_eq!(st.tries, 1);
        assert!(
            !due(at("2026-12-13 19:30"), on, &st),
            "an hour between tries"
        );
        assert!(due(at("2026-12-13 20:00"), on, &st));
        let mut st = st;
        for h in ["20:00", "20:00", "20:00"] {
            st = tried(st, at(&format!("2026-12-13 {h}")), false);
        }
        assert_eq!(st.tries, 4);
        assert!(!due(at("2026-12-14 12:00"), on, &st), "4 tries a week");
        let next = tried(st, at("2026-12-20 19:00"), true);
        assert_eq!((next.tries, next.sent), (1, Some(at("2026-12-20 19:00"))));
    }

    #[test]
    fn message_reads() {
        assert_eq!(num(1234567), "1,234,567");
        assert_eq!(num(123), "123");
        assert_eq!(num(-1234), "-1234");
        let quiet = Summary {
            baits: 5,
            armed: 5,
            ..Default::default()
        };
        assert_eq!(
            message(&quiet, "PC"),
            (
                "ABA weekly summary".into(),
                "All quiet this week: 5 baits armed, 0 catches.".into()
            )
        );
        let busy = Summary {
            baits: 3,
            armed: 2,
            catches: 1,
            touches: 1200,
            waiting: 2,
            net_shield: true,
            blocked: 1,
            name: "DESK".into(),
        };
        assert_eq!(
            message(&busy, "PC"),
            (
                "ABA weekly summary (DESK)".into(),
                "This week: 2 of 3 baits armed (1 needs a look), 1 catch, 1,200 harmless touches noted, NetShield blocked 1 unwanted site. 2 alerts wait for your answer on the PC.".into()
            )
        );
        let caught = Summary {
            catches: 2,
            ..Default::default()
        };
        assert_eq!(
            message(&caught, "PC").1,
            "This week: no baits planted, 2 catches. The reports are in ABA on the PC."
        );
    }
}
