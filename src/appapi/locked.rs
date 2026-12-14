//! What a non-administrator sees (Go: appapi.LoadLocked, LockedView).

use chrono::{DateTime, Duration, Local};

use super::snapshot::STALE;
use super::types::{HealthItem, Locked};
use crate::config::{self, Public};

/// LoadLocked: the locked view from the status file anyone may read.
pub fn load_locked(version: &str) -> Locked {
    load_locked_for(version, "")
}

/// Same, for the window opened on alert `alert_id` (kept only when it looks
/// like an alert's ID).
pub fn load_locked_for(version: &str, alert_id: &str) -> Locked {
    // guess: Go keeps what LoadPublic returned for one particular error
    // (errors.Is against a package error we can't name); an unreadable status
    // file reads here as "no status", which shows as not running.
    let public = config::load_public().ok();
    let alert = if super::valid_alert_id(alert_id) {
        alert_id
    } else {
        ""
    };
    locked_view(public.as_ref(), version, alert, Local::now())
}

/// LockedView: the status file as the locked window shows it.
pub fn locked_view(
    p: Option<&Public>,
    version: &str,
    alert_id: &str,
    now: DateTime<Local>,
) -> Locked {
    let mut l = Locked {
        schema: super::SCHEMA,
        mode: "locked".into(),
        version: version.into(),
        alert: alert_id.into(),
        ..Default::default()
    };
    let Some(p) = p else {
        l.state = "stopped".into();
        l.headline = "Not running".into();
        return l;
    };
    if !p.version.is_empty() {
        l.version = p.version.clone();
    }
    l.baits = p.baits as i64;
    l.baits_healthy = p.baits_healthy as i64;
    l.open_alerts = p.waiting.unwrap_or(p.open_alerts) as i64;
    l.heartbeat = p.heartbeat;
    l.health = p
        .health
        .iter()
        .map(|h| HealthItem {
            name: h.name.clone(),
            ok: h.ok,
            detail: h.detail.clone(),
        })
        .collect();
    l.isolated = p.isolated_since.is_some();
    l.something_frozen = p.frozen > 0
        || match p.cut_off {
            Some(n) => n > 0,
            None => p.blocked > 0 && p.open_alerts > 0,
        };
    let problem = p.baits == 0 || p.baits_healthy < p.baits || p.health.iter().any(|h| !h.ok);
    let stale = p
        .heartbeat
        .is_none_or(|h| now - h > Duration::seconds(STALE));
    let (state, headline) = if stale {
        ("stopped", "Not running")
    } else if l.isolated {
        ("isolated", "Offline: something was caught")
    } else if l.something_frozen {
        ("frozen", "Something is frozen")
    } else if problem {
        ("attention", "Needs a look")
    } else {
        ("protected", "Protected")
    };
    l.state = state.into();
    l.headline = headline.into();
    l
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn states() {
        let now = Local::now();
        assert_eq!(locked_view(None, "v1", "", now).state, "stopped");
        let mut p = Public {
            version: "v0.12.3".into(),
            heartbeat: Some(now - Duration::seconds(10)),
            baits: 3,
            baits_healthy: 3,
            ..Default::default()
        };
        let l = locked_view(Some(&p), "v1", "x", now);
        assert_eq!(
            (l.state.as_str(), l.version.as_str()),
            ("protected", "v0.12.3")
        );
        assert_eq!(l.alert, "x");
        p.blocked = 1;
        p.open_alerts = 2;
        let l = locked_view(Some(&p), "v1", "", now);
        assert!(l.something_frozen);
        assert_eq!((l.state.as_str(), l.open_alerts), ("frozen", 2));
        p.cut_off = Some(0);
        p.waiting = Some(5);
        let l = locked_view(Some(&p), "v1", "", now);
        assert_eq!((l.state.as_str(), l.open_alerts), ("protected", 5));
        p.baits_healthy = 2;
        assert_eq!(locked_view(Some(&p), "v1", "", now).state, "attention");
        p.isolated_since = Some(now);
        assert_eq!(locked_view(Some(&p), "v1", "", now).state, "isolated");
        p.heartbeat = Some(now - Duration::seconds(STALE + 1));
        assert_eq!(locked_view(Some(&p), "v1", "", now).state, "stopped");
    }
}
