//! Versions and the update card (Go: appapi.parseVersion, Newer, updateView).

use super::Source;
use super::types::UpdateView;

/// A release (no `-beta.N`) sorts after every beta of the same version.
const RELEASE: i64 = 1 << 30;

/// One part of a version: 1 to 6 digits, no leading zero (but "0" is fine).
fn part(s: &str) -> Option<i64> {
    let ok = (1..=6).contains(&s.len())
        && s.bytes().all(|b| b.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    ok.then(|| s.parse().ok()).flatten()
}

/// parseVersion: "v1.2.3" or "v1.2.3-beta.N" as four numbers that sort.
pub(crate) fn parse_version(s: &str) -> Option<[i64; 4]> {
    let s = s.trim().strip_prefix('v')?;
    let (core, pre) = match s.split_once('-') {
        Some((c, p)) => (c, Some(p)),
        None => (s, None),
    };
    let beta = match pre {
        None => RELEASE,
        Some(p) => {
            let n = part(p.strip_prefix("beta.")?)?;
            if n == 0 {
                return None;
            }
            n
        }
    };
    let mut v = [0, 0, 0, beta];
    let mut parts = core.split('.');
    for slot in v.iter_mut().take(3) {
        *slot = part(parts.next()?)?;
    }
    parts.next().is_none().then_some(v)
}

/// Newer: whether `b` is a later version than `a` (both must parse).
pub fn newer(a: &str, b: &str) -> bool {
    matches!((parse_version(a), parse_version(b)), (Some(x), Some(y)) if y > x)
}

fn is_beta(v: &str) -> bool {
    parse_version(v).is_some_and(|v| v[3] < RELEASE)
}

impl Source {
    /// updateView: the version card of the home screen.
    pub(crate) fn update_view(&self) -> UpdateView {
        let mut u = UpdateView {
            version: self.version.clone(),
            auto: self.cfg.auto_update,
            updatable: super::views_stubs::UPDATABLE,
            beta: self.cfg.update_channel.trim().eq_ignore_ascii_case("beta"),
            ..Default::default()
        };
        if let Some(us) = &self.state.update {
            u.latest = us.latest.clone();
            u.last_result = us.last_result.clone();
            u.last_check = us.last_check;
            u.updated_at = us.updated_at;
            // A beta is offered only to whoever chose the beta channel.
            if !u.latest.is_empty() && u.updatable && (u.beta || !is_beta(&u.latest)) {
                u.available = newer(&self.version, &u.latest);
            }
        }
        u
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare() {
        assert!(newer("v0.12.3", "v0.12.4"));
        assert!(!newer("v0.12.4", "v0.12.3"));
        assert!(!newer("v0.12.3", "v0.12.3"));
        assert!(newer("v0.9.9", "v0.10.0"));
        // betas come before their release, and in order
        assert!(newer("v0.13.0-beta.1", "v0.13.0"));
        assert!(newer("v0.13.0-beta.1", "v0.13.0-beta.2"));
        assert!(newer("v0.12.3", "v0.13.0-beta.1"));
        assert!(!newer("v0.13.0", "v0.13.0-beta.9"));
    }

    #[test]
    fn versions_rejected() {
        for bad in [
            "0.12.3",
            "v0.12",
            "v0.12.3.4",
            "v01.2.3",
            "v0.12.3-beta.0",
            "v0.12.3-beta.01",
            "v0.12.3-rc.1",
            "v1234567.0.0",
            "v0.x.3",
            "",
        ] {
            assert_eq!(parse_version(bad), None, "{bad}");
        }
        assert_eq!(parse_version(" v0.0.0 "), Some([0, 0, 0, RELEASE]));
        assert!(!newer("garbage", "v1.0.0"));
        assert!(is_beta("v1.0.0-beta.3") && !is_beta("v1.0.0"));
    }
}
