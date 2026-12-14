//! Ransomware undo (shadow copies) as Settings shows it (Go: appapi's
//! undoStatus and undoSupport, and the closed undo package's StatusFrom,
//! PolicyOf, ago, Size and DiskName).

use chrono::{DateTime, Duration, Local};

use super::Source;
use super::types::{UndoChoices, UndoCopy, UndoDisk, UndoStatus};
use crate::config;

/// How often a copy is made, how long one is kept, the disk share they may
/// take: what Settings offers, the first being the default.
pub const EVERY_HOURS: &[i64] = &[4, 2, 8, 24];
pub const KEEP_DAYS: &[i64] = &[3, 1, 7];
pub const CAP_PERCENT: &[i64] = &[3, 2, 5];
/// Also accepted when already set, never offered.
const CAP_ACCEPTED: &[i64] = &[10, 15, 20];

const UNSUPPORTED: &str = "ransomware undo isn't available on this system";

fn pick(list: &[i64], v: i64) -> i64 {
    if list.contains(&v) { v } else { list[0] }
}

/// Go: undo.PolicyOf, the part Settings shows: (every hours, keep days, cap %).
pub fn policy_of(u: &config::Undo) -> (i64, i64, i64) {
    let cap = if CAP_ACCEPTED.contains(&u.cap_percent) {
        u.cap_percent
    } else {
        pick(CAP_PERCENT, u.cap_percent)
    };
    (
        pick(EVERY_HOURS, u.every_hours),
        pick(KEEP_DAYS, u.keep_days),
        cap,
    )
}

/// Go: undoSupport.Supported with no stand-in: Windows' shadow copy API is
/// there (vssapi.dll exports CreateVssBackupComponentsInternal).
#[cfg(windows)]
pub fn undo_supported() -> Result<(), String> {
    use windows::Win32::System::LibraryLoader::{
        GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
    };
    use windows::core::{s, w};
    // SAFETY: loading a system DLL and looking up an export; nothing is called.
    let found = unsafe {
        LoadLibraryExW(w!("vssapi.dll"), None, LOAD_LIBRARY_SEARCH_SYSTEM32)
            .ok()
            .and_then(|dll| GetProcAddress(dll, s!("CreateVssBackupComponentsInternal")))
            .is_some()
    };
    if found {
        Ok(())
    } else {
        Err(UNSUPPORTED.into())
    }
}

#[cfg(not(windows))]
pub fn undo_supported() -> Result<(), String> {
    Err(UNSUPPORTED.into())
}

/// Go: undo.ago.
fn ago(d: Duration) -> String {
    let h = d.num_seconds() / 3600;
    if h >= 48 {
        format!("{} days", h / 24)
    } else {
        format!("{h} hours")
    }
}

/// Go: undo.Size.
pub fn size(n: i64) -> String {
    if n >= 1 << 30 {
        format!("{:.1} GB", n as f64 / (1u64 << 30) as f64)
    } else if n >= 1 << 20 {
        format!("{:.1} MB", n as f64 / (1u64 << 20) as f64)
    } else if n >= 1024 {
        format!("{} KB", n >> 10)
    } else {
        format!("{n} bytes")
    }
}

/// Go: undo.DiskName: a volume GUID path as its drive ("C:"), or as it is.
#[cfg(windows)]
pub fn disk_name(vol: &str) -> String {
    use windows::Win32::Storage::FileSystem::GetVolumePathNamesForVolumeNameW;
    use windows::core::HSTRING;
    let mut buf = [0u16; 512];
    let mut n = 0u32;
    // SAFETY: a NUL-terminated name and a buffer of the length we pass.
    if unsafe { GetVolumePathNamesForVolumeNameW(&HSTRING::from(vol), Some(&mut buf), &mut n) }
        .is_err()
    {
        return vol.to_string();
    }
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    let name = String::from_utf16_lossy(&buf[..end]);
    if name.is_empty() {
        return vol.to_string();
    }
    name.strip_suffix('\\').unwrap_or(&name).to_string()
}

#[cfg(not(windows))]
pub fn disk_name(vol: &str) -> String {
    vol.to_string()
}

/// Go: undo.StatusFrom.
pub fn status_from(
    support: Result<(), String>,
    c: &config::Config,
    s: &config::State,
    now: DateTime<Local>,
) -> UndoStatus {
    let mut st = UndoStatus {
        supported: true,
        choices: UndoChoices {
            every_hours: EVERY_HOURS.to_vec(),
            keep_days: KEEP_DAYS.to_vec(),
            cap_percent: CAP_PERCENT.to_vec(),
        },
        ..Default::default()
    };
    if let Err(why) = support {
        st.supported = false;
        st.why = why;
    }
    let u = &c.undo;
    (st.every_hours, st.keep_days, st.cap_percent) = policy_of(u);
    st.on = u.on && st.supported;

    if let Some(us) = &s.undo {
        for cp in &us.copies {
            st.copies += 1;
            if cp.held > Some(now) {
                st.held += 1;
            }
            if cp.created > st.newest {
                st.newest = cp.created;
            }
            if st.oldest.is_none() || cp.created < st.oldest {
                st.oldest = cp.created;
            }
        }
        st.disks = us.disks.iter().map(disk_of).collect();
        st.last_try = us.last_try;
        st.last_error = us.last_error.clone();
        st.last_skip = us.last_skip.clone();
        st.vanished = us
            .vanished
            .iter()
            .filter(|v| v.created.is_some_and(|t| now - t < Duration::days(7)))
            .map(copy_of)
            .collect();
    }
    if !st.on {
        return st;
    }

    let since = |t: Option<DateTime<Local>>| t.map_or(Duration::MAX, |t| now - t);
    if !st.last_error.is_empty() {
        st.problem = format!("the last copy failed: {}", st.last_error);
    } else if st.copies == 0 && st.last_try.is_some() && !st.last_skip.is_empty() {
        st.problem = format!("no copy yet: {}", st.last_skip);
    } else if st.copies == 0 && since(u.on_since) > Duration::hours(1) {
        st.problem = "it's on, but there's no copy yet".into();
    } else if st.copies > 0 && since(st.newest) > Duration::hours(st.every_hours * 2 + 1) {
        st.problem = format!("the newest copy is {} old", ago(since(st.newest)));
    }
    if st.problem.is_empty() && !st.last_skip.is_empty() {
        st.warn = format!("the last copy was skipped: {}", st.last_skip);
    }
    if st.problem.is_empty() && st.warn.is_empty() && !st.vanished.is_empty() {
        st.warn = "some of ABA's copies were deleted by something else".into();
    }

    let Some(us) = &s.undo else {
        return st;
    };
    for sto in us.storage.iter().filter(|s| s.theirs) {
        st.notes.push(format!(
            "Windows' shadow storage limit on {} was changed (to {}) after ABA set it: ABA leaves it as it is",
            disk_name(&sto.volume),
            size(sto.set)
        ));
    }
    for d in &st.disks {
        let base = us
            .baselines
            .get(&d.volume.to_lowercase())
            .copied()
            .unwrap_or(0);
        if d.total > 0 && base * 100 >= d.total * st.cap_percent {
            st.notes.push(format!(
                "System Restore and other programs' copies take {} on {}, more than ABA's limit: that limit counts only ABA's own copies",
                size(base),
                disk_name(&d.volume)
            ));
        }
    }
    st
}

fn disk_of(d: &config::UndoDisk) -> UndoDisk {
    UndoDisk {
        volume: d.volume.clone(),
        total: d.total,
        free: d.free,
        known: d.known,
        used: d.used,
        max: d.max,
        at: d.at,
    }
}

fn copy_of(c: &config::UndoCopy) -> UndoCopy {
    UndoCopy {
        id: c.id.clone(),
        volume: c.volume.clone(),
        device: c.device.clone(),
        created: c.created,
        held: c.held,
        held_for: c.held_for.clone(),
    }
}

/// What the What's-new cards know of undo (Go: whatsnew.UndoFacts).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct UndoFacts {
    pub supported: bool,
    pub on: bool,
}

/// Go: appapi.(*Settings).UndoFacts.
pub fn undo_facts(s: &super::types::Settings) -> UndoFacts {
    UndoFacts {
        supported: s.undo.supported,
        on: s.undo.on,
    }
}

impl Source {
    /// Go: appapi.(*Source).undoStatus (no stand-in for the support probe).
    pub fn undo_status(&self) -> UndoStatus {
        status_from(undo_supported(), &self.cfg, &self.state, self.now)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn on() -> config::Config {
        let mut c = config::default();
        c.undo.on = true;
        c
    }

    #[test]
    fn policy_defaults_and_kept_values() {
        let u = config::Undo {
            every_hours: 8,
            keep_days: 5,
            cap_percent: 15,
            ..Default::default()
        };
        assert_eq!(policy_of(&u), (8, 3, 15));
        assert_eq!(policy_of(&config::Undo::default()), (4, 3, 3));
    }

    #[test]
    fn status_problems() {
        let now = Local::now();
        let st = config::State::default();
        let s = status_from(Err("no".into()), &on(), &st, now);
        assert!(!s.on && !s.supported && s.problem.is_empty());
        let s = status_from(Ok(()), &on(), &st, now);
        assert_eq!(s.problem, "it's on, but there's no copy yet");

        let st = config::State {
            undo: Some(config::UndoState {
                copies: vec![config::UndoCopy {
                    created: Some(now - Duration::days(3)),
                    ..Default::default()
                }],
                ..Default::default()
            }),
            ..Default::default()
        };
        let s = status_from(Ok(()), &on(), &st, now);
        assert_eq!(s.copies, 1);
        assert_eq!(s.problem, "the newest copy is 3 days old");
        let j = serde_json::to_value(&s).unwrap();
        assert_eq!(j["choices"]["everyHours"], serde_json::json!([4, 2, 8, 24]));
        assert_eq!(j["disks"], serde_json::json!([]));
    }

    #[test]
    fn sizes_and_ago() {
        assert_eq!(size(512), "512 bytes");
        assert_eq!(size(2048), "2 KB");
        assert_eq!(size(3 << 20), "3.0 MB");
        assert_eq!(size(5 << 30), "5.0 GB");
        assert_eq!(ago(Duration::hours(47)), "47 hours");
        assert_eq!(ago(Duration::hours(50)), "2 days");
    }
}
