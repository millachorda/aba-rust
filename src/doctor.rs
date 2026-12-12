//! Diagnoses an ABA installation and fixes what it can (Go: `internal/doctor`,
//! `doctor.go` + `doctor_windows.go`).
//!
//! The checks are the same on every operating system, except the one for what
//! the OS needs switched on to notice bait reads (on Windows, the audit
//! policy), and the list of sync and backup tools to look for.

use std::collections::{BTreeSet, HashMap};
use std::path::Path;

use chrono::{DateTime, Duration, Local};

use crate::config::{self, State, UserInfo};
use crate::{baits, minertrap, paths, platform, procinfo, svcctl, winsec};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Ok,
    Note,
    Warning,
    Problem,
}

/// One check's outcome (Go: `doctor.Result`; renamed so it doesn't shadow the
/// prelude's `Result`).
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    pub level: Level,
    pub name: String,
    pub detail: String,
    /// command or instruction
    pub fix: String,
}

type Add<'a> = dyn FnMut(Level, &str, &str, &str) + 'a;

/// Run performs all checks. Some need admin; they're reported as such otherwise.
pub fn run() -> Vec<Finding> {
    let mut out = Vec::new();
    let mut add = |level: Level, name: &str, detail: &str, fix: &str| {
        out.push(Finding {
            level,
            name: name.into(),
            detail: detail.into(),
            fix: fix.into(),
        })
    };
    let admin = procinfo::self_elevated();

    let cfg = match config::load_config() {
        Ok(c) => c,
        Err(e) => {
            add(
                Level::Problem,
                "Installed",
                &format!("{e:#}"),
                "aba install",
            );
            return out;
        }
    };
    add(
        Level::Ok,
        "Installed",
        &format!(
            "since {} for {}",
            fmt_time(cfg.installed_at, "%b %-d, %Y"),
            cfg.user.name
        ),
        "",
    );
    let st = config::load_state().ok();

    // Binary version vs installed.
    let me = std::env::current_exe()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    if std::fs::metadata(paths::installed_service()).is_err() {
        add(
            Level::Problem,
            "Program files",
            &format!("missing {}", paths::installed_service()),
            "aba install",
        );
    } else if !paths::under(&me, &paths::install_dir()) {
        let dir = Path::new(&me)
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        add(
            Level::Note,
            "Program files",
            &format!(
                "you're running a copy from {dir}; the installed one is in {}",
                paths::install_dir()
            ),
            "",
        );
    }

    // Service.
    match svcctl::status() {
        Err(e) => add(Level::Problem, "Service", &format!("{e:#}"), ""),
        Ok(svcctl::State::Running) => {
            let stale = st.as_ref().map(|st| {
                (
                    st.heartbeat
                        .is_none_or(|h| Local::now() - h > Duration::minutes(3)),
                    st.heartbeat,
                )
            });
            if let Some((true, hb)) = stale {
                add(
                    Level::Warning,
                    "Service",
                    &format!(
                        "running but no heartbeat since {} (see {})",
                        fmt_time(hb, "%H:%M"),
                        paths::log_file()
                    ),
                    "aba doctor --fix",
                );
            } else {
                add(Level::Ok, "Service", "running", "");
            }
        }
        Ok(s) => add(Level::Problem, "Service", s.as_str(), "aba doctor --fix"),
    }

    // What the operating system needs switched on to notice bait reads at all
    // (on Windows, the audit policy).
    check_detection(admin, st.as_ref(), &mut add);

    // Baits.
    if let Some(st) = &st {
        let (mut missing, mut no_audit, mut retired, mut total) = (0, 0, 0, 0);
        for bs in st.baits.values() {
            if bs.status == "retired" {
                retired += 1;
                continue;
            }
            total += 1;
            for f in &bs.files {
                if std::fs::metadata(&f.path).is_err() {
                    missing += 1;
                } else if admin && f.audit && !baits::has_tripwire(&f.path).unwrap_or(false) {
                    no_audit += 1;
                }
            }
        }
        if missing > 0 {
            add(
                Level::Warning,
                "Baits",
                &format!("{missing} file(s) missing (the service restores them every 5 minutes)"),
                "aba doctor --fix",
            );
        } else if no_audit > 0 {
            add(
                Level::Warning,
                "Baits",
                &lost_tripwire(no_audit),
                "aba doctor --fix",
            );
        } else {
            let mut d = format!("{total} active");
            if retired > 0 {
                d += &format!(", {retired} retired (you installed the real app)");
            }
            if !admin {
                d += VERIFY_HINT;
            }
            add(Level::Ok, "Baits", &d, "");
        }

        // Recent files.
        let idx = baits::index(st);
        let recent = recent_folder(&cfg.user);
        let mut n = 0;
        if let Ok(entries) = std::fs::read_dir(&recent) {
            for e in entries.flatten() {
                if let Ok(b) = std::fs::read(e.path())
                    && idx.contains_key(&paths::key(&baits::lnk_target(&b)))
                {
                    n += 1;
                }
            }
        }
        if recent.is_empty() {
            // nothing of the kind on this system
        } else if n > 0 {
            add(
                Level::Warning,
                "Recent files",
                &format!("{n} shortcut(s) point at baits; apps like Copilot read these"),
                "aba doctor --fix",
            );
        } else {
            add(Level::Ok, "Recent files", "no shortcuts to baits", "");
        }

        // Active responses.
        if let Some(iso) = &st.isolation {
            add(
                Level::Warning,
                "Network",
                &format!(
                    "{} is isolated since {}",
                    platform::capital(platform::PC),
                    fmt_time(iso.since, "%b %-d %H:%M")
                ),
                "aba release",
            );
        }
        if !st.frozen.is_empty() {
            add(
                Level::Warning,
                "Frozen processes",
                &format!("{} still frozen", st.frozen.len()),
                "aba alerts",
            );
        }
    }

    // Sync / backup software that reads files.
    if let Ok(snap) = procinfo::snapshot() {
        let names = running_sync_tools(snap.values().map(|e| e.exe.as_str()));
        if !names.is_empty() {
            let mut synced = String::new();
            for d in [&cfg.user.desktop, &cfg.user.documents] {
                if d.to_lowercase().contains("onedrive") {
                    let base = Path::new(d.as_str())
                        .file_name()
                        .map(|b| b.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    synced = format!(
                        " Your {base} folder is synced by OneDrive, so OneDrive will read baits there."
                    );
                }
            }
            add(
                Level::Note,
                "Sync & backup",
                &format!(
                    "{} running: if they trip baits, learning mode suggests an ignore rule.{synced}",
                    names.join(", ")
                ),
                "aba learn",
            );
        }
    }

    // Notifications.
    if cfg.learning(Local::now())
        && let Some(u) = cfg.learning_until
    {
        add(
            Level::Note,
            "Learning mode",
            &format!(
                "{}: only critical readers are stopped, the rest just raise an alert",
                until(u)
            ),
            "aba learn",
        );
    }
    check_traps(&cfg, &mut add);
    if admin && let Ok(sec) = config::load_secrets() {
        if sec.phone.enabled() {
            add(
                Level::Ok,
                "Phone alerts",
                &sec.phone.describe(),
                "aba phone test",
            );
        } else {
            add(Level::Note, "Phone alerts", "off", "aba configure");
        }
    }
    out
}

/// Go's time.Format of a time that may be the zero time.
fn fmt_time(t: Option<DateTime<Local>>, f: &str) -> String {
    t.map_or_else(String::new, |t| t.format(f).to_string())
}

/// checkTraps: the clipboard bait and the miner trap, where they exist.
fn check_traps(cfg: &config::Config, add: &mut Add) {
    if cfg.clipboard_bait {
        add(Level::Ok, "Clipboard bait", "on: clippers are caught", "");
    } else {
        add(Level::Note, "Clipboard bait", "off", "aba clipboard on");
    }
    if !minertrap::supported() {
        return;
    }
    let installed = minertrap::installed();
    let list = minertrap::load_pools();
    let want = minertrap::expected();
    match (installed, list) {
        (Err(e), _) => add(
            Level::Warning,
            "Miner trap",
            &format!("can't read the redirect: {e:#}"),
            "",
        ),
        (Ok(_), Err(e)) if cfg.miner_trap => add(
            Level::Warning,
            "Miner trap",
            &format!(
                "on, but {e:#}. The service fetches it again every hour; ABA-Setup.exe brings it too"
            ),
            "",
        ),
        (Ok(n), _) if cfg.miner_trap && n == want => add(
            Level::Ok,
            "Miner trap",
            &format!(
                "on: {} mining pools' names lead to ABA's fake pool",
                minertrap::pools().len()
            ),
            "",
        ),
        (Ok(n), _) if cfg.miner_trap => add(
            Level::Warning,
            "Miner trap",
            &format!(
                "on, but the redirect isn't fully in place ({n} of {want} rules): the service puts it back within a minute"
            ),
            "aba doctor --fix",
        ),
        (Ok(n), _) if n > 0 => add(
            Level::Warning,
            "Miner trap",
            &format!("off, but {n} of its redirect rules are left"),
            "aba miners off",
        ),
        _ => add(Level::Note, "Miner trap", "off", "aba miners on"),
    }
}

/// Until is duplicated from ui to keep this module UI-free.
pub fn until(t: DateTime<Local>) -> String {
    until_from(t, Local::now())
}

fn until_from(t: DateTime<Local>, now: DateTime<Local>) -> String {
    let d = t - now;
    let hours = d.num_milliseconds() as f64 / 3_600_000.0;
    if d > Duration::hours(48) {
        return format!("{} days left", (hours / 24.0 + 0.5) as i64);
    }
    format!("{}h left", hours as i64 + 1)
}

/// Fix repairs what it can (admin).
pub fn fix() -> Vec<String> {
    let mut did = fix_detection();
    let Ok(cfg) = config::load_config() else {
        return did;
    };
    if let Ok(st) = config::load_state() {
        let r = baits::clean_recent(&cfg.user.roaming_app_data, &baits::index(&st));
        if !r.is_empty() {
            did.push(format!(
                "removed {} Recent-files shortcut(s) to baits",
                r.len()
            ));
        }
    }
    if minertrap::supported() {
        match minertrap::load_pools() {
            Err(e) if cfg.miner_trap => {
                did.push(format!("could not check the miner trap's redirect: {e:#}"))
            }
            _ if cfg.miner_trap => match minertrap::apply() {
                Err(e) => did.push(format!(
                    "could not put the miner trap's redirect back: {e:#}"
                )),
                Ok(true) => did.push("put the miner trap's redirect back".into()),
                Ok(false) => {}
            },
            _ => {
                let (n, _) = minertrap::remove();
                if n > 0 {
                    did.push(format!("removed {n} redirect rule(s) the miner trap left"));
                }
            }
        }
    }
    if !matches!(svcctl::status(), Ok(svcctl::State::Running)) {
        match svcctl::start() {
            Err(e) => did.push(format!("could not start the service: {e:#}")),
            Ok(()) => did.push("service started".into()),
        }
    }
    did
}

// --- doctor_windows.go ---

/// checkDetection checks the Windows audit policy: without "Audit File System"
/// no bait read is ever logged.
fn check_detection(admin: bool, st: Option<&State>, add: &mut Add) {
    if admin {
        match winsec::file_system_audit() {
            Err(e) => add(Level::Problem, "File auditing", &format!("{e:#}"), ""),
            Ok(f) if f & winsec::AUDIT_SUCCESS == 0 => add(
                Level::Problem,
                "File auditing",
                "OFF: reads can't be detected",
                "aba doctor --fix",
            ),
            Ok(_) => add(Level::Ok, "File auditing", "on", ""),
        }
    } else if let Some(st) = st {
        for h in st.health.iter().filter(|h| h.name == "File auditing") {
            let l = if h.ok { Level::Ok } else { Level::Problem };
            add(
                l,
                "File auditing",
                &format!("{} (as of the service's last check)", h.detail),
                "",
            );
        }
    }
}

/// fixDetection puts right what checkDetection looks at, and says what it did.
fn fix_detection() -> Vec<String> {
    if winsec::ensure_file_system_audit().is_ok() {
        return vec!["file auditing is on".into()];
    }
    vec![]
}

/// syncTools are sync and backup programs (process name, lowercase -> product):
/// software that legitimately reads the files in your folders.
fn sync_tools() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("onedrive.exe", "OneDrive"),
        ("dropbox.exe", "Dropbox"),
        ("googledrivefs.exe", "Google Drive"),
        ("icloudckks.exe", "iCloud"),
        ("bztransmit.exe", "Backblaze"),
        ("bztransmit64.exe", "Backblaze"),
        ("crashplanservice.exe", "CrashPlan"),
        ("reflectbin.exe", "Macrium Reflect"),
        ("veeam.endpoint.service.exe", "Veeam"),
        ("syncthing.exe", "Syncthing"),
        ("megasync.exe", "MEGA"),
        ("everything.exe", ""),
    ])
}

/// The products of the sync tools among exes, once each. Go lists them in map
/// order (random); sorted here.
fn running_sync_tools<'a>(exes: impl Iterator<Item = &'a str>) -> Vec<&'static str> {
    let tools = sync_tools();
    let seen: BTreeSet<&'static str> = exes
        .filter_map(|e| tools.get(e.to_lowercase().as_str()).copied())
        .filter(|n| !n.is_empty())
        .collect();
    seen.into_iter().collect()
}

// What the baits check says about the tripwire on each file.
fn lost_tripwire(n: i32) -> String {
    format!("{n} file(s) lost their audit rule")
}
const VERIFY_HINT: &str = "; run as admin to verify audit rules";

/// recentFolder is where the desktop keeps shortcuts to files you opened.
fn recent_folder(u: &UserInfo) -> String {
    paths::join(&[&u.roaming_app_data, r"Microsoft\Windows\Recent"])
}

#[cfg(test)]
mod tests {
    use super::*;

    // No doctor_test.go in Go. Pure logic only: run/fix touch the real
    // service, audit policy, baits and Recent folder, so they aren't tested.

    #[test]
    fn until_formats_days_and_hours() {
        let now = Local::now();
        assert_eq!(until_from(now + Duration::hours(49), now), "2 days left");
        assert_eq!(until_from(now + Duration::hours(5), now), "6h left");
        assert_eq!(
            until_from(now + Duration::hours(5) - Duration::seconds(1), now),
            "5h left"
        );
        assert_eq!(until_from(now + Duration::hours(48), now), "49h left");
    }

    #[test]
    fn sync_tools_are_named_once_and_everything_is_not() {
        let got = running_sync_tools(
            [
                "OneDrive.exe",
                "bztransmit.exe",
                "bztransmit64.exe",
                "Everything.exe",
                "notepad.exe",
            ]
            .into_iter(),
        );
        assert_eq!(got, vec!["Backblaze", "OneDrive"]);
    }

    #[test]
    fn recent_folder_is_under_roaming() {
        let u = UserInfo {
            roaming_app_data: r"C:\Users\x\AppData\Roaming".into(),
            ..Default::default()
        };
        assert_eq!(
            recent_folder(&u),
            r"C:\Users\x\AppData\Roaming\Microsoft\Windows\Recent"
        );
    }

    #[test]
    fn levels_are_ordered() {
        assert!(
            Level::Problem >= Level::Warning
                && Level::Warning > Level::Note
                && Level::Note > Level::Ok
        );
    }
}
