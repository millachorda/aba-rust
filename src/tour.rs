//! Go: closed package `internal/tour` (re-implemented from ABA 0.12.3's aba.exe
//! and aba-app.exe).
//!
//! The welcome tour's file: what the install left for the tour to ask (the
//! extras Setup left off), so the window's tour asks only those. aba.exe
//! writes it at install; aba-app reads it (`Left`) and rewrites it with what
//! is still owed when the tour ends.

use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};

/// The steps the tour knows, in the order it asks them (Go: a package-level
/// `[]string` in the data section).
pub const STEPS: [&str; 5] = ["phone", "clipboard", "miners", "netshield", "updates"];

/// The biggest file Left reads.
const MAX: u64 = 0x1000;

/// Go: `tour.file`.
#[derive(Serialize, Deserialize, Default)]
struct File {
    #[serde(
        rename = "left",
        default,
        deserialize_with = "crate::gojson::null_default"
    )]
    left: Vec<String>,
    #[serde(rename = "at", default, with = "crate::gojson::gotime")]
    at: Option<DateTime<Local>>,
}

/// Go: `paths.TourFile`. shortcut: belongs in paths.rs (out of this port's scope).
pub fn tour_file() -> String {
    crate::paths::join(&[&crate::paths::data_dir(), "welcome-tour.json"])
}

/// The known steps of `left`, in the tour's order, each once.
fn known(left: &[String]) -> Vec<String> {
    STEPS
        .iter()
        .filter(|s| left.iter().any(|l| l == *s))
        .map(|s| s.to_string())
        .collect()
}

/// Only "updates" (or nothing) is not worth a tour.
fn nothing(left: &[String]) -> bool {
    left.iter().all(|s| s == "updates")
}

/// Write records what the tour still has to ask (Go: `tour.Write`).
pub fn write(left: &[String]) -> anyhow::Result<()> {
    write_at(&tour_file(), left, Local::now())
}

/// WriteAt writes `left` to `path`, or removes the file when nothing but
/// "updates" is left (Go: `tour.WriteAt`).
pub fn write_at(path: &str, left: &[String], now: DateTime<Local>) -> anyhow::Result<()> {
    let left = known(&known(left));
    if nothing(&left) {
        return clear_at(path);
    }
    let mut b = crate::gojson::marshal(&File {
        left,
        at: Some(now),
    })?
    .into_bytes();
    b.push(b'\n');
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, &b)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

/// Left is what the install left for the tour to ask (Go: `tour.Left`).
pub fn left() -> Vec<String> {
    left_at(&tour_file())
}

/// LeftAt reads `path`: nothing when it's missing, not a plain file, bigger
/// than 4 KiB, unreadable, or holds nothing but "updates" (Go: `tour.LeftAt`).
pub fn left_at(path: &str) -> Vec<String> {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.is_file() && m.len() <= MAX => {}
        _ => return Vec::new(),
    }
    let Ok(b) = std::fs::read(crate::paths::clean(path)) else {
        return Vec::new();
    };
    let Ok(f) = serde_json::from_slice::<File>(&b) else {
        return Vec::new();
    };
    let left = known(&known(&f.left));
    if nothing(&left) { Vec::new() } else { left }
}

/// Clear removes the tour file (Go: `tour.Clear`).
pub fn clear() -> anyhow::Result<()> {
    clear_at(&tour_file())
}

/// ClearAt removes `path`; a missing file is fine (Go: `tour.ClearAt`).
pub fn clear_at(path: &str) -> anyhow::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.into()),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn write_then_left_keeps_known_steps_in_order() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("welcome-tour.json");
        let p = p.to_str().unwrap();
        write_at(
            p,
            &s(&["netshield", "bogus", "phone", "phone"]),
            Local::now(),
        )
        .unwrap();
        let text = std::fs::read_to_string(p).unwrap();
        assert!(
            text.starts_with(r#"{"left":["phone","netshield"],"at":""#),
            "{text}"
        );
        assert!(text.ends_with("}\n"));
        assert_eq!(left_at(p), s(&["phone", "netshield"]));
    }

    #[test]
    fn only_updates_clears() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("t.json");
        let p = p.to_str().unwrap();
        write_at(p, &s(&["phone"]), Local::now()).unwrap();
        write_at(p, &s(&["updates", "nope"]), Local::now()).unwrap();
        assert!(!std::path::Path::new(p).exists());
        assert!(left_at(p).is_empty());
        std::fs::write(p, r#"{"left":["updates"]}"#).unwrap();
        assert!(left_at(p).is_empty());
        std::fs::write(p, vec![b' '; 0x1001]).unwrap();
        assert!(left_at(p).is_empty());
    }
}
