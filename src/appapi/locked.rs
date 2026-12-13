//! What a non-administrator sees (Go: appapi.LoadLocked, LockedView).

use super::types::Locked;

pub fn load_locked(version: &str) -> Locked {
    Locked {
        schema: super::SCHEMA,
        mode: "locked".into(),
        version: version.into(),
        ..Default::default()
    }
}
