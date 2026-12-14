//! What Go's appapi.Source carries and this port's Source doesn't yet
//! (ClipboardSupported, MinersSupported, Updatable, Shield, Activity,
//! UndoSupported). NetShield's summary is in netshield_view.rs. One place to wire them in.

use super::Source;
use super::types::ActivityLog;

impl Source {
    // guess: the clipboard bait works on every Windows the port runs on.
    pub(crate) fn clipboard_supported(&self) -> bool {
        true
    }

    pub(crate) fn miners_supported(&self) -> bool {
        crate::minertrap::supported()
    }

    /// Go asks whether the Volume Shadow Copy API loads.
    pub(crate) fn undo_supported(&self) -> bool {
        super::settings_undo::undo_supported().is_ok()
    }

    /// The activity log the service keeps (Go: activity.Load on activity.File).
    pub(crate) fn activity(&self) -> Option<ActivityLog> {
        let l = crate::activity::load(&crate::activity::file()).ok()?;
        serde_json::to_value(l)
            .ok()
            .and_then(|v| serde_json::from_value(v).ok())
    }
}
