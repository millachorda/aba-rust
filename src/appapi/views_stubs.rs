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

    // guess: Go reads the activity log (activity.Log, 30 days of quiet and
    // caught touches) kept by the service; the port's service doesn't keep one
    // yet, so the home screen falls back to its list (absent: touchChart).
    pub(crate) fn activity(&self) -> Option<ActivityLog> {
        None
    }
}
