//! What Go's appapi.Source carries and this port's Source doesn't yet
//! (ClipboardSupported, MinersSupported, Updatable, Shield, Activity,
//! UndoSupported). One place to wire them in.

use super::Source;
use super::types::{ActivityLog, NetShieldSummary};

// guess: aba-app.exe sets Updatable when the installed copy can update itself;
// the port's aba.exe has `update`, so the window offers it.
pub(crate) const UPDATABLE: bool = true;

impl Source {
    // guess: the clipboard bait works on every Windows the port runs on.
    pub(crate) fn clipboard_supported(&self) -> bool {
        true
    }

    pub(crate) fn miners_supported(&self) -> bool {
        crate::minertrap::supported()
    }

    // guess: Go asks whether the Volume Shadow Copy API loads; the port has
    // no undo engine yet, so it says no.
    pub(crate) fn undo_supported(&self) -> bool {
        false
    }

    // guess: Go reads the activity log (activity.Log, 30 days of quiet and
    // caught touches) kept by the service; the port's service doesn't keep one
    // yet, so the home screen falls back to its list (absent: touchChart).
    pub(crate) fn activity(&self) -> Option<ActivityLog> {
        None
    }

    // guess: Go builds this from the NetShield view (lists, today's blocks)
    // that the service reports; without it, NetShield shows as unsupported
    // with only the setting the config holds.
    pub(crate) fn net_shield_summary(&self) -> NetShieldSummary {
        NetShieldSummary {
            supported: false,
            on: self.cfg.net_shield.on,
            ..Default::default()
        }
    }
}
