//! Package ui holds ABA's terminal look: colours, layout helpers, the
//! install wizard, the live status dashboard and the step runner.
//!
//! Go draws these with charmbracelet's lipgloss, huh and bubbletea. Here the
//! screens are ANSI strings built by hand (theme.rs is the lipgloss part,
//! form.rs the huh part), and crossterm reads the keys.

mod form;
mod status;
mod steps;
mod theme;
mod wizard;

#[cfg(feature = "preview")]
mod preview;

#[cfg(test)]
mod limited_windows_test;
#[cfg(test)]
mod quiet_test;
#[cfg(test)]
mod render_windows_test;
#[cfg(test)]
mod times_test;
#[cfg(test)]
mod wizard_windows_test;

pub use form::{ErrUserAborted, Field, Form, FormState, Group, SelectOption, Value, option};
#[cfg(feature = "preview")]
pub use preview::{PreviewStep, preview_steps, preview_wizard};
pub use status::{
    StatusData, alert_detail, alert_table, load_status, render_status, run_dashboard,
};
pub use steps::run_steps;
pub use theme::*;
pub use wizard::{WizardInput, keep_options, run_wizard, traps_available};
