//! Package report shows an autopsy's full report as a page in the web
//! browser: one caught program's (`aba report <id>`, the popup's "Show full
//! report" button), or all of them, newest first (`aba reports`, the Start
//! menu's "ABA reports").
//!
//! What the page says is `autopsy::render`, section for section, the same as
//! `aba autopsy` in a terminal: this module only lays it out.
//!
//! The reports themselves stay where ABA keeps its alerts, which only
//! administrators can read. They name ABA's bait files, so a copy that lasts
//! and that you can read would tell a stealer running as you which files to
//! leave alone. So the page is never written to disk: it's handed to the
//! browser once, from this computer only, at an address with a random
//! one-time key (see [`serve`]), with no-store so the browser doesn't keep it
//! in its cache either.

mod open_windows;
mod page;
mod serve;

pub use open_windows::{WHERE, open};
pub use page::{index, page};
pub use serve::{ErrNotOpened, OPEN_TIME, Once, serve, show};

#[cfg(test)]
mod report_test;
