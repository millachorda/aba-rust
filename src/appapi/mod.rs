// ABA (A Better Antivirus), Rust port for Windows. Derived work, GPL-3.0. See LICENSE.

//! What the window shows and does (Go: internal/appapi, which upstream doesn't
//! publish). The window asks for views (`Snapshot`, `Alert`, `Baits`...) and
//! runs actions; views are built here from config, state and alerts, and
//! actions run `aba.exe <command> --json --yes`, which answers in JSON.
//!
//! The JSON contract (types.rs) is the field layout of upstream's aba-app.exe.

mod ser;
pub mod types;

pub mod act;
pub mod alert;
pub mod alert_program;
pub mod alert_todo;
pub mod baits;
pub mod catalog;
pub mod history;
pub mod locked;
pub mod netshield_view;
pub mod report;
pub mod report_timeline;
pub mod settings;
pub mod settings_phone;
pub mod settings_rules;
pub mod settings_undo;
pub mod snapshot;
pub mod trusted;
pub(crate) mod views_rows;
mod views_stubs;
mod views_touch;
pub(crate) mod views_trust;

use std::path::PathBuf;

use chrono::{DateTime, Local};

use crate::{alerts, config, svcctl};

/// SCHEMA is the version of the views' layout (`schema` in each view).
pub const SCHEMA: i64 = 1;

/// How many alerts the views read.
pub const ALERTS: i64 = 500;

/// Source is everything the views are built from, read once per request
/// (Go: appapi.Source).
pub struct Source {
    pub version: String,
    pub now: DateTime<Local>,
    pub cfg: config::Config,
    pub state: config::State,
    pub alerts: Vec<alerts::Alert>,
    pub service_running: bool,
    pub secrets: Option<config::Secrets>,
    /// Folder of aba.exe (actions and the catalog run from there).
    pub app_dir: PathBuf,
}

impl Source {
    /// Load reads what the views need; it takes administrator rights (the
    /// data folder is SYSTEM's and administrators'). Go: appapi.Load.
    pub fn load(version: &str, app_dir: PathBuf) -> anyhow::Result<Source> {
        let cfg = config::load_config()?;
        let state = config::load_state().unwrap_or_default();
        let alerts = alerts::list(ALERTS).unwrap_or_default();
        let service_running = matches!(svcctl::status(), Ok(svcctl::State::Running));
        let secrets = config::load_secrets().ok();
        Ok(Source {
            version: version.to_string(),
            now: Local::now(),
            cfg,
            state,
            alerts,
            service_running,
            secrets,
            app_dir,
        })
    }
}

/// ValidAlertID: alert IDs are `YYYYMMDD-HHMMSS-hex` (Go: appapi.ValidAlertID).
pub fn valid_alert_id(id: &str) -> bool {
    static RE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new("^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$").expect("regex")
    });
    RE.is_match(id)
}
