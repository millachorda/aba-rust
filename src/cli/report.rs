// STUB (cli core branch): the real file comes from the "views" agent at merge.

use clap::{ArgMatches, Command};

pub(super) fn commands() -> Vec<Command> {
    Vec::new()
}

pub(super) fn run(_name: &str, _m: &ArgMatches) -> Option<anyhow::Result<()>> {
    // What the real report.rs uses from the core.
    let _ = (
        super::elevate_windows::require_admin_quietly,
        super::elevate::set_no_pause,
    );
    None
}
