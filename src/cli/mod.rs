//! THROWAWAY (branch port/cli-views): declares only the "views" modules and
//! stubs of the core ones, so this branch builds on its own. The core agent's
//! real `mod.rs` (and its elevate/root/install/commands/minertest files)
//! replace these at merge.

mod autopsy;
mod commands;
mod elevate;
mod elevate_windows;
mod install;
mod miners;
mod minertest;
#[cfg(feature = "preview")]
mod preview;
mod report;
mod root;

#[cfg(feature = "preview")]
pub use preview::{Screen, previews};

/// The root command with the views' subcommands (stub of core's newRoot).
pub fn command() -> clap::Command {
    root::new_root()
}

/// Runs the subcommand in m (root matches).
pub fn run(m: &clap::ArgMatches) -> anyhow::Result<()> {
    let Some((name, sub)) = m.subcommand() else {
        return Ok(());
    };
    autopsy::run(name, sub)
        .or_else(|| report::run(name, sub))
        .or_else(|| miners::run(name, sub))
        .unwrap_or_else(|| anyhow::bail!("unknown command {name:?}"))
}
