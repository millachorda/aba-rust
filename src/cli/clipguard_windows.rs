// STUB (cli core branch): the real file comes from the "tools" agent at merge.

use clap::{ArgMatches, Command};

pub(super) fn commands() -> Vec<Command> {
    Vec::new()
}

pub(super) fn run(_name: &str, _m: &ArgMatches) -> Option<anyhow::Result<()>> {
    None
}

/// `aba clipboard test` (Go: runClipboardTest).
pub(super) fn run_clipboard_test() -> anyhow::Result<()> {
    anyhow::bail!("stub")
}
