//! THROWAWAY stub of core's root.rs.

pub(super) fn new_root() -> clap::Command {
    clap::Command::new("aba")
        .subcommands(super::autopsy::commands())
        .subcommands(super::report::commands())
        .subcommands(super::miners::commands())
}

#[cfg(feature = "preview")]
pub(super) fn render_welcome() -> String {
    String::new()
}

#[cfg(feature = "preview")]
pub(super) fn root_help(_root: &clap::Command) -> String {
    String::new()
}
