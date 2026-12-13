//! Throwaway (port/cli-tools only): the core port owns the real `cli` module.
//! It declares just the tools modules, and uses what core will call, so the
//! branch builds without dead-code warnings.

mod clipguard_windows;
mod elevate;
mod elevate_windows;
mod minertest_windows;
mod testreader_windows;
mod windowcheck_windows;

/// The hidden tool commands.
pub fn commands() -> Vec<clap::Command> {
    let mut v = clipguard_windows::commands();
    v.extend(minertest_windows::commands());
    v.extend(windowcheck_windows::commands());
    v
}

/// Runs a tool command (m: its own matches). None: not a tool command.
pub fn run(name: &str, m: &clap::ArgMatches) -> Option<anyhow::Result<()>> {
    clipguard_windows::run(name, m)
        .or_else(|| minertest_windows::run(name, m))
        .or_else(|| windowcheck_windows::run(name, m))
}

/// What core calls from these files (`aba test`, `aba clipboard test`, `aba miners test`).
pub fn safe_tests(which: &str, self_: &[u8], target: &str) -> anyhow::Result<String> {
    match which {
        "clipboard" => clipguard_windows::run_clipboard_test().map(|_| String::new()),
        "miner" => minertest_windows::run_miner_test().map(|_| String::new()),
        "copy" => testreader_windows::start_test_copy(self_, &[target]).map(|mut r| {
            r.close();
            r.r#as.clone()
        }),
        _ => testreader_windows::start_test_reader(self_, target).map(|mut r| {
            let s = format!("{} {} {}", r.path, r.pid, r.r#as);
            r.close_and_remove();
            s
        }),
    }
}
