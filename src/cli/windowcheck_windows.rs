//! `aba window-check` (Go: `windowcheck_windows.go`).

use std::io::Write;

use clap::{Arg, ArgMatches, Command};

use crate::{gojson, session};

/// `aba window-check <pid>...`, which the service runs in the person's
/// session (as SYSTEM, see `session::start_system`) to find out whether a
/// browser that went through a fake profile has a window they can see: a
/// service can't see the windows of another session. It prints one JSON
/// line: `{"visible": true, "windows": 2}`, or `{"error": "..."}`.
pub(super) fn commands() -> Vec<Command> {
    vec![Command::new("window-check").hide(true).arg(pids_arg())]
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    if name != "window-check" {
        return None;
    }
    let out = match session::visible_windows(&pid_args(m)) {
        Err(e) => serde_json::json!({ "error": format!("{e:#}") }),
        Ok(n) => serde_json::json!({ "visible": n > 0, "windows": n }),
    };
    Some(
        gojson::marshal(&out)
            .and_then(|s| Ok(writeln!(std::io::stdout(), "{s}")?)),
    )
}

/// `<pid>...`: one or more (cobra's `MinimumNArgs(1)`).
pub(super) fn pids_arg() -> Arg {
    Arg::new("pid")
        .value_name("pid")
        .required(true)
        .num_args(1..)
}

/// The pids given, skipping any that isn't one (Go: `strconv.ParseUint(a,
/// 10, 32)`, which takes no sign).
pub(super) fn pid_args(m: &ArgMatches) -> Vec<u32> {
    m.get_many::<String>("pid")
        .into_iter()
        .flatten()
        .filter(|a| !a.starts_with('+'))
        .filter_map(|a| a.parse().ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pids_skip_what_isnt_one() {
        let m = Command::new("aba")
            .subcommands(commands())
            .try_get_matches_from(["aba", "window-check", "12", "x", "+3", "4294967296", "7"])
            .unwrap();
        let (name, sub) = m.subcommand().unwrap();
        assert_eq!(name, "window-check");
        assert_eq!(pid_args(sub), [12, 7]);
        assert!(
            Command::new("aba")
                .subcommands(commands())
                .try_get_matches_from(["aba", "window-check"])
                .is_err()
        );
    }
}
