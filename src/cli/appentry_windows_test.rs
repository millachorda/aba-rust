//! Go: appentry_windows_test.go. Only the command line is parsed; nothing runs.

use super::cobra::{self, Invocation};
use super::{install, new_root, root_help};

fn parse(args: &[&str]) -> clap::ArgMatches {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    match cobra::parse(&new_root(), &argv, &root_help) {
        Ok(Invocation::Run(m)) => m,
        Ok(_) => panic!("{args:?}: help or version, not a command"),
        Err(e) => panic!("{args:?}: {e:#}"),
    }
}

// Windows' "Installed apps" list runs a command line that ABA wrote into the
// registry at install time. It has to stay a real aba command: if `uninstall`
// or one of its flags is renamed, the Uninstall button stops working on every
// PC that installed earlier.
#[test]
fn installed_apps_uninstall_is_a_real_command() {
    const EXE: &str = r"C:\Program Files\File Access Monitor\aba.exe";
    for quiet in [false, true] {
        let line = crate::install::uninstall_command(EXE, quiet);
        let rest = line
            .strip_prefix(&format!("\"{EXE}\""))
            .unwrap_or_else(|| panic!("{line}: the program must come first, in quotes (its folder has spaces)"));
        let words: Vec<&str> = rest.split_whitespace().collect();
        let m = parse(&words);
        let (name, sm) = m.subcommand().expect("a subcommand");
        assert_eq!(name, "uninstall", "{line}");
        assert_eq!(
            cobra::boolean(sm, "yes"),
            quiet,
            "{line}: only the quiet form may skip the question"
        );
    }
}

// The setup program always passes these; they must keep existing.
#[test]
fn install_flags_the_setup_program_uses() {
    let m = parse(&[
        "install",
        "--yes",
        "--keep-settings",
        "--preset",
        "balanced",
        "--learning",
        "0",
        "--auto-update=false",
        "--ntfy-topic",
        "aba-abc123",
        "--canary-email",
        "me@example.com",
        "--baits",
        "desktop-passwords,discord",
    ]);
    let f = install::install_flags(m.subcommand_matches("install").unwrap());
    assert!(f.keep, "--keep-settings wasn't read");
    assert!(!f.auto_update, "--auto-update=false wasn't read");
    assert_eq!(f.baits, ["desktop-passwords", "discord"]);
    assert_eq!(f.learning, 0);
    assert!(!f.set_clippers && !f.set_miners);
}

// The last page of the setup program offers "Run the safe test" and starts
// this. The hidden flag keeps the window open so the result can be read.
#[test]
fn setup_programs_safe_test_is_a_real_command() {
    let m = parse(&["test", "--elevated-pause"]);
    assert_eq!(m.subcommand_name(), Some("test"));
}
