//! Package cli implements the aba command line.
//!
//! Go builds it with cobra; here clap splits the command line and `cobra`
//! does what cobra did on top (help, argument checks, error texts), so the
//! output is the same. Each file has `commands()` (its top-level commands)
//! and `run(name, matches)` (None: not one of its commands).

mod closed;
mod closed_hooks;
mod cobra;
mod commands;
mod elevate;
mod elevate_windows;
mod install;
mod json;
mod update;
mod words_windows;

mod autopsy;
mod clipguard_windows;
mod miners;
mod minertest_windows;
mod report;
mod testreader_windows;
mod windowcheck_windows;

#[cfg(feature = "preview")]
mod preview;

/// root.go's functions under the path the preview uses (`super::root::…`).
#[cfg(feature = "preview")]
mod root {
    pub(in crate::cli) use super::{new_root, render_welcome, root_help};
}
#[cfg(feature = "preview")]
pub use preview::{Screen, previews};

#[cfg(test)]
mod appentry_windows_test;
#[cfg(test)]
mod cli_test;
#[cfg(test)]
mod ignore_windows_test;

use std::sync::OnceLock;
use std::sync::atomic::Ordering;

use clap::{Arg, ArgMatches, Command};

pub use elevate::ErrRelaunched;

use crate::{config, service, ui};
use cobra::Invocation;
use words_windows::WORDS;

static VERSION: OnceLock<String> = OnceLock::new();

/// Sets the version this build reports (Go: `cli.Version`, set by main from
/// `-ldflags -X`). Once, before `execute`.
pub fn set_version(v: &str) {
    let _ = VERSION.set(v.to_string());
}

pub(crate) fn version() -> &'static str {
    VERSION.get().map_or("dev", String::as_str)
}

/// Execute runs the CLI and returns the process exit code.
pub fn execute() -> i32 {
    service::set_version(version());
    let root = new_root();
    let mut argv: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    json::take_flags(&mut argv);
    let go = || match cobra::parse(&root, &argv, &root_help) {
        Ok(Invocation::Print(s)) => {
            print!("{s}");
            Ok(())
        }
        Ok(Invocation::PrintErr(s)) => {
            eprint!("{s}");
            Ok(())
        }
        Ok(Invocation::Run(m)) => run(&m),
        Err(e) => Err(e),
    };
    if json::json() {
        // The window reads one line of JSON: what was printed becomes its message.
        let (res, printed) = json::capture(go);
        json::print_json(&printed, res.as_ref().err());
        return i32::from(res.is_err());
    }
    let res = go();
    let mut code = 0;
    if let Err(e) = res
        && e.downcast_ref::<ErrRelaunched>().is_none()
    {
        ui::fail(&e);
        code = 1;
    }
    if elevate_windows::should_pause() && !(elevate::NO_PAUSE.load(Ordering::SeqCst) && code == 0) {
        elevate::pause();
    }
    code
}

/// The command groups of `aba --help`, in order.
pub(super) const GROUPS: [(&str, &str); 3] = [
    ("main", "Everyday"),
    ("respond", "When something trips"),
    ("setup", "Setup"),
];

/// Go's `add(group, ...)` in newRoot: which group each listed command is in.
const GROUPED: [(&str, &[&str]); 3] = [
    ("main", &["status", "alerts", "test", "doctor", "learn"]),
    (
        "respond",
        &[
            "trust",
            "kill",
            "resume",
            "release",
            "report",
            "reports",
            "autopsy",
            "export-ioc",
            "ioc",
        ],
    ),
    (
        "setup",
        &[
            "install",
            "configure",
            "update",
            "bait",
            "ignore",
            "preset",
            "instant",
            "recorder",
            "agents",
            "clipboard",
            "miners",
            "undo",
            "netshield",
            "phone",
            "canary",
            "recent",
            "tray",
            "open-at-startup",
            "uninstall",
        ],
    ),
];

/// Commands added without a group, in Go's order (the rest of each file's
/// commands follow in file order).
const UNGROUPED: [&str; 9] = [
    "service",
    "notify",
    "test-reader",
    "clipboard-guard",
    "clipboard-free",
    "clipboard-keeper",
    "test-clipper",
    "test-miner",
    "window-check",
];

/// cobra's `Use` and `Args` of the commands the tools and views files build
/// with plain clap (path below the root), from the Go source.
const FOREIGN: [(&str, &str, cobra::Rule); 13] = [
    ("autopsy", "autopsy <alert-id>", cobra::Rule::Exact(1)),
    ("export-ioc", "export-ioc <alert-id>", cobra::Rule::Exact(1)),
    ("recorder", "recorder [on|off]", cobra::Rule::Max(1)),
    ("report", "report <alert-id>", cobra::Rule::Exact(1)),
    ("reports", "reports", cobra::Rule::NoArgs),
    ("miners", "miners [on|off|test]", cobra::Rule::Max(1)),
    ("miners test", "test", cobra::Rule::NoArgs),
    ("clipboard-guard", "clipboard-guard", cobra::Rule::NoArgs),
    (
        "clipboard-free",
        "clipboard-free <pid>...",
        cobra::Rule::Min(1),
    ),
    (
        "clipboard-keeper",
        "clipboard-keeper save|restore",
        cobra::Rule::Exact(1),
    ),
    ("test-clipper", "test-clipper", cobra::Rule::NoArgs),
    ("test-miner", "test-miner", cobra::Rule::NoArgs),
    ("window-check", "window-check <pid>...", cobra::Rule::Min(1)),
];

pub(super) fn group_of(name: &str) -> Option<&'static str> {
    GROUPED
        .iter()
        .find(|(_, names)| names.contains(&name))
        .map(|(id, _)| *id)
}

fn modules_commands() -> Vec<Command> {
    let mut all = Vec::new();
    all.extend(commands());
    all.extend(commands::commands());
    all.extend(closed::commands());
    all.extend(install::commands());
    all.extend(update::commands());
    all.extend(autopsy::commands());
    all.extend(report::commands());
    all.extend(miners::commands());
    all.extend(clipguard_windows::commands());
    all.extend(minertest_windows::commands());
    all.extend(windowcheck_windows::commands());
    all
}

pub(super) fn new_root() -> Command {
    let mut root = Command::new("aba")
        .about("It's not an antivirus. It's a better one.")
        .long_about(
            "A Better Antivirus plants fake passwords, wallets and app data that honest software has no reason to read.\n\
             When something touches them, it freezes the reader, cuts its internet and alerts you.",
        )
        .override_usage("aba")
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_override_self(true)
        .arg(cobra::bool_shape(Arg::new("help").short('h').long("help"), false).global(true))
        .arg(cobra::bool_shape(
            Arg::new("version").short('v').long("version"),
            false,
        ))
        .arg(
            cobra::bool_shape(
                Arg::new(&elevate::PAUSE_FLAG[2..]).long(&elevate::PAUSE_FLAG[2..]),
                false,
            )
            .hide(true)
            .global(true),
        );
    let mut all: Vec<Option<Command>> = modules_commands().into_iter().map(Some).collect();
    let mut take = |name: &str| {
        all.iter_mut()
            .find(|c| c.as_ref().is_some_and(|c| c.get_name() == name))
            .and_then(Option::take)
    };
    let order: Vec<&str> = GROUPED
        .iter()
        .flat_map(|(_, n)| n.iter().copied())
        .chain(UNGROUPED)
        .collect();
    let mut ordered: Vec<Command> = order.iter().filter_map(|n| take(n)).collect();
    ordered.extend(all.into_iter().flatten());
    for c in ordered {
        root = root.subcommand(cobra::adopt(c, ""));
    }
    // cobra's own `help [command]`.
    root.subcommand(cobra::cmd("help [command]", "Help about any command").long(
        "Help provides help for any command in the application.\n\
             Simply type aba help [path to command] for full details.",
    ))
}

use cobra::CmdExt;

/// The commands of root.go.
fn commands() -> Vec<Command> {
    vec![
        cobra::cmd("status", "Live dashboard (same as plain aba)").bool_flag(
            "once",
            None,
            "print once instead of a live view",
            false,
        ),
        cobra::cmd("service", "")
            .hidden()
            .rule(cobra::Rule::NotRunnable)
            .sub(cobra::cmd("run", "").bool_flag(
                "console",
                None,
                "run in the foreground (debugging)",
                false,
            )),
    ]
}

/// A file's `run`: None if the command isn't one of its own.
type RunFn = fn(&str, &ArgMatches) -> Option<anyhow::Result<()>>;

/// Runs what the command line asked for (root's matches).
fn run(m: &ArgMatches) -> anyhow::Result<()> {
    let Some((name, sm)) = m.subcommand() else {
        return match config::load_config() {
            Err(e) if e.downcast_ref::<config::ErrNotInstalled>().is_some() => welcome(),
            _ => ui::run_dashboard(false),
        };
    };
    let runs: [RunFn; 11] = [
        run_root_cmds,
        commands::run,
        closed::run,
        install::run,
        update::run,
        autopsy::run,
        report::run,
        miners::run,
        clipguard_windows::run,
        minertest_windows::run,
        windowcheck_windows::run,
    ];
    for r in runs {
        if let Some(res) = r(name, sm) {
            return res;
        }
    }
    anyhow::bail!("unknown command {} for \"aba\"", cobra::go_quote(name))
}

fn run_root_cmds(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "status" => ui::run_dashboard(cobra::boolean(m, "once")),
        "service" => match m.subcommand() {
            Some(("run", sm)) => service::run(cobra::boolean(sm, "console")),
            _ => Ok(()),
        },
        _ => return None,
    })
}

/// Asks a yes/no question (huh's Confirm). The answer is what was chosen,
/// even if the form was cancelled (Go reads the bound value either way).
pub(super) fn confirm(
    title: &str,
    desc: &str,
    yes: &str,
    no: &str,
    def: bool,
) -> (bool, anyhow::Result<()>) {
    let mut f = ui::Form::new(vec![ui::Group::new(vec![
        ui::Field::confirm("ok", title)
            .description(desc)
            .affirmative(yes)
            .negative(no)
            .value(ui::Value::Bool(def)),
    ])]);
    let res = f.run();
    (f.bool("ok"), res)
}

fn welcome() -> anyhow::Result<()> {
    print!("{}", render_welcome());
    if !ui::is_tty() {
        println!("\n{}", ui::hint(" Install with", "aba install"));
        return Ok(());
    }
    println!();
    let (ok, err) = confirm(
        "Set it up now?",
        "Takes about a minute. You can change everything later with aba configure.",
        "Set it up",
        "Not now",
        true,
    );
    if err.is_err() || !ok {
        println!("{}", ui::hint(" Whenever you're ready:", "aba install"));
        return Ok(());
    }
    install::run_install(false, install::InstallFlags::default())
}

pub(super) fn render_welcome() -> String {
    let mut b = String::new();
    b += &format!("\n{}\n\n", ui::banner(ui::TAGLINE));
    b += &format!(
        " {}{}\n\n",
        ui::BOLD.render("Not set up yet."),
        ui::DIM.render(" Here's what it does:")
    );
    for l in [
        [
            "Plants fake passwords, wallets and app data",
            "that nothing legitimate ever reads",
        ],
        [WORDS.welcome_watch, WORDS.welcome_note],
        [
            "Freezes whatever takes the bait",
            "and cuts its internet before your real data leaves",
        ],
    ] {
        b += &format!(
            "  {} {}{}\n",
            ui::GOOD.render(ui::ICON_ARR),
            ui::PLAIN.render(l[0]),
            ui::DIM.render(&format!(", {}", l[1]))
        );
    }
    b
}

/// `aba --help`: the commands people actually use, grouped and aligned.
pub(super) fn root_help(root: &Command) -> String {
    let mut b = String::new();
    b += &format!("\n{}\n\n", ui::banner(ui::TAGLINE));
    b += &format!(
        " {}\n",
        ui::DIM.render(
            "Plants fake passwords, wallets and app data that honest software has no reason"
        )
    );
    b += &format!(
        " {}\n",
        ui::DIM.render(
            "to read. When something goes for them, ABA freezes it, cuts its internet and tells you."
        )
    );
    let use_of = |c: &Command| {
        c.get_overridden_usage()
            .map(|u| u.to_string())
            .unwrap_or_else(|| c.get_name().to_string())
    };
    // One column width for every group, so all descriptions line up.
    let w = root
        .get_subcommands()
        .filter(|c| !c.is_hide_set() && group_of(c.get_name()).is_some())
        .map(|c| format!("aba {}", use_of(c)).chars().count())
        .max()
        .unwrap_or(0);
    for (id, title) in GROUPS {
        b += &format!("\n {}\n", ui::SECTION.render(title));
        for c in root.get_subcommands() {
            if group_of(c.get_name()) != Some(id) || c.is_hide_set() {
                continue;
            }
            let name = format!("aba {}", c.get_name());
            let u = use_of(c);
            let args = u.strip_prefix(c.get_name()).unwrap_or("").to_string();
            let short = c.get_about().map(|s| s.to_string()).unwrap_or_default();
            let pad = " ".repeat(w.saturating_sub(format!("{name}{args}").chars().count()));
            b += &format!(
                "   {}{}{}   {}\n",
                ui::CODE.render(&name),
                ui::FAINTER.render(&args),
                pad,
                ui::DIM.render(&short)
            );
        }
    }
    b += &format!(
        "\n {}{}{}{}\n\n",
        ui::hint("Run", "aba"),
        ui::DIM.render(" on its own for the live dashboard, and "),
        ui::CODE.render("aba <command> --help"),
        ui::DIM.render(" for details.")
    );
    b
}
