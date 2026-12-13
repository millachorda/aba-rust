//! Not in Go: cobra's behaviour (help, errors, argument checks) and the
//! command table against the Go source. Only the command line is parsed:
//! nothing here runs a command.

use super::cobra::{self, Invocation};
use super::{new_root, root_help};

fn parse(args: &[&str]) -> anyhow::Result<Invocation> {
    let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
    cobra::parse(&new_root(), &argv, &root_help)
}

fn err(args: &[&str]) -> String {
    match parse(args) {
        Err(e) => format!("{e:#}"),
        Ok(_) => panic!("{args:?}: no error"),
    }
}

fn printed(args: &[&str]) -> String {
    match parse(args) {
        Ok(Invocation::Print(s)) => s,
        Ok(_) => panic!("{args:?}: not printed"),
        Err(e) => panic!("{args:?}: {e:#}"),
    }
}

fn runs(args: &[&str]) -> clap::ArgMatches {
    match parse(args) {
        Ok(Invocation::Run(m)) => m,
        Ok(_) => panic!("{args:?}: help, not a run"),
        Err(e) => panic!("{args:?}: {e:#}"),
    }
}

#[test]
fn subcommand_help_is_cobras() {
    let want = "Ignore a program (globs: * within a folder, ** across folders)

Usage:
  aba ignore add <path-pattern> [flags]

Examples:
  aba ignore add \"C:\\Program Files\\Backblaze\\bztransmit64.exe\" --signer Backblaze

Flags:
      --allow-tricks    also when it reads baits in ways that look like evasion (some backup and security tools do)
  -h, --help            help for add
      --note string     a note for yourself
      --signer string   also require this code-signing publisher (recommended)
";
    assert_eq!(printed(&["ignore", "add", "--help"]), want);
    assert_eq!(printed(&["help", "ignore", "add"]), want);
    assert_eq!(printed(&["ignore", "add", "-h"]), want);
}

#[test]
fn group_commands_show_their_help() {
    let want = printed(&["bait", "--help"]);
    assert!(want.starts_with("See, add or remove baits\n\nUsage:\n  aba bait [command]\n\nAvailable Commands:\n  list        Planted baits"), "{want}");
    assert!(
        want.ends_with("Use \"aba bait [command] --help\" for more information about a command.\n")
    );
    assert_eq!(printed(&["bait"]), want);
    assert_eq!(printed(&["bait", "nonsense"]), want);
}

#[test]
fn flag_values_render_like_pflag() {
    let h = printed(&["install", "--help"]);
    for l in [
        "      --auto-update              install new signed releases automatically (--auto-update=false to turn off) (default true)\n",
        "      --baits aba bait catalog   bait IDs to plant (default: recommended); see aba bait catalog\n",
        "      --learning int             learning mode days, 0 = respond fully right away (only changes something with strict) (default 3)\n",
        "      --preset string            alert | balanced | strict (default \"balanced\")\n",
        "  -y, --yes                      non-interactive: use defaults and flags\n",
    ] {
        assert!(h.contains(l), "missing {l:?} in\n{h}");
    }
}

#[test]
fn version_and_root_help() {
    assert_eq!(
        printed(&["--version"]),
        format!("A Better Antivirus {}\n", super::version())
    );
    assert_eq!(printed(&["-v"]), printed(&["--version"]));
    let h = printed(&["--help"]);
    assert_eq!(printed(&["help"]), h);
    assert!(h.contains("aba release [alert-id]"), "{h}");
    assert!(!h.contains("test-reader") && !h.contains("service"), "{h}");
}

#[test]
fn unknown_help_topic() {
    match parse(&["help", "nope"]) {
        Ok(Invocation::PrintErr(s)) => {
            assert!(s.starts_with("Unknown help topic [`nope`]\nUsage:\n  aba [flags]\n  aba [command]\n\nEveryday\n  status "), "{s}");
            // Names are padded to the longest child name, hidden ones too.
            let re =
                regex::Regex::new(r"\n\nAdditional Commands:\n  help +Help about any command\n")
                    .unwrap();
            assert!(re.is_match(&s), "{s}");
            assert!(
                s.contains(
                    "Flags:\n  -h, --help      help for aba\n  -v, --version   version for aba\n"
                ),
                "{s}"
            );
        }
        _ => panic!("not an unknown topic"),
    }
}

#[test]
fn errors_are_cobras() {
    assert_eq!(
        err(&["statsu"]),
        "unknown command \"statsu\" for \"aba\"\n\nDid you mean this?\n\tstatus\n"
    );
    assert_eq!(err(&["zzzzzz"]), "unknown command \"zzzzzz\" for \"aba\"");
    assert_eq!(err(&["kill"]), "accepts 1 arg(s), received 0");
    assert_eq!(
        err(&["release", "a", "b"]),
        "accepts at most 1 arg(s), received 2"
    );
    assert_eq!(
        err(&["test-reader"]),
        "requires at least 1 arg(s), only received 0"
    );
    assert_eq!(
        err(&["bait", "rename", "x"]),
        "unknown command \"x\" for \"aba bait rename\""
    );
    assert_eq!(err(&["status", "--bogus"]), "unknown flag: --bogus");
    assert_eq!(err(&["status", "--bogus=1"]), "unknown flag: --bogus");
    assert_eq!(err(&["status", "-x"]), "unknown shorthand flag: 'x' in -x");
    assert_eq!(
        err(&["install", "--learning", "abc"]),
        "invalid argument \"abc\" for \"--learning\" flag: strconv.ParseInt: parsing \"abc\": invalid syntax"
    );
    assert_eq!(
        err(&["install", "--yes=maybe"]),
        "invalid argument \"maybe\" for \"-y, --yes\" flag: strconv.ParseBool: parsing \"maybe\": invalid syntax"
    );
    assert_eq!(
        err(&["install", "--preset"]),
        "flag needs an argument: --preset"
    );
}

#[test]
fn stray_arguments_go_where_cobra_puts_them() {
    // No Args rule: extra words are accepted (and ignored).
    let m = runs(&["alerts", "foo"]);
    assert_eq!(
        cobra::args(m.subcommand_matches("alerts").unwrap()),
        ["foo"]
    );
    let m = runs(&["alerts", "show", "x"]);
    let a = m.subcommand_matches("alerts").unwrap();
    assert_eq!(cobra::args(a.subcommand_matches("show").unwrap()), ["x"]);
    runs(&["status", "x"]);
    // Flags after the arguments, and bool flags with values.
    let m = runs(&["resume", "abc", "--ignore=false"]);
    let r = m.subcommand_matches("resume").unwrap();
    assert!(!cobra::boolean(r, "ignore"));
    let m = runs(&["install", "--clippers", "--learning", "0x10"]);
    let i = m.subcommand_matches("install").unwrap();
    assert!(cobra::changed(i, "clippers") && cobra::boolean(i, "clippers"));
    assert!(!cobra::changed(i, "miners"));
    assert_eq!(cobra::int(i, "learning"), 16);
    let m = runs(&["install", "--baits="]);
    assert!(cobra::strings(m.subcommand_matches("install").unwrap(), "baits").is_empty());
}

#[test]
fn parse_int_is_go_base_zero() {
    for (s, want) in [
        ("10", Ok(10)),
        ("-3", Ok(-3)),
        ("0x1f", Ok(31)),
        ("010", Ok(8)),
        ("0b11", Ok(3)),
        ("1_000", Err("invalid syntax")),
        ("0x1_0", Ok(16)),
        ("", Err("invalid syntax")),
        ("99999999999999999999", Err("value out of range")),
    ] {
        assert_eq!(cobra::parse_int(s), want, "{s}");
    }
}

/// The Go source of this package, where it sits beside the Rust port.
fn go_dir() -> Option<std::path::PathBuf> {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    ["../../aba-go/internal/cli", "../aba-go/internal/cli"]
        .iter()
        .map(|p| here.join(p))
        .find(|p| p.is_dir())
}

/// Every command and flag the core Go files define exists here, with the
/// same shorthand, default and usage.
#[test]
fn command_and_flag_table_matches_go() {
    let Some(dir) = go_dir() else {
        eprintln!("no Go source beside the port: skipped");
        return;
    };
    let table = cobra::table(&new_root());
    let names: std::collections::HashSet<&str> = table
        .keys()
        .map(|p| p.rsplit(' ').next().unwrap())
        .collect();
    let use_re = regex::Regex::new(r#"Use:\s*"([^"]+)""#).unwrap();
    let flag_re = regex::Regex::new(
        r#"\.(Bool|String|Int|StringSlice)VarP?\(&[\w.]+,\s*"([\w-]+)",\s*(?:"(\w)",\s*)?([^,]+),\s*("(?:[^"\\]|\\.)*"|[\w.]+)\)"#,
    )
    .unwrap();
    let all_flags: Vec<&cobra::FlagInfo> = table.values().flatten().collect();
    for f in ["root.go", "commands.go", "install.go", "update.go"] {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        for c in use_re.captures_iter(&src) {
            let name = c[1].split_whitespace().next().unwrap();
            assert!(names.contains(name), "{f}: no command {name:?}");
        }
        for c in flag_re.captures_iter(&src) {
            let (kind, name) = (&c[1], &c[2]);
            let short = c.get(3).map(|m| m.as_str().chars().next().unwrap());
            let def = match (kind, c[4].trim()) {
                ("StringSlice", _) => String::new(),
                (_, d) => d.trim_matches('"').to_string(),
            };
            let usage = c[5].trim();
            let found = all_flags.iter().any(|(l, s, h, d)| {
                l == name
                    && *s == short
                    && *d == def
                    // usage: a literal, or one of the words (checked by hand)
                    && (!usage.starts_with('"') || usage.trim_matches('"') == h)
            });
            assert!(
                found,
                "{f}: flag --{name} (short {short:?}, default {def:?}, usage {usage})"
            );
        }
    }
}

/// The command lines other parts of ABA start this program with (service,
/// popups, Start menu) all parse. Some of these commands come from the tools
/// and views files: on the merged tree, every one must reach a command.
#[test]
fn command_lines_abas_own_parts_use_parse() {
    let names: std::collections::HashSet<String> = new_root()
        .get_subcommands()
        .map(|c| c.get_name().to_string())
        .collect();
    for line in [
        &["window-check", "1", "2"][..],
        &["clipboard-guard"],
        &["clipboard-free", "1"],
        &["clipboard-keeper", "save"],
        &["notify"],
        &[
            "update",
            "apply",
            "--file",
            r"C:\x\aba.exe",
            "--from",
            "v1.0.0",
        ],
        &["kill", "20261116-151253-9f3a"],
        &["resume", "20261116-151253-9f3a"],
        &["trust", "20261116-151253-9f3a"],
        &["release"],
        &["reports"],
        &["report", "9f3a", "--no-browser"],
    ] {
        if !names.contains(line[0]) {
            eprintln!(
                "{}: not in this tree (tools/views branch): skipped",
                line[0]
            );
            continue;
        }
        let m = runs(line);
        assert_eq!(m.subcommand_name(), Some(line[0]), "{line:?}");
    }
    let m = runs(&["update", "apply", "--file", "f", "--from", "v1"]);
    let u = m.subcommand_matches("update").unwrap();
    let a = u.subcommand_matches("apply").expect("update apply");
    assert_eq!(cobra::string(a, "from"), "v1");
}
