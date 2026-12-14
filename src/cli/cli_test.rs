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

/// cobra's default help starts with Long when there is one: every Go command
/// with a literal Long shows its first line on `--help`.
#[test]
fn help_shows_long() {
    let Some(dir) = go_dir() else {
        eprintln!("no Go source beside the port: skipped");
        return;
    };
    let table = cobra::table(&new_root());
    let use_re = regex::Regex::new(r#"Use:\s*"([^"]+)""#).unwrap();
    let long_re = regex::Regex::new(r#"Long:\s*"([^"\\]*)"#).unwrap();
    let mut checked = 0;
    for f in [
        "autopsy.go",
        "commands.go",
        "install.go",
        "miners.go",
        "report.go",
        "update.go",
    ] {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        for l in long_re.captures_iter(&src) {
            let at = l.get(0).unwrap().start();
            let name = use_re
                .captures_iter(&src[..at])
                .last()
                .map(|c| c[1].split_whitespace().next().unwrap().to_string())
                .unwrap();
            let first = &l[1];
            let found = table
                .keys()
                .filter(|p| p.rsplit(' ').next() == Some(name.as_str()))
                .any(|p| {
                    let words: Vec<&str> = p.split(' ').skip(1).chain(["--help"]).collect();
                    printed(&words).starts_with(first)
                });
            assert!(found, "{f}: `{name} --help` doesn't start with {first:?}");
            checked += 1;
        }
    }
    assert!(checked >= 12, "only {checked} Long texts found");
    // cobra's own help command.
    assert!(printed(&["help", "help"]).starts_with(
        "Help provides help for any command in the application.\nSimply type aba help [path to command] for full details.\n\nUsage:\n  aba help [command] [flags]\n"
    ));
}

/// pflag's bools take strconv.ParseBool values after `=`, on every bool
/// flag: cobra's, the hidden root one and the plain-clap files' ones.
#[test]
fn every_bool_flag_takes_a_value() {
    for v in [
        "1", "0", "t", "f", "T", "F", "true", "false", "TRUE", "FALSE", "True", "False",
    ] {
        let want = super::cobra::parse_bool(v).unwrap();
        let m = runs(&["install", &format!("--yes={v}")]);
        assert_eq!(
            cobra::boolean(m.subcommand_matches("install").unwrap(), "yes"),
            want
        );
        let m = runs(&["install", &format!("-y={v}")]);
        assert_eq!(
            cobra::boolean(m.subcommand_matches("install").unwrap(), "yes"),
            want
        );
        let m = runs(&["test", &format!("--elevated-pause={v}")]);
        assert_eq!(
            cobra::boolean(m.subcommand_matches("test").unwrap(), "elevated-pause"),
            want
        );
        let m = runs(&["autopsy", "x", &format!("--now={v}")]);
        assert_eq!(
            cobra::boolean(m.subcommand_matches("autopsy").unwrap(), "now"),
            want
        );
        let m = runs(&["reports", &format!("--no-browser={v}")]);
        assert_eq!(
            cobra::boolean(m.subcommand_matches("reports").unwrap(), "no-browser"),
            want
        );
        // help and version too: false runs the command.
        let h = parse(&["status", &format!("--help={v}")]).unwrap();
        assert_eq!(matches!(h, Invocation::Print(_)), want, "--help={v}");
        let h = parse(&[&format!("--version={v}")]).unwrap();
        assert_eq!(matches!(h, Invocation::Print(_)), want, "--version={v}");
    }
    let m = runs(&["autopsy", "x", "--now"]);
    assert!(cobra::boolean(
        m.subcommand_matches("autopsy").unwrap(),
        "now"
    ));
    // The last one given wins, as in pflag.
    let m = runs(&["install", "--yes", "--yes=false"]);
    assert!(!cobra::boolean(
        m.subcommand_matches("install").unwrap(),
        "yes"
    ));
    assert_eq!(
        err(&["autopsy", "x", "--now=maybe"]),
        "invalid argument \"maybe\" for \"--now\" flag: strconv.ParseBool: parsing \"maybe\": invalid syntax"
    );
    assert_eq!(
        err(&["status", "--elevated-pause=2"]),
        "invalid argument \"2\" for \"--elevated-pause\" flag: strconv.ParseBool: parsing \"2\": invalid syntax"
    );
    assert_eq!(
        err(&["status", "--help=maybe"]),
        "invalid argument \"maybe\" for \"-h, --help\" flag: strconv.ParseBool: parsing \"maybe\": invalid syntax"
    );
    // A string value may start with '-', as pflag takes the next word.
    let m = runs(&["export-ioc", "x", "-o", "-out.json"]);
    assert_eq!(
        cobra::string(m.subcommand_matches("export-ioc").unwrap(), "output"),
        "-out.json"
    );
}

/// cobra's Find runs before help and version exist (they're added in
/// execute), so `-v`/`-h` before a command take it as their value and the
/// root gets the command line.
#[test]
fn root_flags_before_a_command() {
    let version = format!("A Better Antivirus {}\n", super::version());
    assert_eq!(printed(&["--version", "status"]), version);
    assert_eq!(printed(&["-v", "status"]), version);
    // Find took `kill` as -v's value, so `x` is a stray word at the root.
    assert_eq!(
        err(&["--version", "kill", "x"]),
        "unknown command \"x\" for \"aba\""
    );
    let root = printed(&["--help"]);
    assert_eq!(printed(&["-h", "status"]), root);
    assert_eq!(printed(&["--help", "bait"]), root);
    assert_eq!(err(&["--help", "bait", "list"]), err(&["list"]));
    // The root's own flags aren't the commands'.
    assert_eq!(err(&["status", "--version"]), "unknown flag: --version");
    assert_eq!(err(&["status", "-v"]), "unknown shorthand flag: 'v' in -v");
    // Persistent flags are known to Find: the command is found.
    runs(&["--elevated-pause", "status"]);
    // A parent's flag is not its child's (cobra's local flags).
    assert_eq!(
        err(&["--elevated-pause=x", "status"]),
        "invalid argument \"x\" for \"--elevated-pause\" flag: strconv.ParseBool: parsing \"x\": invalid syntax"
    );
    // `-h` before a subcommand is the parent's help.
    assert_eq!(
        printed(&["bait", "-h", "list"]),
        printed(&["bait", "--help"])
    );
    // A word that isn't a command after a flag Find takes as a value.
    assert_eq!(err(&["--bogus", "status"]), "unknown flag: --bogus");
    assert_eq!(
        err(&["--bogus", "status", "nonsense"]),
        "unknown command \"nonsense\" for \"aba\""
    );
}

/// The help command runs cobra's Find on its words: only a first word that
/// isn't a command is an unknown topic.
#[test]
fn help_topics_go_through_find() {
    assert_eq!(
        printed(&["help", "bait", "nonsense"]),
        printed(&["bait", "--help"])
    );
    assert_eq!(
        printed(&["help", "status", "extra"]),
        printed(&["status", "--help"])
    );
    assert_eq!(
        printed(&["help", "miners", "test"]),
        printed(&["miners", "test", "--help"])
    );
    match parse(&["help", "nonsense", "bait"]) {
        Ok(Invocation::PrintErr(s)) => {
            assert!(
                s.starts_with("Unknown help topic [`nonsense` `bait`]\nUsage:\n"),
                "{s}"
            )
        }
        _ => panic!("not an unknown topic"),
    }
    // %#q quotes what can't be back-quoted.
    match parse(&["help", "a`b"]) {
        Ok(Invocation::PrintErr(s)) => {
            assert!(s.starts_with("Unknown help topic [\"a`b\"]\n"), "{s}")
        }
        _ => panic!("not an unknown topic"),
    }
}

/// pflag names the rest of the cluster from the unknown letter on.
#[test]
fn short_flag_clusters_are_pflags() {
    assert_eq!(
        err(&["status", "-xyz"]),
        "unknown shorthand flag: 'x' in -xyz"
    );
    assert_eq!(
        err(&["install", "-yxz"]),
        "unknown shorthand flag: 'x' in -xz"
    );
    assert_eq!(
        err(&["install", "-yy=x"]),
        "invalid argument \"x\" for \"-y, --yes\" flag: strconv.ParseBool: parsing \"x\": invalid syntax"
    );
    assert_eq!(
        err(&["export-ioc", "a", "-o"]),
        "flag needs an argument: 'o' in -o"
    );
    assert_eq!(err(&["status", "---x"]), "bad flag syntax: ---x");
    // `-ofile` and `-o=file` are the value.
    for w in ["-ofile", "-o=file"] {
        let m = runs(&["export-ioc", "a", w]);
        assert_eq!(
            cobra::string(m.subcommand_matches("export-ioc").unwrap(), "output"),
            "file"
        );
    }
    // Non-ASCII: pflag takes the first byte as the letter.
    assert_eq!(err(&["status", "-é"]), "unknown shorthand flag: 'Ã' in -é");
}

#[test]
fn messages_quote_like_go() {
    assert_eq!(cobra::go_quote("plain"), "\"plain\"");
    assert_eq!(cobra::go_quote("a\"b\\c"), "\"a\\\"b\\\\c\"");
    assert_eq!(
        cobra::go_quote("\x07\x08\x0c\n\r\t\x0b"),
        "\"\\a\\b\\f\\n\\r\\t\\v\""
    );
    assert_eq!(cobra::go_quote("\x1b[1m\x7f"), "\"\\x1b[1m\\x7f\"");
    assert_eq!(cobra::go_quote("ñ €😀"), "\"ñ €😀\"");
    assert_eq!(
        cobra::go_quote("\u{a0}\u{ad}\u{200b}"),
        "\"\\u00a0\\u00ad\\u200b\""
    );
    assert_eq!(cobra::go_quote("\u{e0001}"), "\"\\U000e0001\"");
    assert_eq!(cobra::go_quote_rune('\''), "'\\''");
    assert_eq!(cobra::go_quote_rune('"'), "'\"'");
    // In the messages themselves.
    assert_eq!(
        err(&["bait", "rename", "a\tb"]),
        "unknown command \"a\\tb\" for \"aba bait rename\""
    );
    assert_eq!(
        err(&["zz\u{1b}"]),
        "unknown command \"zz\\x1b\" for \"aba\""
    );
    assert_eq!(
        err(&["install", "--learning", "\u{1b}"]),
        "invalid argument \"\\x1b\" for \"--learning\" flag: strconv.ParseInt: parsing \"\\x1b\": invalid syntax"
    );
}

/// The tools and views files: cobra's Use and Args from the Go source, and
/// the same flags.
#[test]
fn foreign_commands_match_go() {
    let Some(dir) = go_dir() else {
        eprintln!("no Go source beside the port: skipped");
        return;
    };
    let use_re = regex::Regex::new(r#"Use:\s*"([^"]+)""#).unwrap();
    let files = [
        "autopsy.go",
        "report.go",
        "miners.go",
        "clipguard_windows.go",
        "minertest_windows.go",
        "windowcheck_windows.go",
    ];
    let uses: Vec<String> = files
        .iter()
        .flat_map(|f| {
            let src = std::fs::read_to_string(dir.join(f)).unwrap();
            use_re
                .captures_iter(&src)
                .map(|c| c[1].to_string())
                .collect::<Vec<_>>()
        })
        .collect();
    for (path, u, _) in super::FOREIGN {
        assert!(
            uses.iter().any(|x| x == u),
            "{path}: Use {u:?} isn't in the Go source"
        );
        let mut words: Vec<&str> = path.split(' ').collect();
        let parent = words[..words.len() - 1].join(" ");
        let line = if parent.is_empty() {
            format!("\n  aba {u} [flags]\n")
        } else {
            format!("\n  aba {parent} {u} [flags]\n")
        };
        words.push("--help");
        let h = printed(&words);
        assert!(h.contains(&line), "{path}: no {line:?} in\n{h}");
    }
    assert_eq!(uses.len(), super::FOREIGN.len());
    let flag_re = regex::Regex::new(
        r#"\.(Bool|String)VarP?\(&\w+,\s*"([\w-]+)",\s*(?:"(\w)",\s*)?([^,]+),\s*"([^"]*)"\)"#,
    )
    .unwrap();
    let table = cobra::table(&new_root());
    let all: Vec<&cobra::FlagInfo> = table.values().flatten().collect();
    for f in files {
        let src = std::fs::read_to_string(dir.join(f)).unwrap();
        for c in flag_re.captures_iter(&src) {
            let short = c.get(3).map(|m| m.as_str().chars().next().unwrap());
            let def = c[4].trim().trim_matches('"').to_string();
            assert!(
                all.iter()
                    .any(|(l, s, h, d)| l == &c[2] && *s == short && h == &c[5] && *d == def),
                "{f}: flag --{}",
                &c[2]
            );
        }
    }
}

/// Where pflag and clap could read the same line differently.
#[test]
fn clap_reads_what_pflag_checked() {
    let m = runs(&["install", "--baits", "a", "--baits", "b,c"]);
    assert_eq!(
        cobra::strings(m.subcommand_matches("install").unwrap(), "baits"),
        ["a", "b", "c"]
    );
    let m = runs(&["alerts", "a", "--elevated-pause", "b"]);
    assert_eq!(
        cobra::args(m.subcommand_matches("alerts").unwrap()),
        ["a", "b"]
    );
    let m = runs(&["window-check", "1", "--elevated-pause", "2"]);
    let w = m.subcommand_matches("window-check").unwrap();
    let pids: Vec<&String> = w.get_many::<String>("pid").unwrap().collect();
    assert_eq!(pids, ["1", "2"]);
    // No clap-only bool left anywhere in the tree.
    fn walk(c: &clap::Command) {
        for a in c.get_arguments().filter(|a| !a.is_positional()) {
            assert!(
                !matches!(
                    a.get_action(),
                    clap::ArgAction::SetTrue | clap::ArgAction::SetFalse
                ),
                "{} --{}",
                c.get_name(),
                a.get_id()
            );
        }
        c.get_subcommands().for_each(walk);
    }
    walk(&new_root());
}

/// Every `--help` of the shipped 0.12.3 aba.exe (testdata/help-0.12.3, one
/// file per command path) is printed the same here. `install` still lacks
/// 0.12.3's --netshield, --undo and --user (install isn't ported to 0.12.3).
#[test]
fn help_matches_shipped_0_12_3() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/cli/testdata/help-0.12.3");
    let mut checked = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        let name = p.file_stem().unwrap().to_str().unwrap().to_string();
        let Some(path) = name.strip_prefix("root_") else {
            continue; // root.txt: aba --help, styled for a terminal
        };
        if path == "install" {
            continue;
        }
        let mut words: Vec<&str> = path.split('_').collect();
        words.push("--help");
        // A checkout may turn the files' line ends into CRLF.
        let want = std::fs::read_to_string(&p).unwrap().replace('\r', "");
        assert_eq!(printed(&words), want, "{path}");
        checked += 1;
    }
    assert!(checked >= 70, "only {checked} help texts");
}

/// The window's arguments (appapi Prepare) all parse as commands here.
#[test]
fn window_actions_parse() {
    for line in [
        &[
            "preset",
            "custom",
            "--warn=freeze",
            "--critical=freeze,isolate",
        ][..],
        &["agents", "off"],
        &["undo", "set", "--every=8h"],
        &["undo", "set", "--keep=7d"],
        &["undo", "set", "--cap=5"],
        &["undo", "preview", "--", "20260101-120000-abcd"],
        &["netshield", "lists", "--", "ads", "off"],
        &["netshield", "pause", "60"],
        &["netshield", "allow", "--", "example.com"],
        &["ioc", "bot-report", "--", "20260101-120000-abcd", "3"],
        &[
            "alerts",
            "done",
            "--undo",
            "--",
            "20260101-120000-abcd",
            "0123456789ab",
        ],
        &["bait", "add", "--file", "--", r"D:\x\y.txt"],
        &["bait", "replant", "--", "aws"],
        &["phone", "set"],
        &["phone", "weekly", "on"],
        &["phone", "tier", "warn"],
        &["update", "channel", "beta"],
        &["update", "auto", "on"],
        &["update", "--check"],
        &["learn", "--days=3"],
        &["learn", "--trust=0123456789ab"],
        &["trust", "--once", "--", "20260101-120000-abcd"],
        &["export-ioc", "--downloads", "--", "20260101-120000-abcd"],
        &["autopsy", "--now", "--", "20260101-120000-abcd"],
        &["doctor", "--fix"],
        &["uninstall", "--purge", "--from-app"],
        &["canary", "on"],
        &["tray", "off"],
        &["open-at-startup", "on"],
        &["recent", "on"],
        &[
            "clipboard",
            "key",
            "--",
            "0x0123456789abcdef0123456789abcdef01234567",
        ],
        &["ignore", "remove", "--", "0123456789ab"],
    ] {
        let m = runs(line);
        assert_eq!(m.subcommand_name(), Some(line[0]), "{line:?}");
    }
}

/// What the window really runs: each accepted action's arguments, with
/// `--json --yes`, through the flag scan and the parser.
#[test]
fn window_command_lines_parse() {
    for (kind, id, arg, args) in crate::appapi::act::prepare::samples() {
        let mut argv = crate::appapi::act::with_window_flags(args);
        assert_eq!(super::json::split_flags(&mut argv), (true, true), "{kind}");
        let words: Vec<&str> = argv.iter().map(String::as_str).collect();
        let m = runs(&words);
        assert_eq!(m.subcommand_name(), Some(words[0]), "{kind} {id:?} {arg:?}");
    }
}
