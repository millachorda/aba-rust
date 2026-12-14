//! What Go gets from cobra and pflag, on top of clap: the command table is a
//! clap builder tree, but help, usage, argument checks, flag values and error
//! messages are cobra's own, so `aba` looks and fails exactly like the Go one.
//!
//! clap only splits the command line. Its help, version and error output are
//! never shown: `parse` turns everything into an `Invocation`.
//!
//! Conventions every `commands()` in this module follows (use the helpers):
//! - `cmd(use, short)`: the name is the first word of cobra's `Use`, kept as
//!   `override_usage`; Short is `about`, Long `long_about`, Example
//!   `after_help`, Hidden `hide`.
//! - Every command but the root takes its positionals as one hidden
//!   catch-all `args` whose help text is the cobra `Args` rule (see `Rule`):
//!   cobra checks them itself, after the flags.
//! - Flags carry their pflag type as clap's value name (`bool`, `string`,
//!   `int`, `strings`) and pflag's default as clap's default.

use clap::error::{ContextKind, ContextValue, ErrorKind};
use clap::parser::ValueSource;
use clap::{Arg, ArgAction, ArgMatches, Command};

/// cobra's `Args` validators.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Rule {
    /// Args left nil: anything goes (cobra's legacyArgs below the root).
    Any,
    /// cobra.NoArgs
    NoArgs,
    /// cobra.ExactArgs(n)
    Exact(usize),
    /// cobra.MaximumNArgs(n)
    Max(usize),
    /// cobra.MinimumNArgs(n)
    Min(usize),
    /// No Run: the command only groups others and shows its help.
    NotRunnable,
}

impl Rule {
    fn code(self) -> String {
        match self {
            Rule::Any => "any".into(),
            Rule::NoArgs => "none".into(),
            Rule::Exact(n) => format!("exact:{n}"),
            Rule::Max(n) => format!("max:{n}"),
            Rule::Min(n) => format!("min:{n}"),
            Rule::NotRunnable => "group".into(),
        }
    }

    fn parse(s: &str) -> Rule {
        let (k, n) = s.split_once(':').unwrap_or((s, "0"));
        let n = n.parse().unwrap_or(0);
        match k {
            "none" => Rule::NoArgs,
            "exact" => Rule::Exact(n),
            "max" => Rule::Max(n),
            "min" => Rule::Min(n),
            "group" => Rule::NotRunnable,
            _ => Rule::Any,
        }
    }
}

/// The hidden catch-all positional of every command but the root.
pub(super) const ARGS: &str = "args";

/// A cobra command: `use_` is cobra's `Use` ("show <id>"), short its `Short`.
pub(super) fn cmd(use_: &str, short: &str) -> Command {
    let name = use_.split_whitespace().next().unwrap_or(use_).to_string();
    Command::new(name)
        .about(short.to_string())
        .override_usage(use_.to_string())
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true)
        .args_conflicts_with_subcommands(true)
        .args_override_self(true)
        .arg(
            Arg::new(ARGS)
                .num_args(0..)
                .action(ArgAction::Append)
                .hide(true)
                .help(Rule::Any.code()),
        )
}

/// Builder methods for cobra's fields and pflag's flags.
pub(super) trait CmdExt {
    fn rule(self, r: Rule) -> Self;
    fn long(self, s: &str) -> Self;
    fn example(self, s: &str) -> Self;
    fn hidden(self) -> Self;
    fn sub(self, c: Command) -> Self;
    fn bool_flag(self, name: &str, short: Option<char>, usage: &str, def: bool) -> Self;
    fn string_flag(self, name: &str, short: Option<char>, usage: &str, def: &str) -> Self;
    fn int_flag(self, name: &str, usage: &str, def: i64) -> Self;
    fn strings_flag(self, name: &str, usage: &str) -> Self;
    fn string_array_flag(self, name: &str, usage: &str) -> Self;
}

impl CmdExt for Command {
    fn rule(self, r: Rule) -> Command {
        self.mut_arg(ARGS, |a| a.help(r.code()))
    }
    fn long(self, s: &str) -> Command {
        self.long_about(s.to_string())
    }
    fn example(self, s: &str) -> Command {
        self.after_help(s.to_string())
    }
    fn hidden(self) -> Command {
        self.hide(true)
    }
    fn sub(self, c: Command) -> Command {
        self.subcommand(c)
    }
    fn bool_flag(self, name: &str, short: Option<char>, usage: &str, def: bool) -> Command {
        let mut a = bool_shape(Arg::new(name.to_string()).long(name.to_string()), def)
            .help(usage.to_string());
        if let Some(s) = short {
            a = a.short(s);
        }
        self.arg(a)
    }
    fn string_flag(self, name: &str, short: Option<char>, usage: &str, def: &str) -> Command {
        let mut a = Arg::new(name.to_string())
            .long(name.to_string())
            .num_args(1)
            .allow_hyphen_values(true)
            .value_name("string")
            .action(ArgAction::Set)
            .default_value(def.to_string())
            .help(usage.to_string());
        if let Some(s) = short {
            a = a.short(s);
        }
        self.arg(a)
    }
    fn int_flag(self, name: &str, usage: &str, def: i64) -> Command {
        self.arg(
            Arg::new(name.to_string())
                .long(name.to_string())
                .num_args(1)
                .allow_hyphen_values(true)
                .value_name("int")
                .action(ArgAction::Set)
                .default_value(def.to_string())
                .help(usage.to_string()),
        )
    }
    fn strings_flag(self, name: &str, usage: &str) -> Command {
        self.arg(
            Arg::new(name.to_string())
                .long(name.to_string())
                .num_args(1)
                .allow_hyphen_values(true)
                .value_delimiter(',')
                .value_name("strings")
                .action(ArgAction::Append)
                .help(usage.to_string()),
        )
    }
    /// pflag's StringArray: each use one value, commas kept.
    fn string_array_flag(self, name: &str, usage: &str) -> Command {
        self.arg(
            Arg::new(name.to_string())
                .long(name.to_string())
                .num_args(1)
                .allow_hyphen_values(true)
                .value_name("stringArray")
                .action(ArgAction::Append)
                .help(usage.to_string()),
        )
    }
}

/// A pflag bool: `--x`, `--x=false`, `--x=T`... (NoOptDefVal "true").
pub(super) fn bool_shape(a: Arg, def: bool) -> Arg {
    a.num_args(0..=1)
        .require_equals(true)
        .default_missing_value("true")
        .default_value(if def { "true" } else { "false" })
        .value_name("bool")
        .action(ArgAction::Set)
}

// ---- reading flags (the values were checked by `parse`) ----

/// A string flag's value.
pub(super) fn string(m: &ArgMatches, name: &str) -> String {
    m.get_one::<String>(name).cloned().unwrap_or_default()
}

/// A bool flag's value.
pub(super) fn boolean(m: &ArgMatches, name: &str) -> bool {
    m.get_one::<String>(name)
        .and_then(|s| parse_bool(s))
        .unwrap_or(false)
}

/// An int flag's value.
pub(super) fn int(m: &ArgMatches, name: &str) -> i64 {
    m.get_one::<String>(name)
        .and_then(|s| parse_int(s).ok())
        .unwrap_or(0)
}

/// A string slice flag's values.
pub(super) fn strings(m: &ArgMatches, name: &str) -> Vec<String> {
    let v: Vec<String> = m
        .get_many::<String>(name)
        .map(|v| v.cloned().collect())
        .unwrap_or_default();
    // pflag: `--baits=` is an empty list, not one empty ID.
    if v.len() == 1 && v[0].is_empty() {
        return Vec::new();
    }
    v
}

/// pflag's `Changed`: given on the command line.
pub(super) fn changed(m: &ArgMatches, name: &str) -> bool {
    m.value_source(name) == Some(ValueSource::CommandLine)
}

/// The positional arguments (cobra's `args`).
pub(super) fn args(m: &ArgMatches) -> Vec<String> {
    m.try_get_many::<String>(ARGS)
        .ok()
        .flatten()
        .map(|v| v.cloned().collect())
        .unwrap_or_default()
}

/// strconv.ParseBool.
pub(super) fn parse_bool(s: &str) -> Option<bool> {
    match s {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

/// strconv.ParseInt(s, 0, 64): the error is Go's reason ("invalid syntax"
/// or "value out of range").
pub(super) fn parse_int(s: &str) -> Result<i64, &'static str> {
    const SYNTAX: &str = "invalid syntax";
    let (neg, body) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    if body.is_empty() {
        return Err(SYNTAX);
    }
    let lower = body.to_ascii_lowercase();
    let (radix, digits, prefixed) = if let Some(d) = lower.strip_prefix("0x") {
        (16, d.to_string(), true)
    } else if let Some(d) = lower.strip_prefix("0o") {
        (8, d.to_string(), true)
    } else if let Some(d) = lower.strip_prefix("0b") {
        (2, d.to_string(), true)
    } else if lower.len() > 1 && lower.starts_with('0') {
        (8, lower[1..].to_string(), true)
    } else {
        (10, lower.clone(), false)
    };
    // Underscores only between digits, and only with a base prefix.
    let digits = if prefixed {
        if digits.starts_with('_') && radix != 8 || digits.ends_with('_') || digits.contains("__") {
            return Err(SYNTAX);
        }
        digits.replace('_', "")
    } else {
        digits
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return Err(SYNTAX);
    }
    let mag = u128::from_str_radix(&digits, radix).map_err(|_| "value out of range")?;
    let v = if neg { -(mag as i128) } else { mag as i128 };
    i64::try_from(v).map_err(|_| "value out of range")
}

// ---- parsing ----

/// What the command line asks for.
pub(super) enum Invocation {
    /// Print this on standard output (help, version).
    Print(String),
    /// Print this on standard error: `aba help <unknown>`.
    PrintErr(String),
    /// `aba` itself, or a subcommand: the root's matches.
    Run(ArgMatches),
}

/// Splits argv (without the program name) the way cobra does. root_help
/// renders `aba --help` (Go's custom root help func).
pub(super) fn parse(
    root: &Command,
    argv: &[String],
    root_help: &dyn Fn(&Command) -> String,
) -> anyhow::Result<Invocation> {
    // cobra's ExecuteC: Find picks the command, then its execute parses the
    // rest with that command's flags only.
    let (path, rest) = find(root, argv)?;
    let leaf = *path.last().unwrap();
    let scan = parse_flags(&path, &rest)?;
    let help_of = |p: &[&Command]| {
        if p.len() == 1 {
            root_help(root)
        } else {
            help(p)
        }
    };
    if scan.boolean("help") {
        return Ok(Invocation::Print(help_of(&path)));
    }
    if path.len() == 1 && scan.boolean("version") {
        return Ok(Invocation::Print(format!(
            "A Better Antivirus {}\n",
            super::version()
        )));
    }
    let rule = rule_for(&path);
    if rule == Rule::NotRunnable {
        return Ok(Invocation::Print(help(&path)));
    }

    // `aba help [command]`: Find on the words, as cobra's help command does.
    if path.len() == 2 && leaf.get_name() == "help" {
        let topic = &scan.args;
        return Ok(match find(root, topic) {
            Ok((p, _)) => Invocation::Print(help_of(&p)),
            Err(_) => Invocation::PrintErr(format!(
                "Unknown help topic {}\n{}",
                go_quote_list(topic),
                usage_string(&[root])
            )),
        });
    }

    if path.len() > 1 {
        let a = &scan.args;
        let n = a.len();
        let bad = match rule {
            Rule::NoArgs if n > 0 => Some(format!(
                "unknown command {} for {}",
                go_quote(&a[0]),
                go_quote(&command_path(&path))
            )),
            Rule::Exact(k) if n != k => Some(format!("accepts {k} arg(s), received {n}")),
            Rule::Max(k) if n > k => Some(format!("accepts at most {k} arg(s), received {n}")),
            Rule::Min(k) if n < k => {
                Some(format!("requires at least {k} arg(s), only received {n}"))
            }
            _ => None,
        };
        if let Some(b) = bad {
            anyhow::bail!(b);
        }
    }

    // clap only builds the matches the commands read.
    let mut full = vec![root.get_name().to_string()];
    full.extend(argv.iter().cloned());
    let m = match root.clone().try_get_matches_from(&full) {
        Ok(m) => m,
        Err(e) => return Err(anyhow::anyhow!(clap_error(root, &e, argv))),
    };
    let mut clap_path = vec![root.get_name()];
    let mut cur = &m;
    while let Some((name, sub)) = cur.subcommand() {
        clap_path.push(name);
        cur = sub;
    }
    if clap_path != path.iter().map(|c| c.get_name()).collect::<Vec<_>>() {
        // shortcut: only reachable with `-h <cmd> ... --help=false` (cobra
        // then runs the parent with the words as args); shown as help instead
        // of running anything. Upgrade if someone ever relies on it.
        return Ok(Invocation::Print(help_of(&path)));
    }
    Ok(Invocation::Run(m))
}

/// The flags pflag knows for the last command of path: its own and the
/// persistent (clap global) ones of its parents. At Find time cobra hasn't
/// added help and version yet (InitDefaultHelpFlag/VersionFlag run in
/// execute), so `at_find` leaves them out.
fn flag_set<'a>(path: &[&'a Command], at_find: bool) -> Vec<&'a Arg> {
    let leaf = *path.last().unwrap();
    let mut out: Vec<&Arg> = leaf
        .get_arguments()
        .filter(|a| !a.is_positional())
        .collect();
    for p in &path[..path.len() - 1] {
        out.extend(p.get_arguments().filter(|a| a.is_global_set()));
    }
    if at_find {
        out.retain(|a| !matches!(a.get_id().as_str(), "help" | "version"));
    }
    out
}

fn by_long<'a>(flags: &[&'a Arg], name: &str) -> Option<&'a Arg> {
    flags.iter().copied().find(|a| a.get_long() == Some(name))
}

/// pflag looks shorthands up by their first byte.
fn by_short<'a>(flags: &[&'a Arg], c: u8) -> Option<&'a Arg> {
    flags
        .iter()
        .copied()
        .find(|a| a.get_short().is_some_and(|s| s.is_ascii() && s as u8 == c))
}

/// cobra's hasNoOptDefVal/shortHasNoOptDefVal: a flag that takes no value
/// (here, the bools). False for a flag that doesn't exist.
fn no_opt(a: Option<&Arg>) -> bool {
    a.is_some_and(|a| flag_type(a) == "bool")
}

/// A `--name` or `-x` token whose next word cobra's Find takes as its value.
fn takes_next(s: &str, flags: &[&Arg]) -> bool {
    if s.contains('=') {
        return false;
    }
    if let Some(name) = s.strip_prefix("--") {
        return !no_opt(by_long(flags, name));
    }
    s.starts_with('-') && s.len() == 2 && !no_opt(by_short(flags, s.as_bytes()[1]))
}

/// cobra's stripFlags: the words of args that aren't flags or flag values.
fn strip_flags(args: &[String], flags: &[&Arg]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let s = &args[i];
        i += 1;
        if s == "--" {
            break;
        }
        if takes_next(s, flags) {
            if args.len() - i <= 1 {
                break;
            }
            i += 1;
            continue;
        }
        if !s.is_empty() && !s.starts_with('-') {
            out.push(s.clone());
        }
    }
    out
}

/// cobra's argsMinusFirstX: args without the first word x.
fn args_minus_first_x(args: &[String], x: &str, flags: &[&Arg]) -> Vec<String> {
    let mut pos = 0;
    while pos < args.len() {
        let s = &args[pos];
        if s == "--" {
            break;
        }
        if takes_next(s, flags) {
            pos += 2;
            continue;
        }
        if !s.starts_with('-') && s == x {
            let mut out = args.to_vec();
            out.remove(pos);
            return out;
        }
        pos += 1;
    }
    args.to_vec()
}

/// cobra's Command.Find: the command args name, and the args left for it.
/// Its error is legacyArgs': a word at the root that isn't a command.
fn find<'a>(root: &'a Command, args: &[String]) -> anyhow::Result<(Vec<&'a Command>, Vec<String>)> {
    let mut path = vec![root];
    let mut a = args.to_vec();
    loop {
        let c = *path.last().unwrap();
        let flags = flag_set(&path, true);
        let words = strip_flags(&a, &flags);
        let Some(next) = words.first() else { break };
        let Some(sub) = c.find_subcommand(next) else {
            break;
        };
        a = args_minus_first_x(&a, next, &flags);
        path.push(sub);
    }
    // legacyArgs: only commands without Args (the root here), and only at
    // the root does a stray word fail.
    if path.len() == 1 && root.has_subcommands() {
        let words = strip_flags(&a, &flag_set(&path, true));
        if let Some(w) = words.first() {
            anyhow::bail!(unknown_command(root, w));
        }
    }
    Ok((path, a))
}

/// What pflag parsed: the last value of each flag given, and the args.
struct Scan {
    vals: Vec<(String, String)>,
    args: Vec<String>,
}

impl Scan {
    fn boolean(&self, id: &str) -> bool {
        self.vals
            .iter()
            .rev()
            .find(|(k, _)| k == id)
            .and_then(|(_, v)| parse_bool(v))
            .unwrap_or(false)
    }
}

/// pflag's FlagSet.Parse of args with the flags of the last command of path,
/// errors and all (the first one wins, in command line order).
fn parse_flags(path: &[&Command], args: &[String]) -> anyhow::Result<Scan> {
    let flags = flag_set(path, false);
    let mut sc = Scan {
        vals: Vec::new(),
        args: Vec::new(),
    };
    let set = |sc: &mut Scan, a: &Arg, v: &str| -> anyhow::Result<()> {
        let err = match flag_type(a) {
            "bool" if parse_bool(v).is_none() => Some(format!(
                "strconv.ParseBool: parsing {}: invalid syntax",
                go_quote(v)
            )),
            "int" => parse_int(v)
                .err()
                .map(|why| format!("strconv.ParseInt: parsing {}: {why}", go_quote(v))),
            _ => None,
        };
        if let Some(err) = err {
            let long = a.get_long().unwrap_or_default();
            let shown = match a.get_short() {
                Some(s) => format!("-{s}, --{long}"),
                None => format!("--{long}"),
            };
            anyhow::bail!(
                "invalid argument {} for {} flag: {err}",
                go_quote(v),
                go_quote(&shown)
            );
        }
        sc.vals.push((a.get_id().to_string(), v.to_string()));
        Ok(())
    };
    let mut i = 0;
    while i < args.len() {
        let s = &args[i];
        i += 1;
        if s.len() < 2 || !s.starts_with('-') {
            sc.args.push(s.clone());
            continue;
        }
        if s == "--" {
            sc.args.extend(args[i..].iter().cloned());
            break;
        }
        if let Some(name) = s.strip_prefix("--") {
            if name.starts_with(['-', '=']) {
                anyhow::bail!("bad flag syntax: {s}");
            }
            let (name, val) = match name.split_once('=') {
                Some((n, v)) => (n, Some(v)),
                None => (name, None),
            };
            let Some(a) = by_long(&flags, name) else {
                anyhow::bail!("unknown flag: --{name}");
            };
            let v = match val {
                Some(v) => v.to_string(),
                None if flag_type(a) == "bool" => "true".into(),
                None if i < args.len() => {
                    i += 1;
                    args[i - 1].clone()
                }
                None => anyhow::bail!("flag needs an argument: --{name}"),
            };
            set(&mut sc, a, &v)?;
            continue;
        }
        // A cluster of shorthands: `-yv`, `-ofile`, `-o=file`, `-o file`.
        // The value of `-o file` is the word after the whole cluster.
        let next = args.get(i).cloned();
        let mut took_next = false;
        let mut sh = &s.as_bytes()[1..];
        while let Some(&c) = sh.first() {
            let shown = String::from_utf8_lossy(sh).into_owned();
            let Some(a) = by_short(&flags, c) else {
                anyhow::bail!(
                    "unknown shorthand flag: {} in -{shown}",
                    go_quote_rune(char::from(c))
                );
            };
            let v = if sh.len() > 2 && sh[1] == b'=' {
                let v = String::from_utf8_lossy(&sh[2..]).into_owned();
                sh = &[];
                v
            } else if flag_type(a) == "bool" {
                sh = &sh[1..];
                "true".into()
            } else if sh.len() > 1 {
                let v = String::from_utf8_lossy(&sh[1..]).into_owned();
                sh = &[];
                v
            } else if let Some(n) = &next {
                took_next = true;
                sh = &[];
                n.clone()
            } else {
                anyhow::bail!(
                    "flag needs an argument: {} in -{shown}",
                    go_quote_rune(char::from(c))
                );
            };
            set(&mut sc, a, &v)?;
        }
        if took_next {
            i += 1;
        }
    }
    Ok(sc)
}

/// The cobra Args rule of the last command of path: the foreign table's,
/// else the one kept on the catch-all.
fn rule_for(path: &[&Command]) -> Rule {
    let p = path[1..]
        .iter()
        .map(|c| c.get_name())
        .collect::<Vec<_>>()
        .join(" ");
    match super::FOREIGN.iter().find(|(fp, ..)| *fp == p) {
        Some((_, _, r)) => *r,
        None => rule_of(path.last().unwrap()),
    }
}

/// Makes a command built with plain clap (the tools and views files) behave
/// like the others: cobra's help flag instead of clap's, its positionals
/// checked by cobra's rule (see `super::FOREIGN`) instead of by clap, and
/// cobra's `Use` for the help screens. path: its parent's path below the
/// root ("" for a top-level command).
pub(super) fn adopt(mut c: Command, path: &str) -> Command {
    c = c
        .disable_help_flag(true)
        .disable_version_flag(true)
        .disable_help_subcommand(true);
    let p = if path.is_empty() {
        c.get_name().to_string()
    } else {
        format!("{path} {}", c.get_name())
    };
    if c.has_subcommands() {
        c = c.args_conflicts_with_subcommands(true);
        let subs: Vec<String> = c
            .get_subcommands()
            .map(|s| s.get_name().to_string())
            .collect();
        for s in subs {
            c = c.mut_subcommand(s, |sc| adopt(sc, &p));
        }
    }
    if c.get_arguments().any(|a| a.get_id() == ARGS) {
        return c; // built with `cmd`
    }
    // pflag's own shapes: bools take `=false`, values may start with '-',
    // and a flag given twice keeps the last value.
    c = c.args_override_self(true);
    let flags: Vec<(String, bool)> = c
        .get_arguments()
        .filter(|a| !a.is_positional())
        .map(|a| {
            let id = a.get_id().to_string();
            (id, matches!(a.get_action(), ArgAction::SetTrue))
        })
        .collect();
    for (id, is_bool) in flags {
        c = c.mut_arg(id, |a| {
            if is_bool {
                bool_shape(a, false)
            } else {
                a.allow_hyphen_values(true)
            }
        });
    }
    let ids: Vec<String> = c
        .get_positionals()
        .map(|a| a.get_id().to_string())
        .collect();
    let list = c
        .get_positionals()
        .any(|a| a.get_num_args().is_some_and(|n| n.max_values() > 1));
    for id in ids {
        c = c.mut_arg(id, |a| a.required(false));
    }
    if !list {
        // Extra words land here, so cobra can count them.
        c = c.arg(
            Arg::new(ARGS)
                .num_args(0..)
                .action(ArgAction::Append)
                .hide(true),
        );
    }
    if let Some((_, u, _)) = super::FOREIGN.iter().find(|(fp, ..)| *fp == p) {
        c = c.override_usage(u.to_string());
    }
    c
}

fn rule_of(c: &Command) -> Rule {
    c.get_arguments()
        .find(|a| a.get_id() == ARGS)
        .and_then(|a| a.get_help().map(|h| Rule::parse(&h.to_string())))
        .unwrap_or(Rule::Any)
}

/// The pflag type of a flag (its value name; else guessed from the action).
fn flag_type(a: &Arg) -> &'static str {
    let vn = a
        .get_value_names()
        .and_then(|v| v.first())
        .map(|s| s.to_string());
    match vn.as_deref() {
        Some("bool") => "bool",
        Some("string") => "string",
        Some("int") => "int",
        Some("strings") => "strings",
        Some("stringArray") => "stringArray",
        _ => match a.get_action() {
            ArgAction::SetTrue | ArgAction::SetFalse => "bool",
            ArgAction::Append => "strings",
            ArgAction::Count => "count",
            _ => "string",
        },
    }
}

/// clap's parse error in cobra/pflag's words.
fn clap_error(root: &Command, e: &clap::Error, argv: &[String]) -> String {
    let ctx = |k: ContextKind| match e.get(k) {
        Some(ContextValue::String(s)) => s.clone(),
        Some(ContextValue::Strings(v)) => v.first().cloned().unwrap_or_default(),
        _ => String::new(),
    };
    match e.kind() {
        ErrorKind::InvalidSubcommand => unknown_command(root, &ctx(ContextKind::InvalidSubcommand)),
        ErrorKind::UnknownArgument => {
            let a = ctx(ContextKind::InvalidArg);
            if let Some(long) = a.strip_prefix("--") {
                format!("unknown flag: --{}", long.split('=').next().unwrap_or(long))
            } else if let Some(short) = a.strip_prefix('-') {
                let c = short.chars().next().unwrap_or('-');
                // pflag names the whole cluster the letter came in.
                let tok = argv
                    .iter()
                    .find(|t| !t.starts_with("--") && t.starts_with('-') && t[1..].contains(c))
                    .cloned()
                    .unwrap_or(a.clone());
                format!("unknown shorthand flag: '{c}' in {tok}")
            } else {
                unknown_command(root, &a)
            }
        }
        ErrorKind::InvalidValue | ErrorKind::NoEquals | ErrorKind::WrongNumberOfValues => {
            let a = ctx(ContextKind::InvalidArg);
            match a.split_once("--") {
                Some((_, rest)) => {
                    let name: String = rest
                        .chars()
                        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
                        .collect();
                    format!("flag needs an argument: --{name}")
                }
                None => {
                    let c = a.trim_start_matches('-').chars().next().unwrap_or('-');
                    format!("flag needs an argument: '{c}' in -{c}")
                }
            }
        }
        _ => {
            let s = e.to_string();
            let first = s.lines().next().unwrap_or("").to_string();
            first.strip_prefix("error: ").unwrap_or(&first).to_string()
        }
    }
}

/// `unknown command "x" for "aba"`, with cobra's suggestions.
fn unknown_command(root: &Command, typed: &str) -> String {
    let mut s = format!(
        "unknown command {} for {}",
        go_quote(typed),
        go_quote(root.get_name())
    );
    let sugg: Vec<&str> = root
        .get_subcommands()
        .filter(|c| available(c))
        .filter(|c| {
            levenshtein(&typed.to_lowercase(), &c.get_name().to_lowercase()) <= 2
                || c.get_name()
                    .to_lowercase()
                    .starts_with(&typed.to_lowercase())
        })
        .map(|c| c.get_name())
        .collect();
    if !sugg.is_empty() {
        s += "\n\nDid you mean this?\n";
        for x in sugg {
            s += &format!("\t{x}\n");
        }
    }
    s
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    for i in 1..=a.len() {
        let mut cur = vec![i; b.len() + 1];
        for j in 1..=b.len() {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            cur[j] = (prev[j] + 1).min(cur[j - 1] + 1).min(prev[j - 1] + cost);
        }
        prev = cur;
    }
    prev[b.len()]
}

// ---- help (cobra's default help and usage templates) ----

/// cobra's IsAvailableCommand.
fn available(c: &Command) -> bool {
    if c.is_hide_set() || c.get_name() == "help" {
        return false;
    }
    rule_of(c) != Rule::NotRunnable || c.get_subcommands().any(available)
}

fn command_path(path: &[&Command]) -> String {
    path.iter()
        .map(|c| c.get_name())
        .collect::<Vec<_>>()
        .join(" ")
}

fn use_of(c: &Command) -> String {
    c.get_overridden_usage()
        .map(|u| u.to_string())
        .unwrap_or_else(|| c.get_name().to_string())
}

fn short_of(c: &Command) -> String {
    c.get_about().map(|s| s.to_string()).unwrap_or_default()
}

/// The help for the last command of path (`aba <path> --help`).
pub(super) fn help(path: &[&Command]) -> String {
    let c = path.last().unwrap();
    let mut out = String::new();
    let head = c
        .get_long_about()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| short_of(c));
    if !head.is_empty() {
        out += head.trim_end();
        out += "\n\n";
    }
    // Runnable or has subcommands; every command here is one or the other.
    out += &usage_string(path);
    out
}

/// cobra's UsageString for the last command of path.
pub(super) fn usage_string(path: &[&Command]) -> String {
    let c = *path.last().unwrap();
    let is_root = path.len() == 1;
    let cpath = command_path(path);
    let runnable = is_root || rule_of(c) != Rule::NotRunnable;
    let subs: Vec<&Command> = c.get_subcommands().collect();
    let has_avail = subs.iter().any(|s| available(s));
    let mut b = String::from("Usage:");
    if runnable {
        let line = if is_root {
            use_of(c)
        } else {
            format!("{} {}", command_path(&path[..path.len() - 1]), use_of(c))
        };
        b += &format!("\n  {line} [flags]");
    }
    if has_avail {
        b += &format!("\n  {cpath} [command]");
    }
    if let Some(ex) = c.get_after_help() {
        b += &format!("\n\nExamples:\n{ex}");
    }
    if has_avail {
        // cobra pads to the longest name of every child, hidden ones too
        // (help and completion included at the root), at least 11.
        let mut pad = subs.iter().map(|s| s.get_name().len()).max().unwrap_or(0);
        if is_root {
            pad = pad.max("completion".len());
        }
        let pad = pad.max(11);
        let row = |s: &Command| format!("\n  {:<pad$} {}", s.get_name(), short_of(s));
        let shown = |s: &&&Command| available(s) || s.get_name() == "help";
        if is_root {
            for (id, title) in super::GROUPS {
                b += &format!("\n\n{title}");
                for s in subs.iter().filter(shown) {
                    if super::group_of(s.get_name()) == Some(id) {
                        b += &row(s);
                    }
                }
            }
            let extra: Vec<_> = subs
                .iter()
                .filter(shown)
                .filter(|s| super::group_of(s.get_name()).is_none())
                .collect();
            if !extra.is_empty() {
                b += "\n\nAdditional Commands:";
                for s in extra {
                    b += &row(s);
                }
            }
        } else {
            b += "\n\nAvailable Commands:";
            for s in subs.iter().filter(shown) {
                b += &row(s);
            }
        }
    }
    let flags = flag_usages(c, is_root);
    if !flags.is_empty() {
        b += "\n\nFlags:\n";
        b += flags.trim_end();
    }
    if has_avail {
        b += &format!("\n\nUse \"{cpath} [command] --help\" for more information about a command.");
    }
    b + "\n"
}

/// One flag as pflag lists it.
struct FlagRow {
    name: String,
    short: Option<char>,
    ty: &'static str,
    usage: String,
    def: String,
}

/// pflag's FlagUsages for a command's own flags, help (and version) included.
fn flag_usages(c: &Command, is_root: bool) -> String {
    let mut rows: Vec<FlagRow> = c
        .get_arguments()
        .filter(|a| !a.is_positional() && !a.is_hide_set() && a.get_long().is_some())
        .filter(|a| !matches!(a.get_id().as_str(), "help" | "version"))
        .map(|a| FlagRow {
            name: a.get_long().unwrap_or_default().to_string(),
            short: a.get_short(),
            ty: flag_type(a),
            usage: a.get_help().map(|h| h.to_string()).unwrap_or_default(),
            def: a
                .get_default_values()
                .iter()
                .map(|v| v.to_string_lossy().into_owned())
                .collect::<Vec<_>>()
                .join(","),
        })
        .collect();
    rows.push(FlagRow {
        name: "help".into(),
        short: Some('h'),
        ty: "bool",
        usage: format!("help for {}", c.get_name()),
        def: "false".into(),
    });
    if is_root {
        rows.push(FlagRow {
            name: "version".into(),
            short: Some('v'),
            ty: "bool",
            usage: format!("version for {}", c.get_name()),
            def: "false".into(),
        });
    }
    rows.sort_by(|a, b| a.name.cmp(&b.name));
    let mut lines = Vec::new();
    let mut maxlen = 0;
    for r in &rows {
        let mut line = match r.short {
            Some(s) => format!("  -{s}, --{}", r.name),
            None => format!("      --{}", r.name),
        };
        let (varname, usage) = unquote_usage(&r.usage, r.ty);
        if !varname.is_empty() {
            line += " ";
            line += &varname;
        }
        let sidx = line.len();
        maxlen = maxlen.max(sidx + 1);
        let zero = match r.ty {
            "bool" => r.def == "false" || r.def.is_empty(),
            "int" => r.def == "0" || r.def.is_empty(),
            _ => r.def.is_empty(),
        };
        let mut rest = usage;
        if !zero {
            if r.ty == "string" {
                rest += &format!(" (default {})", go_quote(&r.def));
            } else {
                rest += &format!(" (default {})", r.def);
            }
        }
        lines.push((line, sidx, rest));
    }
    let mut out = String::new();
    for (line, sidx, rest) in lines {
        let spacing = " ".repeat(maxlen - sidx);
        // Go: fmt.Fprintln(buf, line[:sidx], spacing, wrap(maxlen+2, 0, usage)).
        let rest = rest.replace('\n', &format!("\n{}", " ".repeat(maxlen + 2)));
        out += &format!("{line} {spacing} {rest}\n");
    }
    out
}

/// pflag's UnquoteUsage: a `back-quoted` word in the usage names the value.
fn unquote_usage(usage: &str, ty: &str) -> (String, String) {
    if let Some(i) = usage.find('`')
        && let Some(j) = usage[i + 1..].find('`')
    {
        let j = i + 1 + j;
        let name = usage[i + 1..j].to_string();
        return (
            name.clone(),
            format!("{}{}{}", &usage[..i], name, &usage[j + 1..]),
        );
    }
    let name = match ty {
        "bool" => "",
        "strings" => "strings",
        "stringArray" => "stringArray",
        t => t,
    };
    (name.to_string(), usage.to_string())
}

/// One flag as the tests see it: long name, shorthand, usage, default.
#[cfg(test)]
pub(super) type FlagInfo = (String, Option<char>, String, String);

/// Every command path ("aba bait show") with its own flags, for tests.
#[cfg(test)]
pub(super) fn table(root: &Command) -> std::collections::HashMap<String, Vec<FlagInfo>> {
    fn walk(c: &Command, prefix: &str, out: &mut std::collections::HashMap<String, Vec<FlagInfo>>) {
        let p = if prefix.is_empty() {
            c.get_name().to_string()
        } else {
            format!("{prefix} {}", c.get_name())
        };
        let flags = c
            .get_arguments()
            .filter(|a| !a.is_positional())
            .filter_map(|a| {
                Some((
                    a.get_long()?.to_string(),
                    a.get_short(),
                    a.get_help().map(|h| h.to_string()).unwrap_or_default(),
                    a.get_default_values()
                        .iter()
                        .map(|v| v.to_string_lossy().into_owned())
                        .collect::<Vec<_>>()
                        .join(","),
                ))
            })
            .collect();
        out.insert(p.clone(), flags);
        for s in c.get_subcommands() {
            walk(s, &p, out);
        }
    }
    let mut out = std::collections::HashMap::new();
    walk(root, "", &mut out);
    out
}

/// strconv.Atoi.
pub(super) fn parse_int_atoi(s: &str) -> Option<i64> {
    s.parse::<i64>().ok()
}

// ---- Go's quoting (strconv.Quote, %q) ----

/// unicode.IsPrint: letters, marks, numbers, punctuation, symbols and the
/// ASCII space.
fn is_print(c: char) -> bool {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    let re = RE.get_or_init(|| regex::Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S} ]$").unwrap());
    let mut b = [0u8; 4];
    re.is_match(c.encode_utf8(&mut b))
}

fn quote_with(s: impl Iterator<Item = char>, q: char) -> String {
    let mut out = String::from(q);
    for c in s {
        if c == q || c == '\\' {
            out.push('\\');
            out.push(c);
            continue;
        }
        if is_print(c) {
            out.push(c);
            continue;
        }
        let n = c as u32;
        match c {
            '\x07' => out += "\\a",
            '\x08' => out += "\\b",
            '\x0c' => out += "\\f",
            '\n' => out += "\\n",
            '\r' => out += "\\r",
            '\t' => out += "\\t",
            '\x0b' => out += "\\v",
            _ if n < 0x20 || n == 0x7f => out += &format!("\\x{n:02x}"),
            _ if n < 0x10000 => out += &format!("\\u{n:04x}"),
            _ => out += &format!("\\U{n:08x}"),
        }
    }
    out.push(q);
    out
}

/// Go's `%q` of a string (strconv.Quote). Text from the command line is
/// already UTF-8 here, so Go's `\xNN` for invalid bytes never comes up.
pub(super) fn go_quote(s: &str) -> String {
    quote_with(s.chars(), '"')
}

/// Go's `%q` of a rune (strconv.QuoteRune): `'x'`.
pub(super) fn go_quote_rune(c: char) -> String {
    quote_with(std::iter::once(c), '\'')
}

/// Go's `%#q` of a []string: `[`a` `b`]`, back-quoted when
/// strconv.CanBackquote allows it.
pub(super) fn go_quote_list(v: &[String]) -> String {
    let one = |s: &String| {
        let can = !s
            .chars()
            .any(|c| (c < ' ' && c != '\t') || c == '`' || c == '\u{7f}' || c == '\u{feff}');
        if can { format!("`{s}`") } else { go_quote(s) }
    };
    format!("[{}]", v.iter().map(one).collect::<Vec<_>>().join(" "))
}
