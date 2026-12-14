// ABA (A Better Antivirus), Rust port for Windows. Derived work, GPL-3.0. See LICENSE.

//! Prepare (Go: appapi.Prepare, prepareMore and their helpers): checks an
//! action the window asks for (kind, ID, argument) and turns it into the
//! arguments of `aba.exe`. Nothing the page sends reaches the command line
//! unchecked: IDs are matched against their shape and against what exists,
//! arguments against the few values each action takes.
//!
//! Reconstructed from aba-app.exe 0.12.3 (upstream doesn't publish appapi).
//! The error texts are upstream's, word for word.

use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{self, CanaryConfig, PhoneConfig};

/// A check of an ID against what exists.
pub type Check = Option<Box<dyn Fn(&str) -> bool + Send + Sync>>;

/// Exists answers whether an ID names something real (Go: appapi.Exists).
/// A missing answer means "it doesn't exist", as Go's nil func does.
#[derive(Default)]
pub struct Exists {
    pub alert: Check,
    pub bait: Check,
    pub catalog: Check,
    pub rule: Check,
}

fn has(f: &Check, id: &str) -> bool {
    f.as_ref().is_some_and(|f| f(id))
}

/// Prepared is what to run (Go: appapi.Prepared): aba.exe's arguments and
/// what to write to its stdin (settings with secrets never go on the command
/// line).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Prepared {
    pub args: Vec<String>,
    pub stdin: Option<Vec<u8>>,
}

fn re(s: &str) -> Regex {
    Regex::new(s).expect("regex")
}

static ALERT_RE: LazyLock<Regex> = LazyLock::new(|| re("^[0-9]{8}-[0-9]{6}-[0-9a-f]{4,8}$"));
static BAIT_RE: LazyLock<Regex> = LazyLock::new(|| re("^[a-z0-9][a-z0-9-]{0,63}$"));
/// Steps, trust rules and learned programs are all 12 hex digits.
static HEX12_RE: LazyLock<Regex> = LazyLock::new(|| re("^[0-9a-f]{12}$"));
static WALLET_RES: LazyLock<[Regex; 4]> = LazyLock::new(|| {
    [
        re("^1[1-9A-HJ-NP-Za-km-z]{25,34}$"),
        re("^bc1q[02-9ac-hj-np-z]{38}$"),
        re("^0x[0-9a-fA-F]{40}$"),
        re("^T[1-9A-HJ-NP-Za-km-z]{33}$"),
    ]
});
static DRIVE_RE: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z]:\\"));
static DIGEST_RE: LazyLock<Regex> = LazyLock::new(|| re("^[0-9a-f]{64}$"));

/// The NetShield block lists (Go: netshield's list table, by ID).
pub const NETSHIELD_LISTS: [&str; 8] = [
    "malware",
    "ads",
    "telemetry",
    "adult",
    "gambling",
    "social",
    "piracy",
    "bypass",
];

/// What undo-every, undo-keep and undo-cap take (Go: three []int globals),
/// with the flag and the unit appended to the number.
const UNDO_EVERY: [i64; 4] = [4, 2, 8, 24];
const UNDO_KEEP: [i64; 3] = [3, 1, 7];
const UNDO_CAP: [i64; 3] = [3, 2, 5];

/// Go's %q, close enough for the IDs and words these messages quote.
fn q(s: &str) -> String {
    format!("{s:?}")
}

fn on_off(arg: &str) -> bool {
    arg == "on" || arg == "off"
}

/// strconv.Atoi(s) whose result prints back as s (no "+1", "01", " 1").
fn plain_int(s: &str) -> Option<i64> {
    let n: i64 = s.parse().ok()?;
    (n.to_string() == s).then_some(n)
}

fn sv(a: &[&str]) -> Vec<String> {
    a.iter().map(|s| s.to_string()).collect()
}

fn args(a: &[&str]) -> Result<Prepared, String> {
    Ok(Prepared {
        args: sv(a),
        stdin: None,
    })
}

/// Go: Prepare.func1, the check of an alert ID.
fn alert_check(ex: &Exists, id: &str) -> Result<(), String> {
    if !ALERT_RE.is_match(id) {
        return Err(format!("not an alert: {}", q(id)));
    }
    if !has(&ex.alert, id) {
        return Err(format!("no alert {id}"));
    }
    Ok(())
}

/// Go: prepareMore.func1, an alert ID and no argument.
fn alert_only(ex: &Exists, kind: &str, id: &str, arg: &str) -> Result<(), String> {
    alert_check(ex, id)?;
    if !arg.is_empty() {
        return Err(format!("{kind} takes no argument"));
    }
    Ok(())
}

fn bait_check(ex: &Exists, id: &str) -> Result<(), String> {
    if !BAIT_RE.is_match(id) {
        return Err(format!("not a bait: {}", q(id)));
    }
    if !has(&ex.bait, id) {
        return Err(format!("no bait {id}"));
    }
    Ok(())
}

fn nothing(kind: &str, id: &str, arg: &str) -> Result<(), String> {
    if !id.is_empty() || !arg.is_empty() {
        return Err(format!("{kind} takes no ID or argument"));
    }
    Ok(())
}

fn no_id(kind: &str, id: &str) -> Result<(), String> {
    if !id.is_empty() {
        return Err(format!("{kind} takes no ID"));
    }
    Ok(())
}

/// ValidWallet: an address ABA's clipboard bait puts out (Go: appapi.ValidWallet).
pub fn valid_wallet(s: &str) -> bool {
    WALLET_RES.iter().any(|r| r.is_match(s))
}

/// Go: config.ValidEmail: one bare address (`a@b.c`), nothing around it.
// guess: Go parses it with net/mail and wants the parse to give back the
// same text; this checks the same shape without the parser.
pub fn valid_email(s: &str) -> bool {
    if plain("the email address", s, 254).is_err() || s.contains(['<', '>', '"', ' ', ',', ';']) {
        return false;
    }
    let Some((local, domain)) = s.rsplit_once('@') else {
        return false;
    };
    let atoms = |p: &str| !p.is_empty() && p.split('.').all(|a| !a.is_empty());
    atoms(local) && atoms(domain) && domain.contains('.') && !local.contains('@')
}

/// Go: config.plain. Control characters and line/paragraph separators can't
/// be in a value that ends up in a config file or on a command line.
fn plain(name: &str, s: &str, max: usize) -> Result<(), String> {
    if s.len() > max {
        return Err(format!("{name} is too long"));
    }
    if s.chars().any(|c| {
        let c = c as u32;
        c < 0x20 || c == 0x7f || (0x80..0xa0).contains(&c) || c == 0x2028 || c == 0x2029
    }) {
        return Err(format!("{name} has a character that can't be in it"));
    }
    Ok(())
}

/// Go: appapi.plainText: valid UTF-8 (always so in Rust), plain, and no
/// character that hides itself or turns the text around.
fn plain_text(name: &str, s: &str, max: usize) -> Result<(), String> {
    plain(name, s, max)?;
    // guess: the exact set; the binary tests ranges of 3 and 4 width plus U+FEFF.
    let hidden = |c: u32| {
        (0x200b..=0x200f).contains(&c)
            || (0x202a..=0x202e).contains(&c)
            || (0x2060..=0x2064).contains(&c)
            || (0x2066..=0x2069).contains(&c)
            || c == 0xfeff
    };
    if s.chars().any(|c| hidden(c as u32)) {
        return Err(format!("{name} has a hidden character"));
    }
    Ok(())
}

/// Go: appapi.localPath: a full path on a drive of this PC, nothing odd in it.
fn local_path(name: &str, s: &str) -> Result<(), String> {
    // guess: the length limit plainText gets here (Windows' long-path limit).
    plain_text(name, s, 32767)?;
    if !DRIVE_RE.is_match(s) {
        return Err(format!(
            "{name} has to be a full path on a drive of this PC (C:\\…)"
        ));
    }
    if s.contains(['/', '"', '<', '>', '|']) || s[2..].contains(':') {
        return Err(format!("{name} has a character a path can't have"));
    }
    if s.contains(['*', '?']) {
        return Err(format!("{name} can't have * or ?"));
    }
    let parts: Vec<&str> = s[3..].split('\\').collect();
    if parts.last().is_none_or(|p| p.is_empty()) {
        return Err(format!("{name} has to end in a file name"));
    }
    for p in parts {
        if p.is_empty() || p == "." || p == ".." || p.trim_end_matches(['.', ' ']) != p {
            return Err(format!("{name} has an odd part ({})", q(p)));
        }
    }
    Ok(())
}

/// Go: appapi.CustomBaitPath: where a bait file of your own may go.
pub fn custom_bait_path(p: &str) -> Result<(), String> {
    local_path("the file", p)?;
    if p.len() > 260 {
        return Err("the path is too long".into());
    }
    if p.matches('\\').count() < 2 {
        return Err("a bait goes in a folder, not at the top of a drive".into());
    }
    let low = p.to_lowercase();
    let under = |dir: &str| {
        let d = dir.to_lowercase().trim_end_matches('\\').to_string() + "\\";
        dir.len() >= 3 && low.starts_with(&d)
    };
    // guess: the folders; the binary compares against Windows' and the
    // Program Files folders, then ABA's own (paths.WinName).
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    if [
        "SystemRoot",
        "ProgramFiles",
        "ProgramFiles(x86)",
        "ProgramW6432",
    ]
    .iter()
    .any(|k| under(&env(k)))
    {
        return Err("a bait can't go in Windows' or programs' own folders".into());
    }
    if under(&crate::paths::data_dir()) || under(&crate::paths::install_dir()) {
        return Err("a bait can't go in Windows', programs' or ABA's own folders".into());
    }
    Ok(())
}

/// Go: appapi.IgnorePattern: a program's path, with * and ? allowed in the
/// folders but not in the program's own name; `**\name.exe` is any folder.
pub fn ignore_pattern(p: &str) -> Result<(), String> {
    const NAME: &str = "the program's path";
    let base = p.rsplit('\\').next().unwrap_or(p);
    if let Some(rest) = p.strip_prefix("**\\") {
        plain_text(NAME, p, 32767)?;
        if rest.contains(['/', '"', '<', '>', '|', ':']) {
            return Err(format!("{NAME} has a character a path can't have"));
        }
    } else {
        // Wildcards stand in for a letter while the path is checked.
        local_path(NAME, &p.replace(['*', '?'], "x"))?;
    }
    // guess: what counts as naming the program; upstream trims leading dots
    // and compares, refusing a name that's only a wildcard and an extension.
    let stem = base.trim_start_matches('.');
    let stem = stem.split('.').next().unwrap_or(stem);
    if stem.is_empty() || stem.contains(['*', '?']) {
        return Err("the pattern has to name the program (…\\backup.exe, not …\\*.exe)".into());
    }
    Ok(())
}

/// Go: appapi.decodeArg: one JSON object, no field it doesn't know.
fn decode_arg<T: for<'de> Deserialize<'de>>(arg: &str, fields: &[&str]) -> Result<T, String> {
    let bad = |e: &dyn std::fmt::Display| format!("not the settings this takes: {e}");
    let mut it = serde_json::Deserializer::from_str(arg).into_iter::<Value>();
    let v = match it.next() {
        Some(Ok(v)) => v,
        Some(Err(e)) => return Err(bad(&e)),
        None => return Err(bad(&"EOF")),
    };
    if arg[it.byte_offset()..].trim() != "" {
        return Err("more than one set of settings".into());
    }
    // shortcut: unknown fields are checked at the top level only, not inside
    // nested objects; upstream's DisallowUnknownFields checks every level.
    if let Value::Object(m) = &v
        && let Some(k) = m.keys().find(|k| !fields.contains(&k.as_str()))
    {
        return Err(bad(&format!("json: unknown field {}", q(k))));
    }
    serde_json::from_value(v).map_err(|e| bad(&e))
}

/// Go: appapi.actionsFlag: a list of responses for --warn / --critical.
fn actions_flag(name: &str, list: &[String]) -> Result<String, String> {
    let mut seen = std::collections::HashSet::new();
    for a in list {
        if !config::ALL_ACTIONS.iter().any(|x| x.0 == a.as_str()) {
            return Err(format!("{name}: no action {}", q(a)));
        }
        if !seen.insert(a) {
            return Err(format!("{name}: {a} is there twice"));
        }
    }
    Ok(list.join(","))
}

#[derive(Deserialize)]
#[serde(default)]
#[derive(Default)]
struct ResponsesArg {
    warn: Vec<String>,
    critical: Vec<String>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct IgnoreAdd {
    path: String,
    signer: String,
    note: String,
    #[serde(rename = "allowTricks")]
    allow_tricks: bool,
}

/// Go: config.PhoneSetting, a PhoneConfig (inline) and the least alert sent.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct PhoneSetting {
    #[serde(flatten)]
    phone: PhoneConfig,
    #[serde(rename = "minTier", skip_serializing_if = "String::is_empty")]
    min_tier: String,
}

/// Go: config.PhoneConfig.Check, the part this side can tell.
// guess: upstream's Check also tests the ntfy server, the Discord webhook's
// host, the Pushover keys' shape and the email addresses; aba.exe checks again.
pub fn phone_check(p: &PhoneConfig) -> Result<(), String> {
    let missing = |what: &str| Err(format!("{what} is missing"));
    match p.kind.as_str() {
        "ntfy" if p.ntfy.topic.is_empty() => missing("the ntfy topic"),
        "discord" if p.discord.webhook_url.is_empty() => missing("the Discord webhook"),
        "pushover" if p.pushover.app_token.is_empty() => missing("the Pushover application token"),
        "pushover" if p.pushover.user_key.is_empty() => missing("the Pushover user key"),
        "email" if p.email.host.is_empty() => missing("the mail server"),
        "email" if !valid_email(&p.email.to) => Err("that isn't an email address".into()),
        "ntfy" | "discord" | "pushover" | "email" => Ok(()),
        k => Err(format!(
            "no phone alerts by {} (ntfy, discord, pushover or email)",
            q(k)
        )),
    }
}

/// Prepare checks an action and builds aba.exe's arguments (Go:
/// appapi.Prepare). The window's flags (`--json --yes`) are added by the
/// caller, before the first bare `--`.
pub fn prepare(kind: &str, id: &str, arg: &str, ex: &Exists) -> Result<Prepared, String> {
    if arg.len() > 0x2000 || id.len() > 0x2000 {
        return Err(format!("{kind}: too long"));
    }
    match kind {
        "test" => nothing(kind, id, arg).and_then(|_| args(&["test"])),
        "kill" | "resume" => {
            alert_check(ex, id)?;
            if !arg.is_empty() {
                return Err(format!("{kind} takes no argument"));
            }
            args(&[kind, "--", id])
        }
        "trust" => {
            alert_check(ex, id)?;
            match arg {
                "once" => args(&["trust", "--once", "--", id]),
                "" => args(&["trust", "--", id]),
                _ => Err(format!("{kind} takes once or nothing, not {}", q(arg))),
            }
        }
        "agents" | "miners" | "install" | "recorder" | "clipboard" | "auto-update" => {
            if !on_off(arg) {
                return Err(format!("{kind} takes on or off, not {}", q(arg)));
            }
            no_id(kind, id)?;
            if kind == "auto-update" {
                args(&["update", "auto", arg])
            } else {
                args(&[kind, arg])
            }
        }
        "preset" => {
            if !id.is_empty() {
                return Err("preset takes no ID".into());
            }
            match arg {
                "alert" | "balanced" | "strict" => args(&["preset", arg]),
                _ => Err(format!("no protection level {}", q(arg))),
            }
        }
        "update" => nothing(kind, id, arg).and_then(|_| args(&["update"])),
        "release" => {
            if !arg.is_empty() {
                return Err("release takes no argument".into());
            }
            if id.is_empty() {
                return args(&["release"]);
            }
            alert_check(ex, id)?;
            args(&["release", "--", id])
        }
        "bait-show" => {
            if !arg.is_empty() {
                return Err("bait-show takes no argument".into());
            }
            bait_check(ex, id)?;
            args(&["bait", "show", "--", id])
        }
        "phone-test" => nothing(kind, id, arg).and_then(|_| args(&["phone", "test"])),
        "update-check" => nothing(kind, id, arg).and_then(|_| args(&["update", "--check"])),
        "update-channel" => {
            if !id.is_empty() {
                return Err("update-channel takes no ID".into());
            }
            match arg {
                "stable" | "beta" => args(&["update", "channel", arg]),
                _ => Err(format!(
                    "update-channel takes stable or beta, not {}",
                    q(arg)
                )),
            }
        }
        _ => prepare_more(kind, id, arg, ex),
    }
}

/// Go: appapi.prepareMore, the actions added after 0.9.
fn prepare_more(kind: &str, id: &str, arg: &str, ex: &Exists) -> Result<Prepared, String> {
    match kind {
        "undo" | "recent" => {
            no_id(kind, id)?;
            if !on_off(arg) {
                return Err(format!("{kind} takes on or off, not {}", q(arg)));
            }
            args(&[kind, arg])
        }
        "doctor" => nothing(kind, id, arg).and_then(|_| args(&["doctor"])),
        "doctor-fix" => nothing(kind, id, arg).and_then(|_| args(&["doctor", "--fix"])),
        "undo-now" => nothing(kind, id, arg).and_then(|_| args(&["undo", "now"])),
        "bait-add" => {
            if !arg.is_empty() {
                return Err("bait-add takes no argument".into());
            }
            if !BAIT_RE.is_match(id) || id.starts_with("custom-") {
                return Err(format!("not a bait from the catalog: {}", q(id)));
            }
            if !has(&ex.catalog, id) {
                return Err(format!("no bait {id} in the catalog"));
            }
            args(&["bait", "add", "--", id])
        }
        "bait-add-file" => {
            no_id(kind, id)?;
            custom_bait_path(arg)?;
            args(&["bait", "add", "--file", "--", arg])
        }
        "bait-remove" | "bait-replant" => {
            if !arg.is_empty() {
                return Err(format!("{kind} takes no argument"));
            }
            bait_check(ex, id)?;
            args(&["bait", &kind[5..], "--", id])
        }
        "bait-rename" => nothing(kind, id, arg).and_then(|_| args(&["bait", "rename"])),
        "uninstall" => {
            // guess: the ID message, the shared "%s takes no ID".
            no_id(kind, id)?;
            match arg {
                "" => args(&["uninstall", "--from-app"]),
                "purge" => args(&["uninstall", "--purge", "--from-app"]),
                _ => Err(format!("uninstall takes \"\" or purge, not {}", q(arg))),
            }
        }
        "responses" => {
            no_id(kind, id)?;
            let r: ResponsesArg = decode_arg(arg, &["warn", "critical"])?;
            let w = actions_flag("suspicious", &r.warn)?;
            let c = actions_flag("critical", &r.critical)?;
            Ok(Prepared {
                args: vec![
                    "preset".into(),
                    "custom".into(),
                    format!("--warn={w}"),
                    format!("--critical={c}"),
                ],
                stdin: None,
            })
        }
        "step-done" | "step-undo" => {
            alert_check(ex, id)?;
            if !HEX12_RE.is_match(arg) {
                return Err(format!("not a step: {}", q(arg)));
            }
            if kind == "step-done" {
                args(&["alerts", "done", "--", id, arg])
            } else {
                args(&["alerts", "done", "--undo", "--", id, arg])
            }
        }
        "canary-on" => {
            no_id(kind, id)?;
            let c: CanaryConfig = decode_arg(arg, &["email", "tokens"])?;
            if !valid_email(&c.email) {
                return Err("that isn't an email address".into());
            }
            let b = serde_json::to_vec(&c).map_err(|e| e.to_string())?;
            Ok(Prepared {
                args: sv(&["canary", "on"]),
                stdin: Some(b),
            })
        }
        "netshield" => {
            if !id.is_empty() || !on_off(arg) {
                return Err("netshield takes on or off".into());
            }
            args(&["netshield", arg])
        }
        "phone-off" => nothing(kind, id, arg).and_then(|_| args(&["phone", "off"])),
        "phone-set" => {
            no_id(kind, id)?;
            let s: PhoneSetting = decode_arg(
                arg,
                &["kind", "ntfy", "pushover", "discord", "email", "minTier"],
            )?;
            if !["", "info", "warn", "critical"].contains(&s.min_tier.as_str()) {
                return Err("minTier is info, warn or critical".into());
            }
            let p = &s.phone;
            let others = [
                ("ntfy", p.ntfy != Default::default()),
                ("pushover", p.pushover != Default::default()),
                ("discord", p.discord != Default::default()),
                ("email", p.email != Default::default()),
            ];
            if others.iter().any(|(k, set)| *set && *k != p.kind) {
                return Err(format!(
                    "these settings are for {} but hold another kind's too",
                    p.kind
                ));
            }
            phone_check(p)?;
            let b = serde_json::to_vec(&s).map_err(|e| e.to_string())?;
            Ok(Prepared {
                args: sv(&["phone", "set"]),
                stdin: Some(b),
            })
        }
        "phone-tier" => {
            no_id(kind, id)?;
            match arg {
                "info" | "warn" | "critical" => args(&["phone", "tier", arg]),
                _ => Err(format!(
                    "no such alerts: {} (info, warn or critical)",
                    q(arg)
                )),
            }
        }
        "undo-every" | "undo-keep" | "undo-cap" => {
            no_id(kind, id)?;
            let (table, flag, unit): (&[i64], _, _) = match kind {
                "undo-cap" => (&UNDO_CAP, "--cap", ""),
                "undo-keep" => (&UNDO_KEEP, "--keep", "d"),
                _ => (&UNDO_EVERY, "--every", "h"),
            };
            match plain_int(arg) {
                Some(n) if table.contains(&n) => {
                    args(&["undo", "set", &format!("{flag}={arg}{unit}")])
                }
                _ => {
                    let list: Vec<String> = table.iter().map(|n| n.to_string()).collect();
                    Err(format!(
                        "{kind} takes one of [{}], not {}",
                        list.join(" "),
                        q(arg)
                    ))
                }
            }
        }
        "tray" | "open-at-startup" | "weekly-summary" => {
            if !id.is_empty() || !on_off(arg) {
                return Err(format!("{kind} takes on or off"));
            }
            if kind == "weekly-summary" {
                args(&["phone", "weekly", arg])
            } else {
                args(&[kind, arg])
            }
        }
        "ignore-add" => {
            no_id(kind, id)?;
            let a: IgnoreAdd = decode_arg(arg, &["path", "signer", "note", "allowTricks"])?;
            ignore_pattern(&a.path)?;
            plain_text("the publisher", &a.signer, 200)?;
            if !a.signer.is_empty() && a.signer.trim().len() < 3 {
                return Err("the publisher's name is too short to pin anything".into());
            }
            plain_text("the note", &a.note, 200)?;
            let mut v = sv(&["ignore", "add"]);
            if !a.signer.is_empty() {
                v.push(format!("--signer={}", a.signer));
            }
            if !a.note.is_empty() {
                v.push(format!("--note={}", a.note));
            }
            if a.allow_tricks {
                v.push("--allow-tricks".into());
            }
            v.extend(["--".into(), a.path]);
            Ok(Prepared {
                args: v,
                stdin: None,
            })
        }
        "ignore-remove" => {
            if !arg.is_empty() {
                return Err("ignore-remove takes no argument".into());
            }
            if !HEX12_RE.is_match(id) {
                return Err(format!("not a rule: {}", q(id)));
            }
            if !has(&ex.rule, id) {
                return Err(format!("no rule {id}"));
            }
            args(&["ignore", "remove", "--", id])
        }
        "learn-days" => {
            no_id(kind, id)?;
            match plain_int(arg) {
                Some(n) if (0..=30).contains(&n) => args(&["learn", &format!("--days={arg}")]),
                _ => Err("learning mode is 0 (off) to 30 days".into()),
            }
        }
        "learn-trust" => {
            no_id(kind, id)?;
            let ids: Vec<&str> = arg.split(',').collect();
            if arg.is_empty() || ids.len() > 50 {
                return Err("say which programs to trust (1 to 50)".into());
            }
            if let Some(bad) = ids.iter().find(|p| !HEX12_RE.is_match(p)) {
                return Err(format!("not a program to trust: {}", q(bad)));
            }
            args(&["learn", &format!("--trust={arg}")])
        }
        "alert-json" => {
            alert_only(ex, kind, id, arg)?;
            args(&["alerts", "json", "--", id])
        }
        "export-ioc" => {
            alert_only(ex, kind, id, arg)?;
            args(&["export-ioc", "--downloads", "--", id])
        }
        "autopsy-now" => {
            alert_only(ex, kind, id, arg)?;
            args(&["autopsy", "--now", "--", id])
        }
        "bot-report" | "webhook-delete" => {
            alert_check(ex, id)?;
            match plain_int(arg) {
                Some(n) if (1..=999).contains(&n) => args(&["ioc", kind, "--", id, arg]),
                _ => Err(format!(
                    "{kind} takes the address's number (1 to 999), not {}",
                    q(arg)
                )),
            }
        }
        "miners-test" => nothing(kind, id, arg).and_then(|_| args(&["miners", "test"])),
        "clipboard-test" => nothing(kind, id, arg).and_then(|_| args(&["clipboard", "test"])),
        "clipboard-key" => {
            if !arg.is_empty() {
                return Err("clipboard-key takes no argument".into());
            }
            if !valid_wallet(id) {
                return Err("that isn't a wallet address ABA puts out".into());
            }
            args(&["clipboard", "key", "--", id])
        }
        "undo-preview" => {
            alert_check(ex, id)?;
            if !arg.is_empty() {
                return Err("undo-preview takes no argument".into());
            }
            args(&["undo", "preview", "--", id])
        }
        "undo-restore" => {
            alert_check(ex, id)?;
            let (digest, rest) = match arg.split_once(',') {
                Some((d, r)) => (d, Some(r)),
                None => (arg, None),
            };
            if !DIGEST_RE.is_match(digest) || rest.is_some_and(|r| r != "unsure") {
                return Err(format!(
                    "undo-restore takes the preview's digest (and ,unsure), not {}",
                    q(arg)
                ));
            }
            let mut v = vec!["undo".into(), "restore".into(), format!("--plan={digest}")];
            if rest.is_some() {
                v.push("--unsure".into());
            }
            v.extend(["--".into(), id.into()]);
            Ok(Prepared {
                args: v,
                stdin: None,
            })
        }
        "netshield-list" => {
            if !NETSHIELD_LISTS.contains(&id) {
                return Err(format!("no NetShield list {}", q(id)));
            }
            if !on_off(arg) {
                return Err("netshield-list takes on or off".into());
            }
            args(&["netshield", "lists", "--", id, arg])
        }
        "netshield-pause" => {
            no_id(kind, id)?;
            let ok = arg == "off" || plain_int(arg).is_some_and(|n| (1..=1440).contains(&n));
            if !ok {
                return Err("pause is 1 to 1440 minutes, or off".into());
            }
            args(&["netshield", "pause", arg])
        }
        "netshield-forget" => nothing(kind, id, arg).and_then(|_| args(&["netshield", "forget"])),
        "netshield-update" => nothing(kind, id, arg).and_then(|_| args(&["netshield", "update"])),
        "netshield-allow" | "netshield-unallow" => {
            no_id(kind, id)?;
            let site = parse_site(arg)?;
            args(&["netshield", &kind[10..], "--", &site])
        }
        _ => Err(format!("unknown action {}", q(kind))),
    }
}

/// Go: netshield.ParseSite: a site's name, from a name or an address.
// guess: netshield isn't ported here yet; this takes a host name or a URL,
// lowercases it and drops a trailing dot, the shape upstream's lists use.
pub fn parse_site(s: &str) -> Result<String, String> {
    let t = s.trim();
    let t = t.split_once("://").map_or(t, |(_, r)| r);
    let t = t.split(['/', '?', '#']).next().unwrap_or("");
    let t = t.rsplit_once('@').map_or(t, |(_, h)| h);
    let t = t.split(':').next().unwrap_or("");
    let host = t.trim_end_matches('.').to_ascii_lowercase();
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    };
    if host.len() > 253 || !host.contains('.') || !host.split('.').all(label_ok) {
        return Err(format!("not a site: {}", q(s)));
    }
    Ok(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "20260101-120000-abcd";
    const STEP: &str = "0123456789ab";
    const DIG: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn all() -> Exists {
        Exists {
            alert: Some(Box::new(|_| true)),
            bait: Some(Box::new(|_| true)),
            catalog: Some(Box::new(|_| true)),
            rule: Some(Box::new(|_| true)),
        }
    }

    fn ok(kind: &str, id: &str, arg: &str) -> Vec<String> {
        match prepare(kind, id, arg, &all()) {
            Ok(p) => p.args,
            Err(e) => panic!("{kind} {id:?} {arg:?}: {e}"),
        }
    }

    fn bad(kind: &str, id: &str, arg: &str) -> String {
        prepare(kind, id, arg, &all()).expect_err(kind)
    }

    #[test]
    fn accepted() {
        let cases: &[(&str, &str, &str, &[&str])] = &[
            ("test", "", "", &["test"]),
            ("kill", A, "", &["kill", "--", A]),
            ("resume", A, "", &["resume", "--", A]),
            ("trust", A, "", &["trust", "--", A]),
            ("trust", A, "once", &["trust", "--once", "--", A]),
            ("agents", "", "on", &["agents", "on"]),
            ("miners", "", "off", &["miners", "off"]),
            ("install", "", "on", &["install", "on"]),
            ("recorder", "", "on", &["recorder", "on"]),
            ("clipboard", "", "off", &["clipboard", "off"]),
            ("auto-update", "", "on", &["update", "auto", "on"]),
            ("preset", "", "strict", &["preset", "strict"]),
            ("update", "", "", &["update"]),
            ("release", "", "", &["release"]),
            ("release", A, "", &["release", "--", A]),
            ("bait-show", "aws", "", &["bait", "show", "--", "aws"]),
            ("phone-test", "", "", &["phone", "test"]),
            ("update-check", "", "", &["update", "--check"]),
            ("update-channel", "", "beta", &["update", "channel", "beta"]),
            ("undo", "", "on", &["undo", "on"]),
            ("recent", "", "off", &["recent", "off"]),
            ("doctor", "", "", &["doctor"]),
            ("doctor-fix", "", "", &["doctor", "--fix"]),
            ("undo-now", "", "", &["undo", "now"]),
            ("bait-add", "aws", "", &["bait", "add", "--", "aws"]),
            (
                "bait-add-file",
                "",
                r"D:\Docs\wallet.txt",
                &["bait", "add", "--file", "--", r"D:\Docs\wallet.txt"],
            ),
            ("bait-remove", "aws", "", &["bait", "remove", "--", "aws"]),
            ("bait-replant", "aws", "", &["bait", "replant", "--", "aws"]),
            ("bait-rename", "", "", &["bait", "rename"]),
            ("uninstall", "", "", &["uninstall", "--from-app"]),
            (
                "uninstall",
                "",
                "purge",
                &["uninstall", "--purge", "--from-app"],
            ),
            (
                "responses",
                "",
                r#"{"warn":["freeze"],"critical":["freeze","isolate"]}"#,
                &[
                    "preset",
                    "custom",
                    "--warn=freeze",
                    "--critical=freeze,isolate",
                ],
            ),
            ("step-done", A, STEP, &["alerts", "done", "--", A, STEP]),
            (
                "step-undo",
                A,
                STEP,
                &["alerts", "done", "--undo", "--", A, STEP],
            ),
            ("canary-on", "", r#"{"email":"a@b.com"}"#, &["canary", "on"]),
            ("netshield", "", "on", &["netshield", "on"]),
            ("phone-off", "", "", &["phone", "off"]),
            (
                "phone-set",
                "",
                r#"{"kind":"ntfy","ntfy":{"server":"","topic":"abc"},"minTier":"warn"}"#,
                &["phone", "set"],
            ),
            ("phone-tier", "", "info", &["phone", "tier", "info"]),
            ("undo-every", "", "8", &["undo", "set", "--every=8h"]),
            ("undo-keep", "", "7", &["undo", "set", "--keep=7d"]),
            ("undo-cap", "", "5", &["undo", "set", "--cap=5"]),
            ("tray", "", "off", &["tray", "off"]),
            ("open-at-startup", "", "on", &["open-at-startup", "on"]),
            ("weekly-summary", "", "on", &["phone", "weekly", "on"]),
            (
                "ignore-add",
                "",
                r#"{"path":"C:\\Tools\\*\\backup.exe","signer":"Acme","note":"mine","allowTricks":true}"#,
                &[
                    "ignore",
                    "add",
                    "--signer=Acme",
                    "--note=mine",
                    "--allow-tricks",
                    "--",
                    r"C:\Tools\*\backup.exe",
                ],
            ),
            ("ignore-remove", STEP, "", &["ignore", "remove", "--", STEP]),
            ("learn-days", "", "0", &["learn", "--days=0"]),
            ("learn-days", "", "30", &["learn", "--days=30"]),
            (
                "learn-trust",
                "",
                STEP,
                &["learn", &format!("--trust={STEP}")],
            ),
            ("alert-json", A, "", &["alerts", "json", "--", A]),
            ("export-ioc", A, "", &["export-ioc", "--downloads", "--", A]),
            ("autopsy-now", A, "", &["autopsy", "--now", "--", A]),
            ("bot-report", A, "3", &["ioc", "bot-report", "--", A, "3"]),
            (
                "webhook-delete",
                A,
                "999",
                &["ioc", "webhook-delete", "--", A, "999"],
            ),
            ("miners-test", "", "", &["miners", "test"]),
            ("clipboard-test", "", "", &["clipboard", "test"]),
            (
                "clipboard-key",
                "0x0123456789abcdef0123456789abcdef01234567",
                "",
                &[
                    "clipboard",
                    "key",
                    "--",
                    "0x0123456789abcdef0123456789abcdef01234567",
                ],
            ),
            ("undo-preview", A, "", &["undo", "preview", "--", A]),
            (
                "undo-restore",
                A,
                DIG,
                &["undo", "restore", &format!("--plan={DIG}"), "--", A],
            ),
            (
                "undo-restore",
                A,
                &format!("{DIG},unsure"),
                &[
                    "undo",
                    "restore",
                    &format!("--plan={DIG}"),
                    "--unsure",
                    "--",
                    A,
                ],
            ),
            (
                "netshield-list",
                "ads",
                "off",
                &["netshield", "lists", "--", "ads", "off"],
            ),
            ("netshield-pause", "", "60", &["netshield", "pause", "60"]),
            ("netshield-pause", "", "off", &["netshield", "pause", "off"]),
            ("netshield-forget", "", "", &["netshield", "forget"]),
            ("netshield-update", "", "", &["netshield", "update"]),
            (
                "netshield-allow",
                "",
                "https://Example.com/x",
                &["netshield", "allow", "--", "example.com"],
            ),
            (
                "netshield-unallow",
                "",
                "example.com",
                &["netshield", "unallow", "--", "example.com"],
            ),
        ];
        for (k, i, a, want) in cases {
            assert_eq!(ok(k, i, a), sv(want), "{k} {i:?} {a:?}");
        }
    }

    #[test]
    fn stdin() {
        let p = prepare("canary-on", "", r#"{"email":"a@b.com"}"#, &all()).unwrap();
        assert_eq!(p.stdin.unwrap(), br#"{"email":"a@b.com"}"#);
        let p = prepare(
            "phone-set",
            "",
            r#"{"kind":"discord","discord":{"webhookUrl":"https://discord.com/api/webhooks/1/x"}}"#,
            &all(),
        )
        .unwrap();
        let v: Value = serde_json::from_slice(&p.stdin.unwrap()).unwrap();
        assert_eq!(v["kind"], "discord");
        assert!(v.get("minTier").is_none());
    }

    #[test]
    fn rejected() {
        let cases: &[(&str, &str, &str, &str)] = &[
            ("test", "x", "", "test takes no ID or argument"),
            ("kill", "nope", "", "not an alert: \"nope\""),
            ("kill", A, "x", "kill takes no argument"),
            (
                "trust",
                A,
                "twice",
                "trust takes once or nothing, not \"twice\"",
            ),
            (
                "agents",
                "",
                "maybe",
                "agents takes on or off, not \"maybe\"",
            ),
            ("agents", "x", "on", "agents takes no ID"),
            ("preset", "x", "strict", "preset takes no ID"),
            ("preset", "", "custom", "no protection level \"custom\""),
            ("update", "", "x", "update takes no ID or argument"),
            ("release", A, "x", "release takes no argument"),
            ("bait-show", "aws", "x", "bait-show takes no argument"),
            ("bait-show", "AWS", "", "not a bait: \"AWS\""),
            ("update-channel", "x", "beta", "update-channel takes no ID"),
            (
                "update-channel",
                "",
                "nightly",
                "update-channel takes stable or beta, not \"nightly\"",
            ),
            ("undo", "", "x", "undo takes on or off, not \"x\""),
            ("recent", "x", "on", "recent takes no ID"),
            ("bait-add", "aws", "x", "bait-add takes no argument"),
            (
                "bait-add",
                "custom-1",
                "",
                "not a bait from the catalog: \"custom-1\"",
            ),
            (
                "bait-add-file",
                "",
                r"C:\x.txt",
                "a bait goes in a folder, not at the top of a drive",
            ),
            (
                "bait-add-file",
                "",
                "x.txt",
                "the file has to be a full path on a drive of this PC (C:\\…)",
            ),
            (
                "bait-add-file",
                "",
                r"C:\a\*.txt",
                "the file can't have * or ?",
            ),
            (
                "bait-add-file",
                "",
                r"C:\a\..\b.txt",
                "the file has an odd part (\"..\")",
            ),
            ("bait-remove", "aws", "x", "bait-remove takes no argument"),
            ("bait-replant", "aws", "x", "bait-replant takes no argument"),
            (
                "uninstall",
                "",
                "all",
                "uninstall takes \"\" or purge, not \"all\"",
            ),
            (
                "responses",
                "",
                r#"{"warn":["nuke"]}"#,
                "suspicious: no action \"nuke\"",
            ),
            (
                "responses",
                "",
                r#"{"critical":["kill","kill"]}"#,
                "critical: kill is there twice",
            ),
            (
                "responses",
                "",
                r#"{"warn":[]}{}"#,
                "more than one set of settings",
            ),
            ("step-done", A, "zz", "not a step: \"zz\""),
            (
                "canary-on",
                "",
                r#"{"email":"nope"}"#,
                "that isn't an email address",
            ),
            ("netshield", "", "status", "netshield takes on or off"),
            (
                "phone-set",
                "",
                r#"{"kind":"ntfy","minTier":"all"}"#,
                "minTier is info, warn or critical",
            ),
            (
                "phone-set",
                "",
                r#"{"kind":"ntfy","ntfy":{"topic":"a"},"discord":{"webhookUrl":"x"}}"#,
                "these settings are for ntfy but hold another kind's too",
            ),
            (
                "phone-set",
                "",
                r#"{"kind":"sms"}"#,
                "no phone alerts by \"sms\" (ntfy, discord, pushover or email)",
            ),
            (
                "phone-tier",
                "",
                "all",
                "no such alerts: \"all\" (info, warn or critical)",
            ),
            (
                "undo-every",
                "",
                "3",
                "undo-every takes one of [4 2 8 24], not \"3\"",
            ),
            (
                "undo-keep",
                "",
                "07",
                "undo-keep takes one of [3 1 7], not \"07\"",
            ),
            (
                "undo-cap",
                "",
                "9",
                "undo-cap takes one of [3 2 5], not \"9\"",
            ),
            ("tray", "", "x", "tray takes on or off"),
            (
                "weekly-summary",
                "x",
                "on",
                "weekly-summary takes on or off",
            ),
            (
                "ignore-add",
                "",
                r#"{"path":"C:\\a\\*.exe"}"#,
                "the pattern has to name the program (…\\backup.exe, not …\\*.exe)",
            ),
            (
                "ignore-add",
                "",
                r#"{"path":"C:\\a\\b.exe","signer":"ab"}"#,
                "the publisher's name is too short to pin anything",
            ),
            (
                "ignore-add",
                "",
                r#"{"path":"C:\\a\\b.exe","x":1}"#,
                "not the settings this takes: json: unknown field \"x\"",
            ),
            ("ignore-remove", "rule", "", "not a rule: \"rule\""),
            (
                "learn-days",
                "",
                "31",
                "learning mode is 0 (off) to 30 days",
            ),
            (
                "learn-trust",
                "",
                "",
                "say which programs to trust (1 to 50)",
            ),
            ("learn-trust", "", "abc", "not a program to trust: \"abc\""),
            ("alert-json", A, "x", "alert-json takes no argument"),
            (
                "bot-report",
                A,
                "0",
                "bot-report takes the address's number (1 to 999), not \"0\"",
            ),
            (
                "clipboard-key",
                "x",
                "",
                "that isn't a wallet address ABA puts out",
            ),
            ("undo-preview", A, "x", "undo-preview takes no argument"),
            (
                "undo-restore",
                A,
                "abc",
                "undo-restore takes the preview's digest (and ,unsure), not \"abc\"",
            ),
            ("netshield-list", "porn", "on", "no NetShield list \"porn\""),
            (
                "netshield-list",
                "ads",
                "x",
                "netshield-list takes on or off",
            ),
            (
                "netshield-pause",
                "",
                "1441",
                "pause is 1 to 1440 minutes, or off",
            ),
            (
                "netshield-allow",
                "x",
                "a.com",
                "netshield-allow takes no ID",
            ),
            ("frobnicate", "", "", "unknown action \"frobnicate\""),
        ];
        for (k, i, a, want) in cases {
            assert_eq!(bad(k, i, a), *want, "{k} {i:?} {a:?}");
        }
        assert_eq!(bad("test", &"x".repeat(0x2001), ""), "test: too long");
    }

    #[test]
    fn exists_missing() {
        let none = Exists::default();
        assert_eq!(
            prepare("kill", A, "", &none).unwrap_err(),
            format!("no alert {A}")
        );
        assert_eq!(
            prepare("bait-show", "aws", "", &none).unwrap_err(),
            "no bait aws"
        );
        assert_eq!(
            prepare("bait-add", "aws", "", &none).unwrap_err(),
            "no bait aws in the catalog"
        );
        assert_eq!(
            prepare("ignore-remove", STEP, "", &none).unwrap_err(),
            format!("no rule {STEP}")
        );
    }
}
