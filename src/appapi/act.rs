//! Actions (Go: appapi.Actor, Prepare, RunCLI): the window's buttons run
//! `aba.exe <command> --json --yes`, which prints one line of JSON, a Result
//! {ok, message, details}, and on the way lines of JSON events the window
//! shows as progress.
//!
//! Reconstructed from aba-app.exe 0.12.3 (upstream doesn't publish appapi).

#[path = "act_prepare.rs"]
pub mod prepare;

use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::sync::mpsc;
use std::time::{Duration, Instant};

use chrono::Local;
use serde::Deserialize;
use serde_json::{Value, json};

pub use prepare::{Exists, Prepared, prepare};

use super::types::{Event, Progress, Result as ActResult};
use crate::{alerts, baits, config};

/// Private is text the window shows in a window of its own and never keeps
/// (a bait's private key, canary tokens' links, the ntfy topic). Go keeps it
/// in a hidden field of Result; here it waits in [`take_private`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Private {
    pub title: String,
    pub text: String,
}

/// RefusedError is a remote side saying no, shown as is (Go: appapi.RefusedError).
#[derive(Debug)]
pub struct RefusedError(pub String);

impl std::fmt::Display for RefusedError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for RefusedError {}

pub struct Actor {
    pub aba: std::path::PathBuf,
}

#[derive(Default)]
struct Running {
    kind: String,
    running: bool,
    events: Vec<Event>,
}

// shortcut: the state is per process, not per Actor (the window has one
// Actor, built as a plain struct by the host); move it into Actor if a
// process ever needs two.
static RUN: Mutex<()> = Mutex::new(());
static STATE: Mutex<Running> = Mutex::new(Running {
    kind: String::new(),
    running: false,
    events: Vec::new(),
});
static PRIVATE: Mutex<Option<Private>> = Mutex::new(None);

/// take_private hands over (once) the private text of the last action, for
/// the host to show in a window of its own.
pub fn take_private() -> Option<Private> {
    PRIVATE.lock().ok()?.take()
}

/// What undo-restore answers until the restore is safe in this port.
pub const RESTORE_MISSING: &str = "Restore isn't available in this build yet.";

/// How long an action may take (Go: the timeouts in Actor.Act).
pub fn timeout(kind: &str) -> Duration {
    Duration::from_secs(match kind {
        "kill" => 240,
        "update" => 960,
        "test" | "miners-test" | "clipboard-test" => 90,
        "undo" | "undo-now" | "undo-preview" => 600,
        "uninstall" | "doctor-fix" | "autopsy-now" | "bait-rename" | "bait-replant" => 300,
        "undo-restore" => 7200,
        "netshield-update" => 660,
        _ => 120,
    })
}

fn fail(message: impl Into<String>) -> ActResult {
    ActResult {
        ok: false,
        message: message.into(),
        details: Value::Null,
    }
}

/// The checks against what exists, from disk (Go: the app fills Exists).
pub fn exists_on_disk() -> Exists {
    Exists {
        alert: Some(Box::new(|id| alerts::load(id).is_ok())),
        bait: Some(Box::new(|id| {
            config::load_config().is_ok_and(|c| c.baits.iter().any(|b| b.id == id))
        })),
        catalog: Some(Box::new(|id| baits::by_id(id).is_some())),
        // guess: trust rules' 12-hex IDs aren't ported yet (upstream derives
        // them from the rule); aba.exe refuses an ID it doesn't know.
        rule: Some(Box::new(|_| true)),
    }
}

/// with_window_flags puts `--json --yes` before the first bare `--`
/// (after it they'd be arguments), or at the end.
pub fn with_window_flags(mut args: Vec<String>) -> Vec<String> {
    let at = args.iter().position(|a| a == "--").unwrap_or(args.len());
    args.splice(at..at, ["--json".to_string(), "--yes".to_string()]);
    args
}

impl Actor {
    /// Act runs one action and answers with its Result (Go: Actor.Act).
    pub fn act(&self, kind: &str, id: &str, arg: &str) -> ActResult {
        let (res, private) = self.act_private(kind, id, arg);
        if let Ok(mut p) = PRIVATE.lock() {
            *p = private;
        }
        res
    }

    /// act_private is Act with the private text it may carry.
    pub fn act_private(&self, kind: &str, id: &str, arg: &str) -> (ActResult, Option<Private>) {
        if kind == "phone-reveal" {
            return reveal(id, arg, config::load_secrets);
        }
        let p = match prepare(kind, id, arg, &exists_on_disk()) {
            Ok(p) => p,
            Err(e) => return (fail(e), None),
        };
        if kind == "undo-restore" {
            // The restore isn't safe in this port yet (owner check, ACLs and
            // attributes aren't ported, and it would run as administrator in
            // folders the user can write to): never run it.
            return (fail(RESTORE_MISSING), None);
        }
        let Ok(_busy) = RUN.try_lock() else {
            return (
                fail("ABA is still busy with the last thing you asked. Try again in a moment."),
                None,
            );
        };
        if let Ok(mut s) = STATE.lock() {
            *s = Running {
                kind: kind.into(),
                running: true,
                events: Vec::new(),
            };
        }
        let out = self.run(kind, p);
        if let Ok(mut s) = STATE.lock() {
            s.running = false;
            s.events.push(Event {
                event: "done".into(),
                text: first_line(&out.0.message).into(),
                time: Some(Local::now()),
            });
        }
        out
    }

    fn run(&self, kind: &str, p: Prepared) -> (ActResult, Option<Private>) {
        let mut result = String::new();
        let mut other: Vec<String> = Vec::new();
        let on_line = |line: &str| {
            let line = line.trim();
            if line.is_empty() {
                return;
            }
            if line.starts_with('{') {
                if let Ok(ev) = serde_json::from_str::<Event>(line)
                    && !ev.event.is_empty()
                {
                    if let Ok(mut s) = STATE.lock() {
                        s.events.push(ev);
                    }
                    return;
                }
                result = line.to_string();
            } else if other.len() < 20 {
                other.push(line.to_string());
            }
        };
        let err = run_cli(
            &self.aba,
            &with_window_flags(p.args),
            p.stdin.as_deref(),
            timeout(kind),
            on_line,
        )
        .err();
        if let Some(RunError::Refused(m)) = &err {
            return (fail(m.clone()), None);
        }
        let res = match parse_result(result.as_bytes()) {
            Ok(r) => r,
            Err(_) => {
                let mut m = match &err {
                    Some(RunError::Deadline) => "ABA took too long to answer".to_string(),
                    None => "ABA didn't answer as expected".to_string(),
                    Some(e) => format!("ABA didn't answer as expected ({e})"),
                };
                if !other.is_empty() {
                    m = format!("{m}: {}", other.join(" "));
                }
                return (fail(m), None);
            }
        };
        match kind {
            "clipboard-key" => keep_key(res),
            "uninstall" => keep_links(res),
            _ => (res, None),
        }
    }

    /// Progress is what the running (or last) action said so far (Go: Actor.Progress).
    pub fn progress(&self) -> Progress {
        let s = STATE.lock().unwrap_or_else(|e| e.into_inner());
        Progress {
            running: s.running,
            kind: s.kind.clone(),
            events: s.events.clone(),
        }
    }
}

/// Why a run gave no answer.
#[derive(Debug)]
pub enum RunError {
    Deadline,
    Refused(String),
    Other(String),
}

impl std::fmt::Display for RunError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RunError::Deadline => f.write_str("context deadline exceeded"),
            RunError::Refused(m) | RunError::Other(m) => f.write_str(m),
        }
    }
}

/// run_cli runs aba.exe hidden, from its own folder, feeding stdin and
/// handing each stdout line to on_line (Go: appapi.RunCLI, runCmd).
pub fn run_cli(
    cli: &Path,
    args: &[String],
    stdin: Option<&[u8]>,
    limit: Duration,
    mut on_line: impl FnMut(&str),
) -> Result<(), RunError> {
    if !cli.is_absolute() {
        // guess: the wording; Go refuses a relative path before running it.
        return Err(RunError::Other(format!(
            "{} isn't a full path",
            cli.display()
        )));
    }
    let mut cmd = Command::new(cli);
    cmd.args(args)
        .current_dir(cli.parent().unwrap_or(Path::new(".")))
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    let mut child = cmd.spawn().map_err(|e| RunError::Other(e.to_string()))?;
    if let (Some(b), Some(mut w)) = (stdin, child.stdin.take()) {
        let b = b.to_vec();
        std::thread::spawn(move || {
            let _ = w.write_all(&b);
        });
    }
    let out = child.stdout.take().expect("piped stdout");
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        // Go's scanner takes lines up to 8 MiB.
        let mut r = BufReader::with_capacity(64 << 10, out);
        let mut buf = Vec::new();
        while r.read_until(b'\n', &mut buf).is_ok_and(|n| n > 0) {
            if buf.len() <= 8 << 20 && tx.send(String::from_utf8_lossy(&buf).into_owned()).is_err()
            {
                break;
            }
            buf.clear();
        }
    });
    let deadline = Instant::now() + limit;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) => on_line(&l),
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(RunError::Deadline);
            }
        }
    }
    match child.wait() {
        Ok(s) if s.success() => Ok(()),
        Ok(s) => Err(RunError::Other(format!(
            "exit status {}",
            s.code().unwrap_or(-1)
        ))),
        Err(e) => Err(RunError::Other(e.to_string())),
    }
}

/// ParseResult reads aba.exe's answer (Go: appapi.ParseResult).
pub fn parse_result(b: &[u8]) -> Result<ActResult, String> {
    let b = String::from_utf8_lossy(b);
    let b = b.trim();
    if b.is_empty() {
        return Err("no result".into());
    }
    #[derive(Deserialize)]
    struct Raw {
        ok: Option<bool>,
        #[serde(default)]
        message: String,
        #[serde(default)]
        details: Option<Box<serde_json::value::RawValue>>,
    }
    let r: Raw = serde_json::from_str(b).map_err(|e| e.to_string())?;
    let ok = r.ok.ok_or("no ok in the result")?;
    let details = match r.details {
        Some(d) if !matches!(d.get(), "" | "null") => {
            serde_json::from_str(d.get()).map_err(|e| e.to_string())?
        }
        _ => Value::Null,
    };
    Ok(ActResult {
        ok,
        message: r.message,
        details,
    })
}

/// The text up to the first line break (Go: appapi.firstLine).
pub fn first_line(s: &str) -> &str {
    s.split('\n').next().unwrap_or(s)
}

/// keep_key takes a bait address's private key out of the answer, so it's
/// shown in a window of its own and kept nowhere (Go: appapi.keepKey).
fn keep_key(mut res: ActResult) -> (ActResult, Option<Private>) {
    if !res.ok {
        return (res, None);
    }
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Key {
        address: String,
        coin: String,
        key: String,
        how: String,
    }
    let k = match serde_json::from_value::<Key>(res.details.clone()) {
        Ok(k) if !k.key.is_empty() => k,
        _ => return (fail("ABA didn't give the key back as expected."), None),
    };
    res.details = json!({"address": k.address, "coin": k.coin, "shown": true});
    res.message = "The key is shown in a window of its own. Anyone with it can take what's sent to that address: don't share it.".into();
    let text = format!(
        "Bait address {} ({})\n\nPrivate key:\n{}\n\n{}\nAnyone with this key can take what's there: don't share it.",
        k.address, k.coin, k.key, k.how
    );
    (
        res,
        Some(Private {
            title: "Private key of a bait address".into(),
            text,
        }),
    )
}

/// keep_links takes canary tokens' management links out of uninstall's
/// answer (anyone with one can manage that token) (Go: appapi.keepLinks).
fn keep_links(mut res: ActResult) -> (ActResult, Option<Private>) {
    #[derive(Deserialize, Default)]
    #[serde(default)]
    struct Links {
        #[serde(rename = "canaryLinks")]
        canary_links: Vec<String>,
    }
    let links = serde_json::from_value::<Links>(res.details.clone())
        .unwrap_or_default()
        .canary_links;
    res.message = res
        .message
        .lines()
        .filter(|l| !l.contains("://"))
        .collect::<Vec<_>>()
        .join("\n");
    if links.is_empty() {
        return (res, None);
    }
    res.details = json!({"canaryLinks": links.len(), "shown": true});
    res.message += "\nYour canary tokens' links are shown in a window of their own: open each to turn its token off.";
    // guess: how the links are joined (one per line).
    let mut text = String::from(
        "ABA is uninstalled, but the canary tokens it made still alert until you turn them off. Open each link in your browser:\n\n",
    );
    for l in &links {
        text += l;
        text += "\n";
    }
    text += "\nAnyone with one of these links can manage that token: keep them to yourself.";
    (
        res,
        Some(Private {
            title: "Turn off your canary tokens".into(),
            text,
        }),
    )
}

/// reveal shows the ntfy topic phone alerts go to (the other kinds hold
/// passwords, which are never shown) (Go: appapi.Actor.reveal).
fn reveal(
    id: &str,
    arg: &str,
    secrets: impl FnOnce() -> anyhow::Result<config::Secrets>,
) -> (ActResult, Option<Private>) {
    if !id.is_empty() || !arg.is_empty() {
        return (fail("phone-reveal takes no ID or argument"), None);
    }
    let s = match secrets() {
        Ok(s) => s,
        Err(e) => {
            return (
                fail(format!("ABA couldn't read its secrets file: {e}")),
                None,
            );
        }
    };
    if s.phone.kind != "ntfy" {
        return (
            fail(
                "Only an ntfy topic can be shown (the rest are passwords: type them again to change them).",
            ),
            None,
        );
    }
    let server = match s.phone.ntfy.server.as_str() {
        "" => "https://ntfy.sh",
        v => v.strip_suffix('/').unwrap_or(v),
    };
    let text = format!(
        "Topic: {}\nServer: {server}\n\nIn the ntfy app, tap + and subscribe to this topic (on this server). Anyone who knows it can read your alerts: keep it to yourself.",
        s.phone.ntfy.topic
    );
    (
        ActResult {
            ok: true,
            message: "Your ntfy topic is shown in a window of its own.".into(),
            details: json!({"shown": true}),
        },
        Some(Private {
            title: "Your ntfy topic".into(),
            text,
        }),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        assert_eq!(parse_result(b"  ").unwrap_err(), "no result");
        assert_eq!(
            parse_result(br#"{"message":"x"}"#).unwrap_err(),
            "no ok in the result"
        );
        assert!(parse_result(b"nope").is_err());
        let r = parse_result(br#"{"ok":true,"message":"Done","details":null}"#).unwrap();
        assert!(r.ok && r.message == "Done" && r.details.is_null());
        let r = parse_result(br#"{"ok":false,"message":"no","details":{"a":1}}"#).unwrap();
        assert!(!r.ok);
        assert_eq!(r.details, json!({"a": 1}));
    }

    #[test]
    fn window_flags() {
        let v = |a: &[&str]| a.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        assert_eq!(
            with_window_flags(v(&["kill", "--", "x"])),
            v(&["kill", "--json", "--yes", "--", "x"])
        );
        assert_eq!(
            with_window_flags(v(&["test"])),
            v(&["test", "--json", "--yes"])
        );
    }

    #[test]
    fn timeouts() {
        assert_eq!(timeout("undo-restore"), Duration::from_secs(7200));
        assert_eq!(timeout("preset"), Duration::from_secs(120));
    }

    #[test]
    fn key_kept_out() {
        let res = ActResult {
            ok: true,
            message: "k".into(),
            details: json!({"address":"0xab","coin":"ETH","key":"secret","how":"Import it."}),
        };
        let (r, p) = keep_key(res);
        assert!(r.ok);
        assert!(!r.details.to_string().contains("secret"));
        assert!(
            p.unwrap()
                .text
                .contains("Private key:\nsecret\n\nImport it.")
        );
        let (r, p) = keep_key(ActResult {
            ok: true,
            ..Default::default()
        });
        assert!(!r.ok && p.is_none());
    }

    #[test]
    fn links_kept_out() {
        let res = ActResult {
            ok: true,
            message: "Removed.\nhttps://canarytokens.org/manage?x\nBye.".into(),
            details: json!({"canaryLinks":["https://canarytokens.org/manage?x"]}),
        };
        let (r, p) = keep_links(res);
        assert!(r.message.starts_with("Removed.\nBye.\nYour canary"));
        assert_eq!(r.details, json!({"canaryLinks": 1, "shown": true}));
        assert!(p.unwrap().text.contains("manage?x\n"));
    }

    #[test]
    fn reveal_ntfy() {
        let mut s = config::Secrets::default();
        s.phone.kind = "ntfy".into();
        s.phone.ntfy.topic = "t".into();
        let (r, p) = reveal("", "", || Ok(s.clone()));
        assert!(r.ok);
        assert!(
            p.unwrap()
                .text
                .starts_with("Topic: t\nServer: https://ntfy.sh\n")
        );
        s.phone.kind = "email".into();
        assert!(!reveal("", "", || Ok(s.clone())).0.ok);
        assert_eq!(
            reveal("x", "", || Ok(s)).0.message,
            "phone-reveal takes no ID or argument"
        );
    }

    #[test]
    fn first() {
        assert_eq!(first_line("a\nb"), "a");
        assert_eq!(first_line(""), "");
    }
}
