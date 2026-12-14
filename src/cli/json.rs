//! `--json` and `--yes`, the hidden root flags the window runs aba.exe with
//! (Go: cli.Execute's scan of the arguments, captureStdout, printJSON, step,
//! setDetails, readStdinJSON; upstream 0.12.3 only).
//!
//! With `--json`, what a command prints is caught and the run ends with one
//! line of JSON, `{ok, message, details}`: the message is the printed text
//! without colours, ticks or banners. On the way, `step` prints progress as
//! lines of JSON `{event, text, time}`. With `--yes`, nothing asks: the
//! default answer is taken, and administrator rights are never asked for.

use std::io::{Read, Write};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::Serialize;
use serde_json::{Map, Value};

use crate::ui;

pub(super) static JSON: AtomicBool = AtomicBool::new(false);
pub(super) static YES: AtomicBool = AtomicBool::new(false);
static DETAILS: Mutex<Option<Map<String, Value>>> = Mutex::new(None);
/// Where the JSON lines go: the real stdout while the printed text is caught.
static OUT: Mutex<Option<std::fs::File>> = Mutex::new(None);

/// The flags the window adds: --json and --yes (Go: newRoot's hidden
/// persistent flags).
pub(super) fn json() -> bool {
    JSON.load(Ordering::SeqCst)
}

pub(super) fn yes() -> bool {
    YES.load(Ordering::SeqCst)
}

/// take_flags takes `--json` and `--yes` out of the arguments (before a
/// bare `--`) and remembers them. `--yes` stays for the commands that have a
/// `--yes` of their own (install, update), as cobra lets a command's flag
/// shadow the root's.
pub(super) fn take_flags(argv: &mut Vec<String>) {
    let end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let own_yes = argv
        .iter()
        .take(end)
        .find(|a| !a.starts_with('-'))
        .is_some_and(|c| ["install", "update", "uninstall"].contains(&c.as_str()));
    let mut i = 0;
    let mut end = end;
    while i < end {
        match argv[i].as_str() {
            "--json" => {
                JSON.store(true, Ordering::SeqCst);
                argv.remove(i);
                end -= 1;
            }
            "--yes" => {
                YES.store(true, Ordering::SeqCst);
                if own_yes {
                    i += 1;
                } else {
                    argv.remove(i);
                    end -= 1;
                }
            }
            _ => i += 1,
        }
    }
}

/// set_details puts one value in the answer's details (Go: cli.setDetails).
pub(super) fn set_details(key: &str, v: impl Serialize) {
    let v = serde_json::to_value(v).unwrap_or(Value::Null);
    if let Ok(mut d) = DETAILS.lock() {
        d.get_or_insert_with(Map::new).insert(key.into(), v);
    }
}

#[derive(Serialize)]
struct JsonEvent<'a> {
    event: &'a str,
    text: &'a str,
    time: String,
}

/// step tells the window what's happening now (Go: cli.step); nothing
/// without --json.
pub(super) fn step(text: &str) {
    if !json() {
        return;
    }
    let ev = JsonEvent {
        event: "step",
        text,
        time: chrono::Local::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
    };
    if let Ok(l) = serde_json::to_string(&ev) {
        write_line(&l);
    }
}

fn write_line(l: &str) {
    let mut out = OUT.lock().unwrap_or_else(|e| e.into_inner());
    match out.as_mut() {
        Some(f) => {
            let _ = writeln!(f, "{l}");
            let _ = f.flush();
        }
        None => println!("{l}"),
    }
}

/// plain_message is the printed text as the window shows it: no colours, no
/// ticks, no banner or "Press Enter" lines, no blank lines (Go: cli.plainMessage).
pub(super) fn plain_message(s: &str) -> String {
    let s = ui::strip(s);
    let banner = ui::strip(&ui::banner(""));
    let banner: Vec<&str> = banner.lines().map(str::trim).collect();
    s.split('\n')
        .map(|l| {
            let l = l.trim();
            l.strip_prefix("✓ ")
                .or(l.strip_prefix('✓'))
                .unwrap_or(l)
                .trim()
        })
        .filter(|l| {
            !l.is_empty()
                && !l.contains("Press Enter")
                && !banner.iter().any(|b| !b.is_empty() && l.starts_with(b))
        })
        .collect::<Vec<_>>()
        // guess: the separator; Go joins the kept lines with one.
        .join("\n")
}

#[derive(Serialize)]
struct JsonResult {
    ok: bool,
    message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    details: Option<Map<String, Value>>,
}

/// The answer line (Go: cli.printJSON).
pub(super) fn print_json(printed: &str, err: Option<&anyhow::Error>) {
    let mut message = plain_message(printed);
    if let Some(e) = err {
        // guess: an error stands for the message (what was printed before it
        // is progress the window already showed as steps).
        message = ui::strip(&format!("{e:#}"));
    }
    let details = DETAILS.lock().ok().and_then(|mut d| d.take());
    let r = JsonResult {
        ok: err.is_none(),
        message,
        details,
    };
    if let Ok(l) = serde_json::to_string(&r) {
        write_line(&l);
    }
}

/// capture runs f with what it prints caught (Go: cli.captureStdout), and
/// returns that text.
#[cfg(windows)]
pub(super) fn capture<T>(f: impl FnOnce() -> T) -> (T, String) {
    use std::ffi::c_void;
    use std::os::windows::io::{AsRawHandle, FromRawHandle};

    // kernel32's own (the windows crate here is built without its Console part).
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn GetStdHandle(n: u32) -> *mut c_void;
        fn SetStdHandle(n: u32, h: *mut c_void) -> i32;
    }
    const STD_OUTPUT_HANDLE: u32 = -11i32 as u32;

    let Ok((mut r, w)) = std::io::pipe() else {
        return (f(), String::new());
    };
    let _ = std::io::stdout().flush();
    // SAFETY: plain handle calls on this process's standard handles.
    let real = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if real.is_null() || real as isize == -1 {
        return (f(), String::new());
    }
    // SAFETY: the File only writes to the process's stdout; it's forgotten
    // (not closed) below, since the process still owns that handle.
    *OUT.lock().unwrap_or_else(|e| e.into_inner()) =
        Some(unsafe { std::fs::File::from_raw_handle(real) });
    // SAFETY: the pipe's write end stays open until stdout is put back.
    if unsafe { SetStdHandle(STD_OUTPUT_HANDLE, w.as_raw_handle()) } == 0 {
        if let Some(f) = OUT.lock().unwrap_or_else(|e| e.into_inner()).take() {
            std::mem::forget(f);
        }
        return (f(), String::new());
    }
    let reader = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = r.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    });
    let out = f();
    let _ = std::io::stdout().flush();
    // SAFETY: puts the real stdout back before the pipe's end is closed.
    unsafe { SetStdHandle(STD_OUTPUT_HANDLE, real) };
    drop(w);
    let text = reader.join().unwrap_or_default();
    if let Some(f) = OUT.lock().unwrap_or_else(|e| e.into_inner()).take() {
        std::mem::forget(f);
    }
    (out, text)
}

#[cfg(not(windows))]
pub(super) fn capture<T>(f: impl FnOnce() -> T) -> (T, String) {
    (f(), String::new())
}

/// read_stdin_json reads one JSON object from standard input into T, no
/// field it doesn't know (Go: cli.readStdinJSON).
pub(super) fn read_stdin_json<T: for<'de> serde::Deserialize<'de>>(
    fields: &[&str],
) -> anyhow::Result<T> {
    let mut b = Vec::new();
    std::io::stdin()
        .take(1 << 20)
        .read_to_end(&mut b)
        .map_err(|e| anyhow::anyhow!("standard input isn't the settings this takes: {e}"))?;
    if b.len() >= 1 << 20 {
        anyhow::bail!("too much on standard input");
    }
    let s = String::from_utf8_lossy(&b);
    let bad = |e: &dyn std::fmt::Display| {
        anyhow::anyhow!("standard input isn't the settings this takes: {e}")
    };
    let mut it = serde_json::Deserializer::from_str(&s).into_iter::<Value>();
    let v = match it.next() {
        Some(Ok(v)) => v,
        Some(Err(e)) => return Err(bad(&e)),
        None => return Err(bad(&"EOF")),
    };
    if !s[it.byte_offset()..].trim().is_empty() {
        anyhow::bail!("standard input has more than one set of settings");
    }
    // shortcut: unknown fields are checked at the top level only.
    if let Value::Object(m) = &v
        && let Some(k) = m.keys().find(|k| !fields.contains(&k.as_str()))
    {
        return Err(bad(&format!("json: unknown field \"{k}\"")));
    }
    serde_json::from_value(v).map_err(|e| bad(&e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_come_out() {
        let mut a: Vec<String> = ["kill", "--json", "--yes", "--", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        take_flags(&mut a);
        assert_eq!(a, ["kill", "--", "--json"]);
        let mut a: Vec<String> = ["update", "--yes", "--json"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        take_flags(&mut a);
        assert_eq!(a, ["update", "--yes"]);
    }

    #[test]
    fn message_is_plain() {
        let s = format!(
            "\n{}\n\n {} Saved\x1b[0m\n\n Press Enter to close\n  Next line  \n",
            ui::banner("x"),
            ui::GOOD.render("✓")
        );
        assert_eq!(plain_message(&s), "Saved\nNext line");
    }
}
