//! The clipboard guard and `aba clipboard test` (Go: `clipguard_windows.go`).

use std::io::{BufRead, BufReader, Read, Write};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::anyhow;
use chrono::Local;
use clap::{Arg, ArgMatches, Command};
use serde::Serialize;

use super::testreader_windows::start_test_copy;
use super::windowcheck_windows::{pid_args, pids_arg};
use crate::clipbait::{self, Finding, Skipped, TestResult};
use crate::config::{self, ACTION_FREEZE};
use crate::{alerts, engine, gojson, paths, session, svcctl, ui};

/// The clipboard guard: what the service runs in each session (as SYSTEM,
/// see `session::start_system`) when the clipboard bait is on. It talks to
/// the service over its standard input and output, one JSON object per line:
///
/// ```text
/// out: {"finding": {...}}  a clipper swapped a bait (clipbait::Finding)
///      {"test": {...}}     how a bait asked for went, if nothing was caught (clipbait::TestResult)
///      {"log": "..."}      for the service's log
/// in:  done                the service has dealt with the last finding
///      bait                put a bait out now (`aba clipboard test`)
/// ```
///
/// It ends when its input closes (the service stopped, or the bait was
/// switched off), putting the clipboard back first if a bait is out.
pub(super) fn commands() -> Vec<Command> {
    vec![
        Command::new("clipboard-guard").hide(true),
        // Run by the service in each session after freezing programs: see
        // clipbait::free_from_frozen.
        Command::new("clipboard-free").hide(true).arg(pids_arg()),
        // Run by the guard as the person, to save and put back their
        // clipboard: see clipbait::run_keeper.
        Command::new("clipboard-keeper")
            .hide(true)
            .arg(Arg::new("op").value_name("save|restore").required(true)),
        Command::new("test-clipper").hide(true),
    ]
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "clipboard-guard" => run_clip_guard(
            std::io::stdin(),
            std::io::stdout(),
            ClipGuardTiming::default(),
        ),
        // Go prints what it did even alongside an error; the Rust API returns one or the other.
        "clipboard-free" => clipbait::free_from_frozen(&pid_args(m)).map(|did| {
            if !did.is_empty() {
                println!("{did}");
            }
        }),
        "clipboard-keeper" => {
            let op = m.get_one::<String>("op").map_or("", String::as_str);
            clipbait::run_keeper(op, std::io::stdin(), std::io::stdout())
        }
        "test-clipper" => {
            clipbait::run_fake_clipper(Duration::from_secs(120));
            Ok(())
        }
        _ => return None,
    })
}

/// When baits go out. Zero values: the defaults.
#[derive(Clone, Copy, Debug, Default)]
pub(super) struct ClipGuardTiming {
    /// Nobody has touched the PC for this long.
    pub(super) idle: Duration,
    /// At most one bait per this long (plus up to half again, at random).
    pub(super) every: Duration,
    /// How often to look.
    pub(super) check: Duration,
}

/// One line the guard writes (Go: a one-key map).
#[derive(Serialize)]
enum Msg<'a> {
    #[serde(rename = "finding")]
    Finding(&'a Finding),
    #[serde(rename = "test")]
    Test(TestResult),
    #[serde(rename = "log")]
    Log(String),
}

/// d plus up to half again, at random.
fn spread(d: Duration) -> Duration {
    let mut b = [0u8; 8];
    clipbait::rand_bytes(&mut b);
    let max = d.as_nanos() as u64 / 2 + 1;
    d + Duration::from_nanos(u64::from_le_bytes(b) % max)
}

pub(super) fn run_clip_guard(
    input: impl Read + Send + 'static,
    out: impl Write + Send + 'static,
    t: ClipGuardTiming,
) -> anyhow::Result<()> {
    let or = |d: Duration, def: u64| {
        if d.is_zero() {
            Duration::from_secs(def)
        } else {
            d
        }
    };
    let (idle, every, check) = (or(t.idle, 600), or(t.every, 1200), or(t.check, 30));

    let out = Mutex::new(out);
    let say = Arc::new(move |m: &Msg<'_>| {
        let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
        if let Ok(s) = gojson::marshal(m) {
            let _ = writeln!(o, "{s}");
            let _ = o.flush();
        }
    });
    let logf: clipbait::LogFn = {
        let say = say.clone();
        Arc::new(move |a| say(&Msg::Log(a.to_string())))
    };

    let mut g = clipbait::Guard::default();
    g.candidates = Some(Arc::new(clipbait::suspects));
    g.logf = Some(logf.clone());
    if let Ok(exe) = std::env::current_exe() {
        let exe = exe.to_string_lossy().into_owned();
        g.as_user = Some(Arc::new(move |args: &[&str]| {
            session::start_as_user(&exe, args)
        }));
    }
    let tested = |result: &str, reason: &str| {
        say(&Msg::Test(TestResult {
            time: Some(Local::now()),
            result: result.into(),
            reason: reason.into(),
        }))
    };
    // Real addresses, whose keys ABA holds (the service makes the seed).
    if let Ok(sec) = config::load_secrets() {
        let l = logf.clone();
        if let Some(k) =
            clipbait::keys_from_seed(&sec.clipboard_seed, &paths::data_dir(), move |a| l(a))
        {
            g.new_bait = Some(Arc::new(move |c: &clipbait::Coin| k.bait(c)));
        }
    }
    if g.new_bait.is_none() {
        logf(format_args!(
            "clipboard bait: no seed for real addresses yet; using lookalikes (invalid addresses)"
        ));
    }
    g.start()?; // dropping g stops it

    let (tx, lines) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for l in BufReader::new(input).lines() {
            let Ok(l) = l else { break };
            if tx.send(l).is_err() {
                break;
            }
        }
    });
    let mut next = Instant::now() + spread(check);
    let mut coin = 0;
    loop {
        let mut now = false;
        match lines.recv_timeout(check) {
            Err(RecvTimeoutError::Disconnected) => return Ok(()), // the service let go of us
            Err(RecvTimeoutError::Timeout) => {}
            Ok(line) => {
                now = line == "bait";
                if !now {
                    continue; // a stray "done": nothing is waiting for one
                }
            }
        }
        if !now && (Instant::now() < next || clipbait::idle_time() < idle) {
            continue;
        }
        let c = &clipbait::COINS[coin % clipbait::COINS.len()];
        coin += 1;
        let r = g.cycle(c);
        next = Instant::now() + spread(every);
        match r {
            Err(e) => {
                if let Some(skipped) = e.downcast_ref::<Skipped>() {
                    if now {
                        logf(format_args!("clipboard bait: test: {e:#}"));
                        tested("skipped", &skipped.0);
                    }
                    next = Instant::now() + spread(every / 4); // try again sooner
                } else {
                    logf(format_args!("clipboard bait: {e:#}"));
                    if now {
                        tested("error", &format!("{e:#}"));
                    }
                }
            }
            Ok(None) => {
                if now {
                    logf(format_args!(
                        "clipboard bait: test: the bait went out and nothing swapped it"
                    ));
                    tested("untouched", "");
                }
            }
            Ok(Some(f)) => {
                say(&Msg::Finding(&f));
                if now && f.pid == 0 {
                    let why = if f.interrupted {
                        "the mouse or keyboard was used midway"
                    } else {
                        ""
                    };
                    tested("unproven", why);
                }
                // The clipper stays paused (and the bait out) until the service has
                // frozen it, or decided not to.
                match lines.recv_timeout(Duration::from_secs(60)) {
                    Err(RecvTimeoutError::Disconnected) => return Ok(()),
                    Err(RecvTimeoutError::Timeout) => logf(format_args!(
                        "clipboard bait: no word from the service about the clipper; letting it go"
                    )),
                    Ok(_) => {}
                }
                g.finish();
            }
        }
    }
}

fn bad(s: &str) {
    println!(
        " {} {}",
        ui::BAD.bold(true).render(ui::ICON_BAD),
        ui::PLAIN.render(s)
    );
}

fn hint(s: &str) {
    println!("   {}", ui::DIM.render(s));
}

/// Says why `aba clipboard test` caught nothing, in the guard's own words,
/// and what to do about it.
fn clipboard_test_failed(r: &TestResult) -> anyhow::Error {
    let log = format!("The log says more: {}", paths::log_file());
    match r.result.as_str() {
        "skipped" => {
            bad(&format!("No bait went out: {}.", r.reason));
            if r.reason.contains("using the PC") {
                hint(
                    "Run it again, and keep your hands off the mouse and keyboard until it's done.",
                );
            } else if ["the clipboard holds", "couldn't be read", "very large"]
                .iter()
                .any(|s| r.reason.contains(s))
            {
                hint(
                    "ABA only puts a bait over text it can put back exactly. Copy a few words of text and run it again.",
                );
            } else {
                hint("Run it again in a moment.");
            }
        }
        "unproven" => {
            bad("ABA saw the fake clipper swap the bait, but couldn't prove which program did it.");
            if !r.reason.is_empty() {
                hint(&format!(
                    "It stopped because {}. Run it again, and keep your hands off the mouse and keyboard.",
                    r.reason
                ));
            } else {
                hint(&log);
            }
        }
        "untouched" => {
            bad("The bait went out, but the fake clipper didn't swap it.");
            hint(&log);
        }
        _ => {
            bad(&format!("The bait couldn't go out: {}.", r.reason));
            hint(&log);
        }
    }
    anyhow!("test failed")
}

/// The rows of a caught test: "✓ Caught      ..." and so on.
pub(super) fn print_rows(rows: &[(&str, String)]) {
    for (k, v) in rows {
        println!(
            " {} {} {v}",
            ui::GOOD.bold(true).render(ui::ICON_OK),
            ui::PLAIN.render(&format!("{k:<11}"))
        );
    }
}

/// The alert a test is waiting for: a test alert about pid.
pub(super) fn find_test_alert(pid: u32) -> Option<alerts::Alert> {
    alerts::list(5)
        .unwrap_or_default()
        .into_iter()
        .rfind(|a| a.test && a.process.as_ref().is_some_and(|p| p.pid == pid))
}

/// Writes the test request naming pid for the service.
pub(super) fn write_test_request(pid: u32, clipboard: bool, miner: bool) -> anyhow::Result<()> {
    let tr = engine::TestRequest {
        pid,
        nonce: pid.to_string(),
        since: Some(Local::now()),
        clipboard,
        miner,
    };
    std::fs::write(paths::test_file(), gojson::marshal(&tr)?)?;
    Ok(())
}

/// "That's what happens to a real one." and where to see it all.
pub(super) fn print_caught_footer(found: &alerts::Alert) {
    let id = &found.id[found.id.rfind('-').map_or(0, |i| i + 1)..];
    println!(
        "\n {}{}{}",
        ui::PLAIN.render("That's what happens to a real one."),
        ui::DIM.render(" Everything ABA saw: "),
        ui::CODE.render(&format!("aba alerts show {id}"))
    );
}

/// `aba clipboard test`: a harmless fake clipper, and a bait put out right
/// away, the way `aba test` works for file baits.
pub(super) fn run_clipboard_test() -> anyhow::Result<()> {
    let s = svcctl::status().unwrap_or(svcctl::State::Unknown);
    if s != svcctl::State::Running {
        return Err(anyhow!(
            "the service isn't running ({s}); try `aba doctor --fix`"
        ));
    }
    let cfg = config::load_config()?;
    if !cfg.clipboard_bait {
        return Err(anyhow!(
            "the clipboard bait is off: switch it on with `aba clipboard on`"
        ));
    }
    let b = std::fs::read(std::env::current_exe()?)?;
    println!();
    println!("{}", ui::banner("safe test"));
    println!();
    println!(
        " {}",
        ui::PLAIN.render(
            "A harmless fake clipper in your Temp folder is about to swap the fake wallet address"
        )
    );
    println!(
        " {}{}",
        ui::PLAIN.render("ABA puts on the clipboard. "),
        ui::BOLD.render("Don't touch the mouse or keyboard for a few seconds.")
    );
    println!();
    let mut clipper = start_test_copy(&b, &["test-clipper"])?;
    let r = clipboard_test(&mut clipper);
    clipper.close_and_remove();
    r
}

fn clipboard_test(clipper: &mut super::testreader_windows::TestReader) -> anyhow::Result<()> {
    let pid = clipper.pid;
    let _ = std::fs::remove_file(paths::clipboard_test_file());
    write_test_request(pid, true, false)?;
    std::thread::sleep(Duration::from_millis(1500)); // the clipper gets going, and hands come off the keyboard
    if let Err(e) = svcctl::send(svcctl::Signal::CheckNow) {
        let _ = std::fs::remove_file(paths::test_file());
        return Err(e);
    }
    println!(
        " {}{}",
        ui::GOOD.render(ui::ICON_ARR),
        ui::DIM.render(" Bait out…")
    );
    let start = Instant::now();
    let since = Local::now() - chrono::Duration::seconds(5);
    let mut found = None;
    let mut result = None;
    while start.elapsed() < Duration::from_secs(30) && found.is_none() && result.is_none() {
        std::thread::sleep(Duration::from_millis(200));
        found = find_test_alert(pid);
        if found.is_none()
            && let Ok(b) = std::fs::read(paths::clipboard_test_file())
            && let Ok(r) = serde_json::from_slice::<TestResult>(&b)
            && r.time.is_some_and(|t| t > since)
        {
            result = Some(r);
        }
    }
    clipper.close();
    println!();
    if let Some(r) = result {
        let _ = std::fs::remove_file(paths::test_file());
        let _ = std::fs::remove_file(paths::clipboard_test_file());
        return Err(clipboard_test_failed(&r));
    }
    let Some(found) = found else {
        let _ = std::fs::remove_file(paths::test_file());
        bad("ABA didn't catch it within 30 seconds.");
        hint(
            "A bait only goes out while the clipboard holds text or nothing (copy some text and try",
        );
        hint(&format!(
            "again), and stops the moment the mouse or keyboard is used. The log says what happened: {}",
            paths::log_file()
        ));
        return Err(anyhow!("test failed"));
    };
    let mut rows = vec![(
        "Caught",
        ui::tier_word(&found.tier) + &ui::DIM.render(": it swapped the fake wallet address"),
    )];
    if found.did(&ACTION_FREEZE) {
        rows.push(("Frozen", ui::DIM.render("while ABA proved it was the one")));
    }
    rows.push((
        "Cleaned up",
        ui::DIM.render("the fake clipper was killed and deleted, your clipboard put back"),
    ));
    print_rows(&rows);
    print_caught_footer(&found);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn commands_are_valid_and_hidden() {
        let mut cmds = commands();
        cmds.extend(super::super::minertest_windows::commands());
        cmds.extend(super::super::windowcheck_windows::commands());
        assert!(cmds.iter().all(Command::is_hide_set));
        let root = Command::new("aba").subcommands(cmds);
        root.clone().debug_assert();
        let m = root
            .clone()
            .try_get_matches_from(["aba", "clipboard-keeper", "save"])
            .unwrap();
        let (_, sub) = m.subcommand().unwrap();
        assert_eq!(sub.get_one::<String>("op").unwrap(), "save");
        assert!(
            root.clone()
                .try_get_matches_from(["aba", "clipboard-keeper"])
                .is_err()
        );
        assert!(
            root.try_get_matches_from(["aba", "test-miner", "x"])
                .is_err()
        );
    }

    #[test]
    fn spread_adds_up_to_half() {
        for _ in 0..100 {
            let d = spread(Duration::from_secs(10));
            assert!(d >= Duration::from_secs(10) && d <= Duration::from_secs(15));
        }
    }
}
