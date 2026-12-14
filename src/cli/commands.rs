//! The everyday commands (Go: commands.go).

use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::time::{Duration, Instant};

use chrono::{DateTime, Local, Utc};
use clap::{ArgMatches, Command};

use super::cobra::{self, CmdExt, Rule, cmd};
use super::elevate_windows::require_admin;
use super::words_windows::WORDS;
use super::{clipguard_windows, confirm, testreader_windows};
use crate::alerts::{self, Alert};
use crate::config::{self, IgnoreRule, Tier};
use crate::svcctl::{self, Signal};
use crate::{
    baits, classify, clipbait, doctor, engine, gojson, install, notify, paths, procinfo, report,
    respond, trust, ui,
};

fn exitf(s: impl Into<String>) -> anyhow::Error {
    anyhow::anyhow!(s.into())
}

fn sleep_ms(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

pub(super) fn commands() -> Vec<Command> {
    vec![
        alerts_cmd(),
        test_cmd(),
        doctor_cmd(),
        learn_cmd(),
        cmd(
            "trust <alert-id>",
            "It's yours: undo everything, stop alerting about it",
        )
        .rule(Rule::Exact(1))
        .bool_flag(
            "once",
            None,
            "undo what ABA did this once, and trust nothing",
            false,
        ),
        cmd("kill <alert-id>", "It's malware: end what an alert froze").rule(Rule::Exact(1)),
        cmd("resume <alert-id>", "Let it run again, without trusting it")
            .rule(Rule::Exact(1))
            .bool_flag(
                "ignore",
                None,
                "also add an ignore rule for this program",
                false,
            ),
        cmd(
            "release [alert-id]",
            "Undo everything: reconnect, unfreeze, unblock",
        )
        .rule(Rule::Max(1)),
        bait_cmd(),
        ignore_cmd(),
        cmd(
            "instant [on|off]",
            "Freeze readers the moment they open a bait",
        )
        .long(WORDS.instant_long)
        .rule(Rule::Max(1)),
        clipboard_cmd(),
        super::closed::phone_cmd(
            cmd("phone", "Phone alerts: test, set up, switch off").rule(Rule::NotRunnable),
        )
        .sub(cmd("test", "Send a test alert to your phone")),
        cmd("notify <alert-id>", "")
            .hidden()
            .rule(Rule::Max(1))
            .bool_flag(
                "demo",
                None,
                "show a sample alert (nothing is installed or changed)",
                false,
            ),
        cmd("test-reader <path>...", "")
            .hidden()
            .rule(Rule::Min(1))
            .string_flag("beacon", None, "", "")
            .string_flag("send", None, "", "")
            // --do overwrite|delete: act like ransomware or a wiper on the
            // files instead of reading them (for the end-to-end tests).
            .string_flag("do", None, "", ""),
    ]
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    let a = cobra::args(m);
    let first = a.first().cloned().unwrap_or_default();
    Some(match name {
        "alerts" => match m.subcommand() {
            Some(("done", sm)) => super::closed::alerts_done(sm),
            _ => run_alerts(m),
        },
        "test" => require_admin().and_then(|_| run_test()),
        "doctor" => run_doctor(cobra::boolean(m, "fix")),
        "learn" => super::closed::learn(m)
            .unwrap_or_else(|| run_learn(cobra::boolean(m, "stop"), cobra::int(m, "extend"))),
        "trust" if cobra::boolean(m, "once") => super::closed::trust_once(&first),
        "trust" => run_trust(&first),
        "kill" => require_admin().and_then(|_| {
            println!(
                "{}",
                ui::DIM.render("Saving the evidence before ending it…")
            );
            let (rep, err) = respond::kill(&first);
            print_report(&rep);
            err
        }),
        "resume" => run_resume(&first, cobra::boolean(m, "ignore")),
        "release" => run_release(&a),
        "bait" => run_bait(m),
        "ignore" => run_ignore(m),
        "instant" => run_instant(&a),
        "clipboard" => run_clipboard(m),
        "phone" => match m.subcommand() {
            Some(("test", _)) => phone_test(),
            Some((sub, sm)) => super::closed::run_phone(sub, sm),
            _ => Ok(()),
        },
        "notify" => run_notify(&a, cobra::boolean(m, "demo")),
        "test-reader" => {
            test_reader(
                &a,
                &cobra::string(m, "beacon"),
                &cobra::string(m, "do"),
                &cobra::string(m, "send"),
            );
            Ok(())
        }
        _ => return None,
    })
}

// ---- alerts ----

fn alerts_cmd() -> Command {
    cmd("alerts", "What touched your baits")
        .bool_flag("all", None, "show every alert", false)
        .sub(cmd("show <id>", "Everything about one alert").rule(Rule::Exact(1)))
        .sub(cmd("json <id>", "Raw alert JSON (for scripts)").rule(Rule::Exact(1)))
        .sub(super::closed::alerts_done_cmd())
}

fn run_alerts(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    match m.subcommand() {
        Some(("show", sm)) => {
            let a = alerts::load(&cobra::args(sm)[0])?;
            print!("{}", ui::alert_detail(&a));
            return Ok(());
        }
        Some(("json", sm)) => {
            let a = alerts::load(&cobra::args(sm)[0])?;
            println!("{}", gojson::marshal_indent(&a)?);
            return Ok(());
        }
        _ => {}
    }
    let limit = if cobra::boolean(m, "all") { 0 } else { 25 };
    let list = alerts::list(limit)?;
    if list.is_empty() {
        println!(
            "{}{}",
            ui::DIM.render("No alerts yet. "),
            ui::hint("Try", "aba test")
        );
        return Ok(());
    }
    println!("{}", ui::alert_table(&list, ui::width()));
    println!(
        "\n{}{}",
        ui::hint("Details:", "aba alerts show <id>"),
        ui::DIM.render("  (the last part of the ID is enough)")
    );
    println!(
        "{}{}",
        ui::hint("Full reports, in your web browser:", "aba reports"),
        ui::DIM.render(&format!("  (also: {})", report::WHERE))
    );
    Ok(())
}

// ---- release / kill / resume ----

fn print_report(rep: &respond::Report) {
    for l in &rep.lines {
        println!("{} {l}", ui::GOOD.render(ui::ICON_OK));
    }
    for l in &rep.errors {
        println!("{} {l}", ui::BAD.render(ui::ICON_BAD));
    }
    if rep.lines.is_empty() && rep.errors.is_empty() {
        println!(
            "{}",
            ui::DIM.render("Nothing to undo: no isolation, frozen processes or blocks are active.")
        );
    }
}

pub(super) fn run_release(args: &[String]) -> anyhow::Result<()> {
    require_admin()?;
    let mut id = String::new();
    if args.len() == 1 {
        id = alerts::load(&args[0])?.id;
    }
    print_report(&respond::release(&id));
    Ok(())
}

fn has_program(a: &Alert) -> bool {
    a.process.as_ref().is_some_and(|p| !p.image.is_empty())
}

fn run_resume(id: &str, mut ignore: bool) -> anyhow::Result<()> {
    require_admin()?;
    let a = alerts::load(id)?;
    let (rep, err) = respond::resume(&a.id);
    print_report(&rep);
    err?;
    if !has_program(&a) {
        return Ok(());
    }
    let (rule, why) = trust::rule(&a);
    if !why.is_empty() {
        if ignore {
            println!("{}", ui::DIM.render(&format!("Not adding a rule: {why}.")));
        }
        return Ok(());
    }
    if !ignore && ui::is_tty() {
        let desc = format!("{}\n{}", rule.path, trust::describe(&rule, &bait_names()));
        (ignore, _) = confirm(
            &format!("Trust {} from now on?", a.exe_name()),
            &desc,
            "Yes",
            "No",
            false,
        );
    }
    if ignore {
        return add_ignore(vec![rule]);
    }
    Ok(())
}

/// The one-click "it's mine" from an alert: undo anything done to the
/// program and stop alerting on it. The rule is as narrow as possible (see
/// module trust): only the baits it read, pinned to its publisher, its exact
/// file if unsigned, or its exact command line if it's a script host.
fn run_trust(id: &str) -> anyhow::Result<()> {
    require_admin()?;
    let a = alerts::load(id)?;
    if !has_program(&a) {
        return Err(exitf(format!("alert {} has no program to trust", a.id)));
    }
    let (rep, err) = respond::resume(&a.id);
    print_report(&rep);
    err?;
    let (rule, why) = trust::rule(&a);
    if !why.is_empty() {
        // Like `aba resume`: what ABA did is undone this once, and nothing is
        // trusted.
        let mut note = "you said it was yours (not trusted permanently)".to_string();
        let mut said = format!("Unfrozen this once, not trusted permanently: {why}.");
        if a.verdict.keep_running {
            let b = alerts::browser_name(&a.exe_name());
            note = format!("you gave {b} its internet back (nothing trusted)");
            said = format!(
                "Nothing was trusted ({why}). {b}'s internet is back, the same as `aba resume {}`.",
                a.id
            );
        } else if a.verdict.host {
            note = "let run again by you (nothing trusted)".into();
            said = format!(
                "Nothing was trusted ({why}). What ABA froze or cut off for this alert runs again, the same as `aba resume {}`.",
                a.id
            );
        }
        let _ = alerts::update(&a.id, |x| {
            x.status = "resolved".into();
            x.note = note;
        });
        println!("{}", ui::WARN.render(&said));
        return Ok(());
    }
    let _ = alerts::update(&a.id, |x| {
        x.status = "resolved".into();
        x.note = "you trusted this program".into();
    });
    add_ignore(vec![rule])
}

/// Maps bait IDs to their display names (best effort).
fn bait_names() -> HashMap<String, String> {
    let mut names = HashMap::new();
    if let Ok(st) = config::load_state() {
        for (id, b) in st.baits {
            names.insert(id, b.name);
        }
    }
    names
}

/// Saves rules. A rule for a program that already has one widens the
/// existing rule's baits instead of adding a duplicate.
fn add_ignore(rules: Vec<IgnoreRule>) -> anyhow::Result<()> {
    let mut cfg = config::load_config()?;
    let names = bait_names();
    for r in rules {
        let mut merged = false;
        for i in 0..cfg.ignore.len() {
            let x = cfg.ignore[i].clone();
            if !x.same_program(&r) {
                continue;
            }
            merged = true;
            if r.tricks {
                cfg.ignore[i].tricks = true;
            }
            if x.baits.is_empty() {
            } else if r.baits.is_empty() {
                cfg.ignore[i].baits = Vec::new();
            } else {
                for b in &r.baits {
                    if !x.covers_bait(b) {
                        cfg.ignore[i].baits.push(b.clone());
                    }
                }
            }
            println!(
                "{} trusting {}{}",
                ui::GOOD.render(ui::ICON_OK),
                r.path,
                ui::DIM.render(&format!(" ({})", trust::describe(&cfg.ignore[i], &names)))
            );
            break;
        }
        if !merged {
            println!(
                "{} trusting {}{}",
                ui::GOOD.render(ui::ICON_OK),
                r.path,
                ui::DIM.render(&format!(" ({})", trust::describe(&r, &names)))
            );
            cfg.ignore.push(r);
        }
    }
    config::save_config(&cfg)?;
    install::reload()
}

// ---- test ----

fn test_cmd() -> Command {
    cmd("test", "Watch it catch a harmless fake stealer").long(
        "Copies ABA to your Temp folder (where stealers run from) and reads a bait with it.\n\
         You'll see the detection, the freeze and the popup. The network is never touched during a test.",
    )
}

fn service_state() -> svcctl::State {
    svcctl::status().unwrap_or(svcctl::State::Unknown)
}

/// The last part of an alert ID (what `aba alerts show` needs).
fn id_tail(id: &str) -> &str {
    &id[id.rfind('-').map_or(0, |i| i + 1)..]
}

pub(super) fn run_test() -> anyhow::Result<()> {
    let s = service_state();
    if s != svcctl::State::Running {
        return Err(exitf(format!(
            "the service isn't running ({s}); try `aba doctor --fix`"
        )));
    }
    let st = config::load_state()?;
    let mut target = String::new();
    for pref in ["desktop-passwords", "documents-passwords", "home-passwords"] {
        if let Some(bs) = st.baits.get(pref)
            && bs.status != "retired"
            && !bs.files.is_empty()
        {
            target = bs.files[0].path.clone();
            break;
        }
    }
    if target.is_empty() {
        for bs in st.baits.values() {
            for f in &bs.files {
                if f.audit && bs.status != "retired" {
                    target = f.path.clone();
                }
            }
        }
    }
    if target.is_empty() {
        return Err(exitf("no active baits to test with"));
    }

    let me = std::env::current_exe()?;
    let b = std::fs::read(me)?;

    let mut bait_name = crate::gofs::base(&target);
    for bs in st.baits.values() {
        for f in &bs.files {
            if f.path.eq_ignore_ascii_case(&target) {
                bait_name = bs.name.clone();
            }
        }
    }
    println!();
    println!("{}", ui::banner("safe test"));
    println!();
    println!(
        " {}{}{}",
        ui::PLAIN.render("A harmless copy of ABA in your Temp folder is about to read "),
        ui::BOLD.render(&bait_name),
        ui::PLAIN.render(",")
    );
    println!(" {}", ui::PLAIN.render(WORDS.test_network));
    println!();
    println!(
        " {}{}",
        ui::GOOD.render(ui::ICON_ARR),
        ui::DIM.render(" Running the fake stealer…")
    );

    let mut reader = testreader_windows::start_test_reader(&b, &target)?;
    let res = watch_test(&mut reader);
    reader.close_and_remove();
    res
}

fn watch_test(reader: &mut testreader_windows::TestReader) -> anyhow::Result<()> {
    let pid = reader.pid;
    let tr = engine::TestRequest {
        pid,
        nonce: pid.to_string(),
        since: Some(Local::now()),
        ..Default::default()
    };
    std::fs::write(paths::test_file(), gojson::marshal(&tr)?)?;
    let start = Instant::now();
    let mut found: Option<Alert> = None;
    while start.elapsed() < Duration::from_secs(20) && found.is_none() {
        sleep_ms(200);
        for a in alerts::list(5).unwrap_or_default() {
            if a.test && a.process.as_ref().is_some_and(|p| p.pid == pid) {
                found = Some(a);
            }
        }
    }
    let died = !procinfo::alive(pid, 0);
    reader.close();
    let Some(found) = found else {
        let _ = std::fs::remove_file(paths::test_file());
        println!();
        if died {
            // Not a miss by ABA: there was nothing to catch.
            println!(
                " {} {}",
                ui::BAD.bold(true).render(ui::ICON_BAD),
                ui::PLAIN.render(&format!(
                    "The fake stealer ({}) stopped before it read anything, so there was nothing to catch.",
                    reader.r#as
                ))
            );
            return Err(exitf("test could not run"));
        }
        println!(
            " {} {}",
            ui::BAD.bold(true).render(ui::ICON_BAD),
            ui::PLAIN.render("ABA didn't react within 20 seconds.")
        );
        println!(
            "   {}{}",
            ui::hint("Find out why with", "aba doctor"),
            ui::DIM.render(&format!(", and the log at {}", paths::log_file()))
        );
        return Err(exitf("test failed"));
    };
    println!();
    let mut phone = String::new();
    if let Ok(sec) = config::load_secrets()
        && sec.phone.enabled()
    {
        phone = sec.phone.kind.clone();
    }
    print!("{}", render_test_result(&found, &phone));
    Ok(())
}

/// `aba test-reader`: the fake stealer itself.
fn test_reader(paths_: &[String], beacon: &str, r#do: &str, send: &str) {
    // --beacon: an address to keep in memory, the way a stealer keeps where
    // it sends (for the end-to-end test of the autopsy).
    let held = beacon.as_bytes().to_vec();
    sleep_ms(700); // let `aba test` register our PID
    for (i, p) in paths_.iter().enumerate() {
        if i > 0 {
            sleep_ms(300);
        }
        if i == 1 && !send.is_empty() {
            // --send: what a stealer does with what it read, after the first
            // file and before the next (the bait).
            if let Ok(agent) = crate::httpx::agent(Duration::from_secs(10)) {
                let _ = agent
                    .post(send)
                    .set("Content-Type", "text/plain")
                    .send_string("aba end-to-end test");
            }
        }
        match r#do {
            // What ransomware does: open it to write, not to read, and write
            // over the start of it.
            "overwrite" => {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(p) {
                    use std::io::Write;
                    let _ = f.write_all(b"XXXXXXXXXXXXXXXX");
                }
            }
            "delete" => {
                let _ = std::fs::remove_file(p);
            }
            _ => {
                if let Ok(mut f) = std::fs::File::open(p) {
                    let mut buf = [0u8; 512];
                    let _ = f.read(&mut buf);
                }
            }
        }
    }
    std::thread::sleep(Duration::from_secs(60)); // stay alive so the freeze is real; ABA kills us
    std::hint::black_box(&held);
}

// ---- doctor ----

fn doctor_cmd() -> Command {
    cmd("doctor", "Check that everything is armed (--fix repairs)").bool_flag(
        "fix",
        None,
        "repair what can be repaired (admin)",
        false,
    )
}

fn run_doctor(fix: bool) -> anyhow::Result<()> {
    // Checking the baits means knowing where they are: admin only.
    require_admin()?;
    if fix {
        for d in doctor::fix() {
            println!("{} {d}", ui::GOOD.render(ui::ICON_OK));
        }
        let _ = svcctl::send(Signal::CheckNow);
        println!();
    }
    println!("{}", ui::banner("doctor"));
    println!();
    for r in doctor::run() {
        let icon = match r.level {
            doctor::Level::Ok => ui::GOOD.render(ui::ICON_OK),
            doctor::Level::Note => ui::INFO.render("i"),
            doctor::Level::Warning => ui::WARN.render(ui::ICON_WARN),
            doctor::Level::Problem => ui::BAD.render(ui::ICON_BAD),
        };
        println!(" {icon} {:<17} {}", r.name, r.detail);
        if !r.fix.is_empty() && r.level >= doctor::Level::Warning {
            println!("   {} {}", " ".repeat(17), ui::hint("→", &r.fix));
        }
    }
    Ok(())
}

// ---- learn ----

struct Suggestion {
    rule: IgnoreRule,
    count: i64,
    tier: Tier,
    last: Option<DateTime<Local>>,
}

fn learn_cmd() -> Command {
    cmd("learn", "Trust several of your apps at once")
        .bool_flag("stop", None, "end learning mode now", false)
        .int_flag("extend", "extend (or restart) learning mode by N days", 0)
        .int_flag(
            "days",
            "learning mode for N days from now (0 ends it), as setup asks",
            0,
        )
        .string_flag(
            "trust",
            None,
            "trust these programs (IDs from `aba learn --json`, comma-separated) without the list",
            "",
        )
}

fn run_learn(stop: bool, extend: i64) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    if stop || extend > 0 {
        if stop {
            cfg.learning_until = None;
            println!(
                "{} Learning mode ended. ABA now responds as configured ({}).",
                ui::GOOD.render(ui::ICON_OK),
                cfg.preset_name()
            );
        } else {
            let mut base = Local::now();
            if cfg.learning(base)
                && let Some(u) = cfg.learning_until
            {
                base = u;
            }
            let until = base + chrono::Duration::hours(24 * extend);
            cfg.learning_until = Some(until);
            println!(
                "{} Learning mode until {}",
                ui::GOOD.render(ui::ICON_OK),
                until.format("%a %b %-d %H:%M")
            );
        }
        config::save_config(&cfg)?;
        return install::reload();
    }

    let list = alerts::list(0).unwrap_or_default();
    let mut keys: Vec<String> = Vec::new();
    let mut by_path: HashMap<String, Suggestion> = HashMap::new();
    for a in &list {
        if a.test || !has_program(a) || a.kind != alerts::KIND_READ {
            continue;
        }
        let (r, why) = trust::rule(a);
        if !why.is_empty() {
            continue; // can't be trusted permanently (script host without a command line, a sweep…)
        }
        let key = format!("{}|{}|{}|{}", r.path, r.signer, r.sha256, r.command_line).to_lowercase();
        let s = match by_path.get_mut(&key) {
            Some(s) => {
                for b in &r.baits {
                    if !s.rule.covers_bait(b) {
                        s.rule.baits.push(b.clone());
                    }
                }
                s
            }
            None => {
                keys.push(key.clone());
                by_path.entry(key).or_insert(Suggestion {
                    rule: r,
                    count: 0,
                    tier: a.tier.clone(),
                    last: None,
                })
            }
        };
        if a.tier.rank() > s.tier.rank() {
            s.tier = a.tier.clone();
        }
        s.count += 1;
        if a.time > s.last {
            s.last = a.time;
        }
    }
    let mut sugg: Vec<Suggestion> = Vec::new();
    for k in keys {
        let s = by_path.remove(&k).unwrap();
        let mut ignored = false;
        for x in &cfg.ignore {
            if x.same_program(&s.rule) {
                let mut covered = x.baits.is_empty();
                if !covered {
                    covered = !s.rule.baits.is_empty();
                    for b in &s.rule.baits {
                        covered = covered && x.covers_bait(b);
                    }
                }
                ignored = ignored || covered;
            }
        }
        if !ignored {
            sugg.push(s);
        }
    }
    sugg.sort_by_key(|s| std::cmp::Reverse(s.count));

    println!("{}", ui::banner("learn"));
    println!();
    if cfg.learning(Local::now()) {
        println!(
            "{}",
            ui::WARN.render(&format!(
                "Learning mode: {}. Critical threats are stopped; suspicious ones only alert for now.",
                ui::until(cfg.learning_until)
            ))
        );
    } else {
        println!(
            "{}{}",
            ui::DIM.render("Learning mode is off. "),
            ui::hint("Turn it back on:", "aba learn --extend 3")
        );
    }
    println!();
    if sugg.is_empty() {
        println!(
            "{}",
            ui::DIM.render("No programs to review: nothing new has touched your baits.")
        );
        return Ok(());
    }
    let names = bait_names();
    let mut opts = Vec::new();
    for (i, s) in sugg.iter().enumerate() {
        let mut label = format!(
            "{:<9} {:>3}× {}",
            s.tier.as_str(),
            s.count,
            ui::truncate_middle(&s.rule.path, 70)
        );
        if !s.rule.signer.is_empty() {
            label += &ui::DIM.render(&format!("{}{}", WORDS.signed, s.rule.signer));
        } else {
            label += &ui::BAD.render(WORDS.unsigned);
        }
        label += &ui::FAINTER.render(&format!("  ({})", trust::describe(&s.rule, &names)));
        opts.push(
            ui::option(label, i.to_string())
                .selected(s.tier == config::TIER_INFO && !s.rule.signer.is_empty()),
        );
    }
    if !ui::is_tty() {
        for o in &opts {
            println!("  {}", o.key);
        }
        return Ok(());
    }
    let mut f = ui::Form::new(vec![ui::Group::new(vec![
        ui::Field::multi_select("pick", "Ignore which programs from now on?")
            .description(WORDS.learn_warning)
            .options(opts),
    ])]);
    let res = f.run();
    let pick = f.list("pick");
    if res.is_err() || pick.is_empty() {
        println!("{}", ui::DIM.render("No changes."));
        return Ok(());
    }
    require_admin()?;
    let rules = pick
        .iter()
        .filter_map(|i| i.parse::<usize>().ok())
        .filter_map(|i| sugg.get(i).map(|s| s.rule.clone()))
        .collect();
    add_ignore(rules)
}

// ---- ignore ----

fn ignore_cmd() -> Command {
    cmd("ignore", "Programs you trust to touch baits")
        .rule(Rule::NotRunnable)
        .sub(cmd("list", "Show ignore rules"))
        .sub(
            cmd(
                "add <path-pattern>",
                "Ignore a program (globs: * within a folder, ** across folders)",
            )
            .example(WORDS.ignore_example)
            .rule(Rule::Exact(1))
            .string_flag(
                "signer",
                None,
                "also require this code-signing publisher (recommended)",
                "",
            )
            .string_flag("note", None, "a note for yourself", "")
            .bool_flag(
                "allow-tricks",
                None,
                "also when it reads baits in ways that look like evasion (some backup and security tools do)",
                false,
            ),
        )
        .sub(
            cmd(
                "remove <number | id>",
                "Remove an ignore rule (its number or [id] from `ignore list`)",
            )
            .rule(Rule::Exact(1)),
        )
}

fn run_ignore(m: &ArgMatches) -> anyhow::Result<()> {
    match m.subcommand() {
        Some(("list", _)) => {
            require_admin()?;
            let cfg = config::load_config()?;
            if cfg.ignore.is_empty() {
                println!("{}", ui::DIM.render(WORDS.no_rules));
                return Ok(());
            }
            let names = bait_names();
            for (i, r) in cfg.ignore.iter().enumerate() {
                println!(
                    " {:>2}  {} {} {}",
                    i + 1,
                    r.path,
                    ui::DIM.render(&format!("({})", trust::describe(r, &names))),
                    ui::FAINTER.render(&r.note)
                );
            }
            Ok(())
        }
        Some(("add", sm)) => {
            require_admin()?;
            let pattern = cobra::args(sm)[0].clone();
            let signer = cobra::string(sm, "signer");
            let tricks = cobra::boolean(sm, "allow-tricks");
            let why = tricks_rule_problem(&pattern, &signer, tricks);
            if !why.is_empty() {
                return Err(exitf(why));
            }
            add_ignore(vec![IgnoreRule {
                path: pattern,
                signer,
                note: cobra::string(sm, "note"),
                tricks,
                ..Default::default()
            }])
        }
        Some(("remove", sm)) => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            let arg = cobra::args(sm)[0].clone();
            if arg.len() == 12
                && arg
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            {
                let d = super::closed_hooks::ignore_remove_id(&arg)?;
                println!("{} {d}", ui::GOOD.render(ui::ICON_OK));
                return install::reload();
            }
            let n = match cobra::parse_int_atoi(&arg) {
                Some(n) if n >= 1 && (n as usize) <= cfg.ignore.len() => n as usize,
                _ => return Err(exitf(format!("no rule {arg}"))),
            };
            let r = cfg.ignore.remove(n - 1);
            config::save_config(&cfg)?;
            println!("{} removed {}", ui::GOOD.render(ui::ICON_OK), r.path);
            install::reload()
        }
        _ => Ok(()),
    }
}

/// Says why a rule may not allow evasion-like reads ("" if it may). Such a
/// rule is the one thing that lets a program read baits unseen, so it has to
/// name a program nothing else can pass for: one with a publisher, or one in
/// a folder only administrators can write to.
pub(super) fn tricks_rule_problem(pattern: &str, signer: &str, tricks: bool) -> String {
    if !tricks || !signer.is_empty() {
        return String::new();
    }
    let c = classify::Classifier {
        env: classify::default_env(),
        ..Default::default()
    };
    if c.user_writable(pattern) {
        return WORDS.tricks.to_string();
    }
    String::new()
}

// ---- bait ----

fn bait_cmd() -> Command {
    cmd("bait", "See, add or remove baits")
        .rule(Rule::NotRunnable)
        .sub(cmd("list", "Planted baits and their health"))
        .sub(cmd("catalog", WORDS.catalog_short))
        .sub(
            cmd(
                "show <id>",
                "Print a bait's contents without opening (tripping) it",
            )
            .rule(Rule::Exact(1)),
        )
        .sub(
            cmd(
                "add <path | catalog id>",
                "Turn any file into a bait, or switch on one from the catalog",
            )
            .long(
                "With a path: that file becomes a bait (created with fake passwords if it doesn't exist).\n\
                 With an ID from `aba bait catalog` (e.g. chrome-profile): that bait is planted.",
            )
            .rule(Rule::Exact(1))
            .bool_flag(
                "file",
                None,
                "the argument is a file's path, even if it looks like a catalog ID",
                false,
            ),
        )
        .sub(
            cmd("rename", WORDS.rename_short)
                .long(
                    "ABA is open source, so the names it gives baits are no secret: every install picks its own from what file\n\
                     grabbers look for. This picks again: baits whose name changes are removed and planted under the new one.\n\
                     Baits you added yourself, and fake profiles inside your browsers, stay where they are.",
                )
                .rule(Rule::NoArgs),
        )
        .sub(super::closed::bait_replant_cmd())
        .sub(cmd("remove <id>", "Remove a bait").rule(Rule::Exact(1)))
}

fn run_bait(m: &ArgMatches) -> anyhow::Result<()> {
    let Some((name, sm)) = m.subcommand() else {
        return Ok(());
    };
    let arg = cobra::args(sm).first().cloned().unwrap_or_default();
    match name {
        "list" => bait_list(),
        "catalog" => bait_catalog(),
        "show" => bait_show(&arg),
        "add" => bait_add(&arg, cobra::boolean(sm, "file")),
        "replant" => super::closed::bait_replant(&arg),
        "rename" => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            let d = install::rename_baits(&mut cfg)?;
            println!(
                "{} {d}. {}",
                ui::GOOD.render(ui::ICON_OK),
                ui::hint("See them:", "aba bait list")
            );
            install::reload()
        }
        "remove" => bait_remove(&arg),
        _ => Ok(()),
    }
}

fn bait_list() -> anyhow::Result<()> {
    require_admin()?;
    let st = config::load_state()?;
    for (id, bs) in &st.baits {
        let status = match bs.status.as_str() {
            "retired" => ui::DIM.render("retired"),
            "error" | "missing" => ui::BAD.render(&bs.status),
            _ => ui::GOOD.render(&bs.status),
        };
        println!(" {id:<20} {status:<8} {}", bs.name);
        for f in &bs.files {
            if f.audit {
                println!("   {}", ui::FAINTER.render(&f.path));
            }
        }
    }
    println!(
        "\n{}",
        ui::hint("View one without tripping it:", "aba bait show <id>")
    );
    Ok(())
}

fn bait_catalog() -> anyhow::Result<()> {
    if service_state() != svcctl::State::NotInstalled {
        require_admin()?; // which ones are planted is admin-only
    }
    let u = match config::load_config() {
        Ok(cfg) => cfg.user,
        Err(_) => install::current_user()?,
    };
    let mut ours = HashSet::new();
    if let Ok(st) = config::load_state() {
        ours.extend(st.baits.into_keys());
    }
    let plan = baits::plan(&u, &ours);
    for cat in baits::categories() {
        println!("{}", ui::heading(&cat));
        for a in &plan {
            if a.spec.category != cat {
                continue;
            }
            let mut mark = ui::GOOD.render(ui::ICON_OK);
            let mut extra = ui::DIM.render(&a.spec.description);
            if ours.contains(&a.spec.id) {
                mark = ui::GOOD.render("●");
            } else if !a.available {
                mark = ui::FAINTER.render("–");
                extra = ui::FAINTER.render(&a.reason);
            }
            println!(" {mark} {:<20} {}\n   {extra}", a.spec.id, a.spec.name);
        }
    }
    println!(
        "\n{}    {}",
        ui::DIM.render("● planted  ✓ available  – not suitable here"),
        ui::hint("Change:", "aba configure")
    );
    Ok(())
}

fn bait_show(id: &str) -> anyhow::Result<()> {
    require_admin()?;
    let st = config::load_state()?;
    let Some(bs) = st.baits.get(id) else {
        return Err(exitf(format!(
            "no bait {} (see `aba bait list`)",
            cobra::go_quote(id)
        )));
    };
    for f in &bs.files {
        println!("{}", ui::heading(&f.path));
        if !f.text.is_empty() {
            println!("{}", f.text.replace("\r\n", "\n"));
        } else {
            println!("{}", ui::DIM.render(&format!("(binary, {} bytes)", f.size)));
        }
    }
    Ok(())
}

/// Go's filepath.Abs.
fn abs(p: &str) -> String {
    if std::path::Path::new(p).is_absolute() {
        return paths::clean_lexical(p);
    }
    let cwd = std::env::current_dir()
        .map(|d| d.to_string_lossy().into_owned())
        .unwrap_or_default();
    paths::join(&[&cwd, p])
}

fn bait_add(arg: &str, file: bool) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    if let Some(spec) = baits::by_id(arg).filter(|_| !file) {
        install::add_catalog_bait(&mut cfg, &spec.id)?;
        let d = install::sync_baits(&cfg)?;
        println!(
            "{} planted: {}. {}",
            ui::GOOD.render(ui::ICON_OK),
            spec.name,
            ui::DIM.render(&d)
        );
        return install::reload();
    }
    let p = abs(arg);
    let id = install::custom_id(&p);
    if cfg.baits.iter().any(|b| b.id == id) {
        return Err(exitf(format!("{p} is already a bait")));
    }
    cfg.baits.push(config::BaitConfig {
        id: id.clone(),
        path: p.clone(),
    });
    config::save_config(&cfg)?;
    let d = install::sync_baits(&cfg)?;
    println!(
        "{} {p} is now a bait ({id}). {}",
        ui::GOOD.render(ui::ICON_OK),
        ui::DIM.render(&d)
    );
    install::reload()
}

/// Go's time.RFC3339Nano, in UTC.
fn rfc3339_nano(t: DateTime<Utc>) -> String {
    gojson::format_time(&t)
}

fn bait_remove(id: &str) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let keep: Vec<config::BaitConfig> = cfg.baits.iter().filter(|b| b.id != id).cloned().collect();
    let st = config::load_state().ok();
    if keep.len() == cfg.baits.len() {
        // Not selected any more, but still planted: an earlier removal
        // couldn't delete it (see plantBaits). Syncing tries again.
        if !st.as_ref().is_some_and(|st| st.baits.contains_key(id)) {
            return Err(exitf(format!("no bait {}", cobra::go_quote(id))));
        }
    }
    // the files ABA made for it, to check afterwards
    let planted: Vec<config::BaitFile> = st
        .as_ref()
        .and_then(|st| st.baits.get(id))
        .map(|b| b.files.iter().filter(|f| f.created).cloned().collect())
        .unwrap_or_default();
    cfg.baits = keep;
    config::save_config(&cfg)?;
    let res = install::sync_baits(&cfg);
    // The service re-reads the baits either way: anything the sync did
    // change, it has to know about.
    let rerr = install::reload();
    res?;
    rerr?;
    println!("{} removed {id}", ui::GOOD.render(ui::ICON_OK));
    // ABA only deletes a file it made if it's still exactly as it left it
    // (else a real app may have moved in): say so when one stays.
    for f in planted {
        let Ok(fi) = std::fs::metadata(&f.path) else {
            continue;
        };
        let mod_time: Option<DateTime<Utc>> = fi.modified().ok().map(DateTime::<Utc>::from);
        let ours = f.mod_time.map(|t| t.with_timezone(&Utc));
        let mut why = "it's still there".to_string();
        if fi.len() as i64 != f.size || mod_time != ours {
            why = format!(
                "it changed after ABA made it, so it may be something else's now ({} bytes, written {}; ABA's was {} bytes, written {})",
                fi.len(),
                mod_time.map(rfc3339_nano).unwrap_or_default(),
                f.size,
                ours.map(rfc3339_nano)
                    .unwrap_or_else(|| "0001-01-01T00:00:00Z".into())
            );
        }
        println!(
            " {} {}",
            ui::WARN.render("!"),
            ui::PLAIN.render(&format!(
                "left {} in place: {why}. Delete it yourself if it's not yours.",
                f.path
            ))
        );
    }
    Ok(())
}

// ---- phone ----

pub(super) fn phone_test() -> anyhow::Result<()> {
    require_admin()?;
    let sec = config::load_secrets()?;
    if !sec.phone.enabled() {
        return Err(exitf(
            "phone alerts are off; set them up with `aba configure`",
        ));
    }
    let cache = config::load_state()
        .map(|st| st.dial_cache)
        .unwrap_or_default();
    let snd = notify::new_sender(sec.phone.clone(), notify::new_dial_cache(cache));
    crate::httpx::with_deadline(None, Duration::from_secs(30), |c| {
        snd.send(
            c,
            notify::Message {
                title: "A Better Antivirus test alert".into(),
                body: "If you can read this, phone alerts work.".into(),
                priority: 3,
            },
        )
    })?;
    println!(
        "{} Sent via {}",
        ui::GOOD.render(ui::ICON_OK),
        sec.phone.describe()
    );
    Ok(())
}

// ---- notify (runs in the user's session, started by the service) ----

fn run_notify(args: &[String], demo: bool) -> anyhow::Result<()> {
    if demo {
        // Preview the alert UI with fake data; the buttons do nothing.
        let a = demo_alert();
        notify::toast(&format!("ABA: {}", a.title), &a.summary);
        notify::show_popup(&a, "");
        return Ok(());
    }
    // Started by the service, the alert arrives on standard input (ABA's
    // alert files are for administrators only; this runs as you). Given an ID
    // instead, it's read from the files: that takes admin rights.
    let mut env = notify::Envelope::default();
    if args.len() == 1 {
        env.alert = Some(alerts::load(&args[0])?);
    } else {
        let mut b = Vec::new();
        let read = std::io::stdin().take(4 << 20).read_to_end(&mut b);
        match (read, serde_json::from_slice::<notify::Envelope>(&b)) {
            (Ok(_), Ok(e)) if e.alert.is_some() || e.learning_ended => env = e,
            _ => return Err(exitf("usage: aba notify <alert-id>")),
        }
    }
    if env.learning_ended {
        let mut body =
            "From now on suspicious programs get the full response, not just critical ones."
                .to_string();
        if env.trusted > 0 {
            body += &format!(" {} program(s) you trusted stay allowed.", env.trusted);
        }
        body += " Caught something of yours? Click \"It's mine\" on the alert.";
        notify::toast("ABA: learning mode is over", &body);
        std::thread::sleep(Duration::from_secs(3));
        return Ok(());
    }
    let Some(a) = env.alert else {
        return Ok(());
    };
    if env.autopsy
        && let Some(ap) = &a.autopsy
    {
        let mut title = format!("ABA: what {} had already opened", a.exe_name());
        if ap.sent == alerts::SENT_NOTHING {
            title = format!("ABA: {} was stopped before it sent anything", a.exe_name());
        }
        notify::toast(&title, &ap.headline);
        notify::show_autopsy(&a);
        return Ok(());
    }
    notify::toast(&format!("ABA: {}", a.title), &a.summary);
    // Info is just noted. Everything else (learning alerts included) gets the
    // popup, so marking an app as yours is one click.
    let quiet = !a.test && a.tier == config::TIER_INFO;
    if quiet {
        std::thread::sleep(Duration::from_secs(3)); // let the toast process start before we exit
        return Ok(());
    }
    let mut cli = paths::installed_cli();
    if std::fs::metadata(&cli).is_err() {
        cli = std::env::current_exe()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default();
    }
    notify::show_popup(&a, &cli);
    Ok(())
}

fn demo_alert() -> Alert {
    let mut a = Alert {
        id: "DEMO".into(),
        time: Some(Local::now()),
        kind: alerts::KIND_READ.into(),
        tier: config::TIER_CRITICAL,
        title: WORDS.demo_title.into(),
        summary: WORDS.demo_summary.into(),
        baits: vec![alerts::BaitHit {
            name: "passwords.txt on the Desktop".into(),
            path: WORDS.demo_bait.into(),
            access: "read".into(),
            time: Some(Local::now()),
            ..Default::default()
        }],
        process: Some(alerts::Process {
            pid: 4242,
            image: WORDS.demo_image.into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(config::ACTION_FREEZE, None, "1 process(es) frozen");
    a.add_action(config::ACTION_BLOCK_PROGRAM, None, "");
    a
}

// ---- instant freeze ----

fn run_instant(args: &[String]) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let Some(arg) = args.first() else {
        let state = if cfg.instant_freeze {
            ui::GOOD.render("on")
        } else {
            ui::BAD.render("off")
        };
        println!(
            "Instant freeze is {state}.  {}",
            ui::hint("Change:", "aba instant on|off")
        );
        return Ok(());
    };
    match arg.to_lowercase().as_str() {
        "on" => cfg.instant_freeze = true,
        "off" => cfg.instant_freeze = false,
        _ => return Err(exitf("use `aba instant on` or `aba instant off`")),
    }
    config::save_config(&cfg)?;
    println!("{} Instant freeze {arg}", ui::GOOD.render(ui::ICON_OK));
    install::reload()
}

// ---- clipboard bait ----

fn clipboard_cmd() -> Command {
    cmd(
        "clipboard [on|off|test]",
        "Detect clippers with a fake wallet address on the clipboard",
    )
    .long(
        "Clippers are malware that swap a crypto wallet address you copied for the attacker's, so\n\
         the money you send goes to them. With this on, while nobody is using the PC, ABA now and\n\
         then puts a bait wallet address on the clipboard for a few seconds and watches it. If a\n\
         program swaps it, that program is a clipper: it's frozen, cut off and you're alerted.\n\n\
         Your clipboard is put back right after. The bait never shows up in clipboard history.\n\
         It is a real address that ABA made and holds the key to, so a clipper that checks\n\
         addresses can't tell it apart, and nothing sent to it would be lost (`aba clipboard key`).\n\
         Plain text on the clipboard is saved and put back; while it holds anything else (files,\n\
         pictures), no bait.",
    )
    .rule(Rule::Max(1))
    .sub(
        cmd(
            "key <address>",
            "The private key of a bait address, should anything ever be sent to one",
        )
        .rule(Rule::Exact(1)),
    )
    .sub(
        cmd("test", "Watch it catch a harmless fake clipper")
            .long(
                "Starts a harmless fake clipper from your Temp folder and has ABA put a bait out right away,\n\
                 instead of waiting until nobody is using the PC. Don't touch the mouse or keyboard for a few\n\
                 seconds while it runs. Your clipboard is put back afterwards.",
            )
            .rule(Rule::NoArgs),
    )
}

fn run_clipboard(m: &ArgMatches) -> anyhow::Result<()> {
    match m.subcommand() {
        Some(("key", sm)) => {
            require_admin()?;
            return clipboard_key(&cobra::args(sm)[0]);
        }
        Some(("test", _)) => {
            require_admin()?;
            return clipguard_windows::run_clipboard_test();
        }
        _ => {}
    }
    require_admin()?;
    let mut cfg = config::load_config()?;
    let args = cobra::args(m);
    let Some(arg) = args.first() else {
        let state = if cfg.clipboard_bait {
            ui::GOOD.render("on")
        } else {
            ui::BAD.render("off")
        };
        println!(
            "The clipboard bait is {state}.  {}",
            ui::hint("Change:", "aba clipboard on|off")
        );
        return Ok(());
    };
    match arg.to_lowercase().as_str() {
        "on" => cfg.clipboard_bait = true,
        "off" => cfg.clipboard_bait = false,
        _ => return Err(exitf("use `aba clipboard on` or `aba clipboard off`")),
    }
    config::save_config(&cfg)?;
    println!(
        "{} Clipboard bait {}",
        ui::GOOD.render(ui::ICON_OK),
        arg.to_lowercase()
    );
    install::reload()
}

/// `aba clipboard key <address>`.
fn clipboard_key(address: &str) -> anyhow::Result<()> {
    let dir = paths::data_dir();
    let Some((c, i, at)) = clipbait::lookup(&dir, address) else {
        return Err(exitf(format!(
            "{address} isn't an address ABA put out as a bait"
        )));
    };
    let sec = config::load_secrets()?;
    let k = clipbait::keys_from_seed(&sec.clipboard_seed, &dir, |_| {});
    let Some(k) = k.filter(|k| k.address(&c, i) == address) else {
        return Err(exitf(format!(
            "ABA put {address} out, but its key can't be made again (was ABA reinstalled since?)"
        )));
    };
    let how = match c.as_str() {
        "bitcoin" => "a Bitcoin wallet: import it as a private key (WIF), legacy address",
        "bitcoin-segwit" => {
            "a Bitcoin wallet: import it as a private key (WIF), native segwit (p2wpkh) address"
        }
        "ethereum" => "an Ethereum wallet (MetaMask and the like): import it as a private key",
        "tron" => "a Tron wallet (TronLink and the like): import it as a private key",
        _ => "",
    };
    let at = at.map_or_else(
        || "1 Jan 0001 00:00".to_string(),
        |t| t.format("%-d %b %Y %H:%M").to_string(),
    );
    println!();
    println!(
        " {}{}{}",
        ui::PLAIN.render("Bait address "),
        ui::BOLD.render(address),
        ui::DIM.render(&format!(" ({}, put out {at})", c.as_str()))
    );
    println!(
        " {}{}",
        ui::PLAIN.render("Private key  "),
        ui::CODE.render(&k.private_text(&c, i))
    );
    println!();
    println!(
        " {}",
        ui::DIM.render(&format!(
            "To get anything sent to it back, use it in {how}."
        ))
    );
    println!(
        " {}",
        ui::DIM.render("Anyone with this key can take what's there: don't share it.")
    );
    Ok(())
}

/// The verdict of the test alert in a few words.
fn test_reason(a: &Alert) -> String {
    let mut r = a.summary.clone();
    if let Some(first) = a.verdict.reasons.first() {
        r = first.clone();
    }
    if let Some(i) = r.find(" (")
        && i > 0
        && let Some(j) = r[i..].find(')')
        && j > 0
    {
        r = format!("{}{}", &r[..i], &r[i + j + 1..]);
    }
    r
}

/// What `aba test` prints once ABA has reacted.
pub(super) fn render_test_result(found: &Alert, phone_kind: &str) -> String {
    let mut rows: Vec<[String; 3]> = vec![[
        String::new(),
        "Caught".into(),
        ui::tier_word(&found.tier) + &ui::DIM.render(&format!(": {}", test_reason(found))),
    ]];
    let ms = ui::GOOD
        .bold(true)
        .render(&format!("{} ms", found.latency_ms));
    if found.did(&config::ACTION_FREEZE) && found.instant {
        rows.push([
            String::new(),
            "Frozen".into(),
            ms + &ui::DIM.render(" after it opened the bait, before it could read a byte"),
        ]);
    } else if found.did(&config::ACTION_FREEZE) {
        rows.push([
            String::new(),
            "Frozen".into(),
            ms + &ui::DIM.render(" after the read"),
        ]);
    } else {
        rows.push([
            "x".into(),
            "Not frozen".into(),
            ui::DIM.render("see the alert for why"),
        ]);
    }
    let mut alert = "popup on your desktop".to_string();
    if !phone_kind.is_empty() {
        alert += &format!(", and your phone ({phone_kind})");
    }
    rows.push([String::new(), "Alerted".into(), ui::DIM.render(&alert)]);
    rows.push([
        String::new(),
        "Cleaned up".into(),
        ui::DIM.render("the fake stealer was killed and deleted"),
    ]);
    let mut b = String::new();
    for r in rows {
        let mark = if r[0] == "x" {
            ui::BAD.bold(true).render(ui::ICON_BAD)
        } else {
            ui::GOOD.bold(true).render(ui::ICON_OK)
        };
        b += &format!(
            " {mark} {} {}\n",
            ui::PLAIN.render(&format!("{:<11}", r[1])),
            r[2]
        );
    }
    b += &format!(
        "\n {}{}{}\n",
        ui::PLAIN.render("That's what happens to a real one."),
        ui::DIM.render(" Everything ABA saw: "),
        ui::CODE.render(&format!("aba alerts show {}", id_tail(&found.id)))
    );
    b
}
