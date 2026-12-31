//! After a catch: what the caught program had already done (`aba autopsy`),
//! what can be shared about it (`aba export-ioc`), and the flight recorder
//! that makes the first possible (`aba recorder`).

use anyhow::{Context, bail};
use chrono::{DateTime, Local};
use clap::{Arg, ArgAction, ArgMatches, Command};

use super::elevate_windows::require_admin;
use crate::alerts::{self, Alert};
use crate::config::{self, ACTION_FREEZE, TIER_CRITICAL};
use crate::ui::{self, BAD, BOLD, DIM, GOOD, ICON_OK, WARN};
use crate::{autopsy, baits, install, procinfo};

/// `aba autopsy`, `aba export-ioc` and `aba recorder` (Go autopsyCmd,
/// exportIOCCmd, recorderCmd).
pub(super) fn commands() -> Vec<Command> {
    vec![
        Command::new("autopsy")
            .about("Did it take your real data? Everything ABA found about a caught program")
            .long_about(
                "Shows what ABA found out about a program it caught, while it was frozen: which of your real\n\
                 passwords, cookies, wallets and keys it had opened (from the flight recorder), what it has open,\n\
                 what it staged, and where it was sending. ABA does this by itself a moment after every catch.\n\n\
                 --now looks into the program again from here (if it's still frozen), without the flight\n\
                 recorder and the network record, which only the service has.",
            )
            .arg(Arg::new("alert-id").value_name("alert-id").required(true))
            .arg(
                Arg::new("now")
                    .long("now")
                    .action(ArgAction::SetTrue)
                    .help("look into the program again from here, if it's still frozen"),
            ),
        Command::new("export-ioc")
            .about("Write a file of what's safe to share about a caught program")
            .long_about(
                "Writes a local file with the caught program's fingerprint (SHA-256, file name, where it was, with your\n\
                 home folder written as ~), where it was sending (bot tokens, webhooks, addresses in its own file,\n\
                 connections), and the attacker's wallet when a clipper was caught. Nothing of yours: no file contents,\n\
                 no memory, no user name, no addresses that could be from your own data.\n\n\
                 Nothing is sent anywhere. Sharing the file (with your antivirus vendor, a CERT, abuse desks) is up to you.",
            )
            .arg(Arg::new("alert-id").value_name("alert-id").required(true))
            .arg(
                Arg::new("output")
                    .short('o')
                    .long("output")
                    .value_name("string")
                    .default_value("")
                    .hide_default_value(true)
                    .help("where to write it (default: aba-ioc-<alert id>.json here)"),
            )
            .arg(
                Arg::new("downloads")
                    .long("downloads")
                    .action(ArgAction::SetTrue)
                    .help("write it to the protected person's Downloads folder, under a new name (never over a file)"),
            ),
        Command::new("recorder")
            .about("Note who opens your real passwords, cookies and keys, for after a catch")
            .long_about(
                "The flight recorder quietly notes which program opens your real browser data, wallets and keys,\n\
                 and keeps that in memory. It never alerts on its own: after ABA catches a stealer, it's how ABA\n\
                 can tell whether the stealer had already been at the real thing. On unless you switch it off.",
            )
            .arg(Arg::new("state").value_name("on|off")),
    ]
}

/// Runs `name` with its own matches m; None when it isn't one of these.
pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "autopsy" => autopsy_cmd(m),
        "export-ioc" => export_ioc_cmd(m),
        "recorder" => recorder_cmd(m),
        _ => return None,
    })
}

fn arg<'a>(m: &'a ArgMatches, id: &str) -> &'a str {
    m.get_one::<String>(id).map_or("", String::as_str)
}

fn autopsy_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let id = arg(m, "alert-id");
    let mut a = alerts::load(id)?;
    if super::cobra::boolean(m, "now") {
        let cfg = config::load_config().ok();
        let st = config::load_state().ok();
        let cs = autopsy::case_from(&a, cfg.as_ref(), st.as_ref())?;
        if cs.frozen.is_empty() && !procinfo::alive(cs.pid, 0) {
            bail!(
                "the program of this alert isn't running any more: there's nothing left to look into"
            );
        }
        println!(
            "{}",
            DIM.render("Looking into it (this can take a few seconds)…")
        );
        let hooks = autopsy::system_hooks(cfg.as_ref().is_none_or(|c| !c.no_memory_image));
        let ap = autopsy::run(cs, &hooks);
        a = alerts::update(&a.id, move |x| x.autopsy = Some(ap))?;
    }
    let Some(ap) = &a.autopsy else {
        println!("{}", DIM.render("No autopsy for this alert."));
        if a.process.is_none() {
            println!("{}", DIM.render("It isn't about a program."));
        } else if a.tier != TIER_CRITICAL && !a.did(&ACTION_FREEZE) {
            println!(
                "{}",
                DIM.render(
                    "ABA looks into programs it caught as stealers, and anything it froze; this one was only noted."
                )
            );
        } else {
            println!(
                "{}",
                ui::hint("If it's still frozen:", &format!("aba autopsy {id} --now"))
            );
        }
        return Ok(());
    };
    if ap.finished.is_none() {
        println!(
            "{}",
            WARN.render("The autopsy is still running; this is what it has so far.")
        );
    }
    print_autopsy(&a);
    Ok(())
}

/// Go's "Mon Jan 2 2006, 15:04:05".
fn when(t: Option<DateTime<Local>>) -> String {
    // shortcut: Go's zero time prints in UTC here, not the local zone's LMT; alerts always have a time.
    t.map_or_else(
        || "Mon Jan 1 0001, 00:00:00".to_string(),
        |t| t.format("%a %b %-d %Y, %H:%M:%S").to_string(),
    )
}

/// Prints an alert's autopsy report, section by section.
pub(super) fn print_autopsy(a: &Alert) {
    let w = ui::width().saturating_sub(4);
    println!("\n{}", BOLD.render(&a.title));
    println!(
        "{}",
        DIM.render(&format!("{}  ·  alert {}", when(a.time), a.id))
    );
    for (i, s) in autopsy::render(a).iter().enumerate() {
        println!("{}", ui::heading(&s.title));
        for (j, l) in s.lines.iter().enumerate() {
            let text = if i == 0 && j == 0 {
                match autopsy::tone(a.autopsy.as_ref()) {
                    "bad" => BAD.render(l),
                    "good" => GOOD.render(l),
                    _ => WARN.render(l), // it read, but nothing left; or can't tell
                }
            } else {
                l.clone()
            };
            println!("{}", indent_wrap(&text, w));
        }
    }
    println!();
}

/// indentWrap wraps a line to w columns, two spaces in. Like Go, it counts
/// bytes (colour codes included), not cells.
pub(super) fn indent_wrap(s: &str, w: usize) -> String {
    let w = w.max(20);
    let mut out: Vec<String> = Vec::new();
    for para in s.split('\n') {
        let mut line = String::new();
        for word in para.split_whitespace() {
            if !line.is_empty() && line.len() + 1 + word.len() > w {
                out.push(format!("  {line}"));
                line = word.to_string();
                continue;
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(word);
        }
        out.push(format!("  {line}"));
    }
    out.join("\n")
}

fn export_ioc_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let a = alerts::load(arg(m, "alert-id"))?;
    if a.process.is_none()
        && a.autopsy
            .as_ref()
            .is_none_or(|x| x.attacker_wallet.is_empty())
    {
        bail!("this alert isn't about a program: there's nothing to share");
    }
    let home = config::load_config()
        .map(|c| c.user.profile)
        .unwrap_or_default();
    let b = autopsy::marshal_ioc(&autopsy::make_ioc(&a, &home))?;
    let mut out = arg(m, "output").to_string();
    let abs = if m.get_flag("downloads") {
        if !out.is_empty() {
            bail!("--downloads and --output: one or the other");
        }
        super::closed_hooks::write_new(
            &baits::downloads(&config::load_config()?.user),
            &format!("aba-ioc-{}", a.id),
            ".json",
            &b,
        )?
    } else {
        if out.is_empty() {
            out = format!("aba-ioc-{}.json", a.id);
        }
        std::fs::write(&out, &b).with_context(|| format!("open {out}"))?;
        std::path::absolute(&out)
            .map(|p| p.display().to_string())
            .unwrap_or_default()
    };
    super::json::set_details("path", &abs);
    super::json::set_details(
        "ioc",
        serde_json::from_slice::<serde_json::Value>(&b).unwrap_or_default(),
    );
    println!("{} Wrote {abs}", GOOD.render(ICON_OK));
    println!(
        "{}",
        DIM.render(
            "It holds the program's fingerprint and where it was sending, nothing of yours. Nothing was uploaded: share it only if you choose to."
        )
    );
    if a.autopsy.is_none() {
        println!(
            "{}",
            DIM.render("(This alert has no autopsy, so only its connections are in it.)")
        );
    }
    Ok(())
}

fn recorder_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let Some(state) = m.get_one::<String>("state") else {
        let st = if cfg.no_recorder {
            BAD.render("off")
        } else {
            GOOD.render("on")
        };
        println!(
            "The flight recorder is {st}.  {}",
            ui::hint("Change:", "aba recorder on|off")
        );
        return Ok(());
    };
    match state.to_lowercase().as_str() {
        "on" => cfg.no_recorder = false,
        "off" => cfg.no_recorder = true,
        _ => bail!("use `aba recorder on` or `aba recorder off`"),
    }
    config::save_config(&cfg)?;
    println!("{} Flight recorder {state}", GOOD.render(ICON_OK));
    install::reload()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indent_wrap_wraps_two_spaces_in() {
        let s = "one two three four five six seven eight nine ten eleven twelve";
        assert_eq!(
            indent_wrap(s, 20),
            "  one two three four\n  five six seven eight\n  nine ten eleven\n  twelve"
        );
        assert_eq!(indent_wrap("a\n\nb", 5), "  a\n  \n  b", "w below 20 is 20");
    }

    #[test]
    fn when_is_go_layout() {
        use chrono::TimeZone;
        let t = Local.with_ymd_and_hms(2026, 3, 5, 7, 8, 9).unwrap();
        assert_eq!(when(Some(t)), "Thu Mar 5 2026, 07:08:09");
    }

    #[test]
    fn commands_parse_like_cobra() {
        let root = Command::new("aba").subcommands(commands());
        let m = root
            .clone()
            .try_get_matches_from(["aba", "export-ioc", "x", "-o", "f.json"])
            .unwrap();
        let (_, sub) = m.subcommand().unwrap();
        assert_eq!(arg(sub, "alert-id"), "x");
        assert_eq!(arg(sub, "output"), "f.json");
        let m = root
            .clone()
            .try_get_matches_from(["aba", "export-ioc", "x"])
            .unwrap();
        assert_eq!(arg(m.subcommand().unwrap().1, "output"), "");
        assert!(
            root.clone()
                .try_get_matches_from(["aba", "autopsy"])
                .is_err()
        );
        assert!(
            root.clone()
                .try_get_matches_from(["aba", "recorder", "on", "off"])
                .is_err()
        );
        let m = root.try_get_matches_from(["aba", "recorder"]).unwrap();
        assert!(
            m.subcommand()
                .unwrap()
                .1
                .get_one::<String>("state")
                .is_none()
        );
    }
}
