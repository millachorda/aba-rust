//! A caught program's full report as a page in the web browser (`aba
//! report`), and every report, newest first (`aba reports`, the Start
//! menu's "ABA reports"). What the page says is `aba autopsy`'s report; how
//! it gets to the browser without a copy being left anywhere is module
//! report.

use std::io::Write;
use std::sync::atomic::Ordering;

use anyhow::bail;
use clap::{Arg, ArgAction, ArgMatches, Command};

use super::elevate::NO_PAUSE;
use super::elevate_windows::require_admin_quietly;
use crate::ui::{DIM, WARN};
use crate::{alerts, report};

/// whyAdmin is what the reports need administrator rights for, in words.
const WHY_ADMIN: &str = "ABA's reports name its bait files, so only administrators can open them.";

fn no_browser_flag() -> Arg {
    Arg::new("no-browser")
        .long("no-browser")
        .action(ArgAction::SetTrue)
        .help("don't open the browser: print the page's one-time address instead")
}

/// `aba report <alert-id>` and `aba reports` (Go reportCmd, reportsCmd).
pub(super) fn commands() -> Vec<Command> {
    vec![
        Command::new("report")
            .about("A caught program's full report, as a page in your web browser")
            .long_about(
                "Opens everything ABA found about a program it caught (the same as `aba autopsy`) as a page in your\n\
                 web browser: what it opened of yours, where it sent it, what it left behind, and what to do.\n\n\
                 The page isn't saved anywhere: your browser gets it once, from this computer only. To see it again,\n\
                 open it again (or `aba reports` for all of them).",
            )
            .arg(Arg::new("alert-id").value_name("alert-id").required(true))
            .arg(no_browser_flag()),
        Command::new("reports")
            .about("Every caught program's report, newest first, in your web browser")
            .long_about(
                "Opens the list of ABA's reports in your web browser, newest first: pick one to see it whole.\n\
                 On Windows, the Start menu's \"ABA\" (the app) or \"ABA reports\" opens the same list. The page isn't saved anywhere.",
            )
            .arg(no_browser_flag()),
    ]
}

/// Runs `name` with its own matches m; None when it isn't one of these.
pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "report" => report_cmd(m),
        "reports" => reports_cmd(m),
        _ => return None,
    })
}

fn report_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin_quietly(WHY_ADMIN)?;
    let id = m.get_one::<String>("alert-id").map_or("", String::as_str);
    let a = alerts::load(id)?;
    if a.autopsy.is_none() {
        bail!(
            "alert {id} has no report: ABA writes one when it catches a program and looks into what it did (see `aba alerts show {id}`)"
        );
    }
    show_page(report::page(&a), super::cobra::boolean(m, "no-browser"))
}

fn reports_cmd(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin_quietly(WHY_ADMIN)?;
    let list = alerts::list(0)?;
    show_page(report::index(&list), super::cobra::boolean(m, "no-browser"))
}

/// showPage hands page to the browser once and waits until it has it.
pub(super) fn show_page(page: Vec<u8>, no_browser: bool) -> anyhow::Result<()> {
    show_page_to(&mut std::io::stdout(), page, no_browser, report::open)
}

/// show_page writing to w, with the browser swapped (Go swaps os.Stdout in
/// its test).
fn show_page_to(
    w: &mut impl Write,
    page: Vec<u8>,
    no_browser: bool,
    open: impl FnOnce(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let o = report::serve(page)?; // dropping it closes it (Go: defer o.Close())
    let minutes = report::OPEN_TIME.as_secs() / 60;
    if no_browser {
        writeln!(w, "{}", o.url)?;
        writeln!(
            w,
            "{}",
            DIM.render(&format!(
                "Open that address in your web browser within {minutes} minutes. It works once, on this computer only."
            ))
        )?;
    } else {
        writeln!(w, "{}", DIM.render("Opening it in your web browser…"))?;
        if let Err(e) = open(&o.url) {
            writeln!(
                w,
                "{}\n{}",
                WARN.render(&format!(
                    "Couldn't open the browser ({e:#}). Open this address in it yourself:"
                )),
                o.url
            )?;
        }
    }
    w.flush()?;
    if let Err(e) = o.wait(report::OPEN_TIME) {
        if e.downcast_ref::<report::ErrNotOpened>().is_some() {
            bail!(
                "the browser didn't pick the page up in {minutes} minutes; it's no longer served. Run this again to open it"
            );
        }
        return Err(e);
    }
    NO_PAUSE.store(true, Ordering::SeqCst);
    Ok(())
}

#[cfg(test)]
#[path = "report_test.rs"]
mod report_test;
