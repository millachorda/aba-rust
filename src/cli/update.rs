//! `aba update` (Go: update.go).

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::Local;
use clap::{ArgMatches, Command};

use super::cobra::{self, CmdExt, cmd};
use super::elevate_windows::require_admin;
use super::{confirm, version};
use crate::install::Step;
use crate::{config, install, logx, paths, ui, update};

pub(super) fn commands() -> Vec<Command> {
    vec![
        cmd("update", "Install the latest signed version")
            .long(
                "Checks update.abetterantivirus.com for a newer release. Updates are only installed if the release is signed\n\
                 with A Better Antivirus' release key and the download matches its signed checksum.\n\
                 Automatic updates can be turned on or off with `aba configure`.\n\
                 `aba update channel beta` also takes betas, a few days before everyone else.",
            )
            .example("  aba update\n  aba update --check\n  aba update channel beta")
            .sub(super::closed::update_auto_cmd())
            .sub(super::closed::update_channel_cmd())
            .bool_flag("check", None, "only check, don't install", false)
            .bool_flag("yes", Some('y'), "don't ask for confirmation", false)
            // Run by the service, as the new (already verified) binary: it
            // stops the service, swaps the files and starts the new version.
            .sub(
                cmd("apply", "")
                    .hidden()
                    .string_flag("file", None, "verified update to install", "")
                    .string_flag("from", None, "version being replaced", ""),
            ),
    ]
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    if name != "update" {
        return None;
    }
    Some(match m.subcommand() {
        Some(("apply", sm)) => apply(&cobra::string(sm, "file"), &cobra::string(sm, "from")),
        Some((sub @ ("auto" | "channel"), sm)) => super::closed::run_update_sub(sub, sm),
        _ => run_update(
            cobra::boolean(m, "check"),
            cobra::boolean(m, "yes") || super::json::yes(),
        ),
    })
}

fn auto_line(cfg: Option<&config::Config>) {
    let Some(cfg) = cfg else {
        return;
    };
    if cfg.auto_update {
        println!("{}", ui::DIM.render("Automatic updates are on."));
    } else {
        println!(
            "{}{}",
            ui::DIM.render("Automatic updates are off. Turn them on with "),
            ui::CODE.render("aba configure")
        );
    }
}

fn run_update(check: bool, yes: bool) -> anyhow::Result<()> {
    if !check {
        require_admin()?;
    }
    crate::httpx::with_deadline(None, Duration::from_secs(15 * 60), |cancel| {
        check_and_install(cancel, check, yes)
    })
}

/// The rest of `aba update`, under Go's 15-minute context.
fn check_and_install(cancel: &Arc<AtomicBool>, check: bool, yes: bool) -> anyhow::Result<()> {
    println!("{}", ui::DIM.render("Checking for a new version…"));
    let rel = update::latest(cancel)?;
    let cfg = config::load_config().ok();
    let v = version();
    if !update::updatable(v) {
        println!(
            "This is a {v} build, which doesn't update itself. The latest release is {}.",
            rel.tag
        );
        return Ok(());
    }
    if !update::newer(v, &rel.tag) {
        println!(
            "{} You're on the latest version ({v}).",
            ui::GOOD.render(ui::ICON_OK)
        );
        auto_line(cfg.as_ref());
        return Ok(());
    }
    println!(
        "{} {} is available (you have {v})\n  {}",
        ui::WARN.render(ui::ICON_ARR),
        ui::BOLD.render(&rel.tag),
        ui::DIM.render(&rel.html_url)
    );
    if check {
        println!("{}", ui::hint("Install it with", "aba update"));
        return Ok(());
    }
    if !yes && ui::is_tty() {
        let (ok, _) = confirm(
            &format!("Install {} now?", rel.tag),
            "Protection pauses for a few seconds while the service restarts.",
            "Update",
            "Not now",
            true,
        );
        if !ok {
            return Ok(());
        }
    }
    let exe = Arc::new(Mutex::new(String::new()));
    let (exe1, rel1, cancel1) = (exe.clone(), rel.clone(), cancel.clone());
    let tag = rel.tag.clone();
    let steps = vec![
        Step {
            name: format!("Downloading {}", rel.tag),
            run: Box::new(move || {
                let e = update::download(&cancel1, &rel1, &update::dir())?;
                update::cleanup(&e);
                *exe1.lock().unwrap() = e;
                Ok("signature and checksum verified".into())
            }),
            soft: false,
        },
        Step {
            name: "Installing and restarting the service".into(),
            run: Box::new(move || {
                let log = logx::Logger::new(&paths::log_file(), false);
                let e = exe.lock().unwrap().clone();
                update::apply(&e, Some(&|a| log.printf(a)))?;
                log.printf(format_args!(
                    "update: {} -> {} (aba update)",
                    version(),
                    tag
                ));
                record_updated(version(), &tag);
                Ok(String::new())
            }),
            soft: false,
        },
    ];
    println!();
    ui::run_steps("Updating A Better Antivirus", steps)?;
    println!("\n{} Updated to {}.", ui::GOOD.render(ui::ICON_OK), rel.tag);
    auto_line(cfg.as_ref());
    Ok(())
}

/// `aba update apply`: run by the service, as the new binary.
fn apply(file: &str, from: &str) -> anyhow::Result<()> {
    let log = logx::Logger::new(&paths::log_file(), false);
    std::thread::sleep(Duration::from_secs(1)); // let the service finish logging the hand-over
    if let Err(e) = update::apply(file, Some(&|a| log.printf(a))) {
        log.printf(format_args!("update to {} failed: {e:#}", version()));
        let _ = config::update_state(|st| {
            let u = st.update.get_or_insert_with(Default::default);
            u.last_result = format!("update to {} failed: {e:#}", version());
            Ok(())
        });
        return Err(e);
    }
    log.printf(format_args!("update: {from} -> {} (automatic)", version()));
    record_updated(from, version());
    Ok(())
}

fn record_updated(from: &str, to: &str) {
    // Windows' "Installed apps" list shows the version too.
    let _ = install::refresh_app(to);
    let _ = config::update_state(|st| {
        let u = st.update.get_or_insert_with(Default::default);
        u.updated_at = Some(Local::now());
        u.updated_to = to.into();
        u.latest = to.into();
        u.last_result = format!("updated from {from} to {to}");
        Ok(())
    });
}
