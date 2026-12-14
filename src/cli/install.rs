//! `aba install`, `aba configure` and `aba uninstall` (Go: install.go).

use std::collections::HashSet;

use chrono::Local;
use clap::{ArgMatches, Command};

use super::cobra::{self, CmdExt, cmd};
use super::commands::run_test;
use super::elevate_windows::require_admin;
use super::words_windows::{WORDS, watched_by};
use super::{confirm, version};
use crate::config::{self, Config, Secrets, State};
use crate::install::Options;
use crate::{baits, install, minertrap, platform, ui};

/// The flags of `aba install`.
#[derive(Clone, Debug, Default)]
pub(super) struct InstallFlags {
    pub(super) yes: bool,
    pub(super) preset: String,
    pub(super) learning: i64,
    pub(super) canary_email: String,
    pub(super) ntfy_topic: String,
    pub(super) baits: Vec<String>,
    pub(super) auto_update: bool,
    pub(super) keep: bool,
    pub(super) clippers: bool,
    pub(super) miners: bool,
    /// the flag was given
    pub(super) set_clippers: bool,
    pub(super) set_miners: bool,
}

pub(super) fn install_cmd() -> Command {
    cmd("install", "Set it up, or repair it")
        .long("Installs A Better Antivirus with a guided setup. Run it again any time to repair or change settings.")
        .example(
            "  aba install\n\
             \x20 aba install --yes --preset balanced\n\
             \x20 aba install --yes --preset strict --learning 3 --ntfy-topic my-secret-topic\n\
             \x20 aba install --yes --auto-update=false\n\
             \x20 aba install --yes --clippers --miners\n\
             \x20 aba install --yes --keep-settings",
        )
        .bool_flag("yes", Some('y'), "non-interactive: use defaults and flags", false)
        .string_flag("preset", None, "alert | balanced | strict", "balanced")
        .int_flag(
            "learning",
            "learning mode days, 0 = respond fully right away (only changes something with strict)",
            3,
        )
        .string_flag(
            "canary-email",
            None,
            "create canary tokens that email this address",
            "",
        )
        .string_flag(
            "ntfy-topic",
            None,
            "send phone alerts to this ntfy.sh topic",
            "",
        )
        .strings_flag(
            "baits",
            "bait IDs to plant (default: recommended); see `aba bait catalog`",
        )
        .bool_flag(
            "auto-update",
            None,
            "install new signed releases automatically (--auto-update=false to turn off)",
            true,
        )
        .bool_flag(
            "clippers",
            None,
            "detect clippers with the clipboard bait (--clippers=false to turn it off; not given: as it is, off on a first install)",
            false,
        )
        .bool_flag(
            "miners",
            None,
            "detect hidden crypto miners with the miner trap (--miners=false to turn it off; not given: as it is, off on a first install)",
            false,
        )
        .bool_flag(
            "keep-settings",
            None,
            "with --yes, when ABA is already installed: repair or upgrade it and keep every setting (the other flags then only count on a first install)",
            false,
        )
}

pub(super) fn uninstall_cmd() -> Command {
    cmd("uninstall", WORDS.uninstall_short)
        .bool_flag("purge", None, "also delete alert history and logs", false)
        .bool_flag("yes", Some('y'), "don't ask for confirmation", false)
        // 0.12.3: the window's uninstall, which stays open to show what's left.
        .bool_flag(
            "from-app",
            None,
            "asked for in the ABA app (which stays open to show what's left to do)",
            false,
        )
        .mut_arg("from-app", |a| a.hide(true))
}

pub(super) fn commands() -> Vec<Command> {
    vec![
        install_cmd(),
        cmd("configure", "Change baits, response, phone alerts, updates"),
        uninstall_cmd(),
    ]
}

/// The flags of `aba install` as given.
pub(super) fn install_flags(m: &ArgMatches) -> InstallFlags {
    InstallFlags {
        yes: cobra::boolean(m, "yes") || super::json::yes(),
        preset: cobra::string(m, "preset"),
        learning: cobra::int(m, "learning"),
        canary_email: cobra::string(m, "canary-email"),
        ntfy_topic: cobra::string(m, "ntfy-topic"),
        baits: cobra::strings(m, "baits"),
        auto_update: cobra::boolean(m, "auto-update"),
        keep: cobra::boolean(m, "keep-settings"),
        clippers: cobra::boolean(m, "clippers"),
        miners: cobra::boolean(m, "miners"),
        set_clippers: cobra::changed(m, "clippers"),
        set_miners: cobra::changed(m, "miners"),
    }
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "install" => {
            let f = install_flags(m);
            if f.set_clippers && f.clippers && !install::clipboard_bait_supported() {
                return Some(Err(anyhow::anyhow!(
                    "the clipboard bait is {}",
                    platform::unsupported("")
                )));
            }
            if f.set_miners && f.miners && !minertrap::supported() {
                return Some(Err(anyhow::anyhow!(
                    "the miner trap is {}",
                    platform::unsupported("")
                )));
            }
            run_install(false, f)
        }
        "configure" => run_install(true, InstallFlags::default()),
        "uninstall" => run_uninstall(
            cobra::boolean(m, "purge"),
            cobra::boolean(m, "yes") || super::json::yes(),
        ),
        _ => return None,
    })
}

pub(super) fn run_install(reconfigure: bool, f: InstallFlags) -> anyhow::Result<()> {
    require_admin()?;
    let u = install::current_user()?;
    let existing = config::load_config().ok();
    let mut ours = HashSet::new();
    if let Ok(st) = config::load_state() {
        for (id, b) in st.baits {
            if b.status != "retired" {
                ours.insert(id);
            }
        }
    }
    let plan = baits::plan(&u, &ours);

    println!();
    println!("{}", ui::banner("setup"));
    println!();

    let mut o: Options;
    if f.yes && f.keep && existing.is_some() {
        // What "Keep my settings" does in the guided setup, without the questions.
        o = ui::keep_options(ui::WizardInput {
            user: u,
            plan,
            existing: existing.clone(),
            secrets: config::load_secrets().ok(),
            change: false,
        });
    } else if f.yes {
        o = Options {
            preset: f.preset.clone(),
            learning_days: f.learning,
            canary_email: f.canary_email.clone(),
            clean_recent: true,
            phone_min_tier: config::TIER_WARN,
            auto_update: f.auto_update,
            ..Default::default()
        };
        // Only what was asked for: a silent install never switches a trap on
        // by itself, and an existing one keeps what it has.
        if f.set_clippers {
            o.clipboard_bait = Some(f.clippers);
        }
        if f.set_miners {
            o.miner_trap = Some(f.miners);
        }
        if !f.ntfy_topic.is_empty() {
            o.phone = config::PhoneConfig {
                kind: "ntfy".into(),
                ntfy: config::NtfyConfig {
                    server: "https://ntfy.sh".into(),
                    topic: f.ntfy_topic.clone(),
                    ..Default::default()
                },
                ..Default::default()
            };
        } else if let Ok(sec) = config::load_secrets() {
            o.phone = sec.phone;
        }
        let want: HashSet<String> = f.baits.iter().map(|id| id.trim().to_string()).collect();
        for a in &plan {
            if a.available && ((want.is_empty() && a.spec.default) || want.contains(&a.spec.id)) {
                o.baits.push(a.spec.id.clone());
            }
        }
        if let Some(ex) = &existing {
            for b in &ex.baits {
                if !b.path.is_empty() {
                    o.custom_baits.push(b.path.clone());
                }
            }
        }
    } else {
        if !ui::is_tty() {
            anyhow::bail!("no terminal for the interactive setup; use `aba install --yes`");
        }
        let (opts, ok) = ui::run_wizard(ui::WizardInput {
            user: u,
            plan,
            existing: existing.clone(),
            secrets: config::load_secrets().ok(),
            change: reconfigure,
        })?;
        if !ok {
            println!("{}", ui::DIM.render("Cancelled. Nothing was changed."));
            return Ok(());
        }
        o = opts;
    }

    o.version = version().to_string();
    println!();
    let title = if existing.is_some() {
        "Updating your setup"
    } else {
        "Setting up A Better Antivirus"
    };
    ui::run_steps(title, install::steps(o))?;
    println!();
    println!("{}", done_card(existing.is_none()));
    if f.yes || !ui::is_tty() {
        return Ok(());
    }
    println!();
    let (run, err) = confirm(
        "Want to see it catch something?",
        &format!(
            "A harmless copy of ABA in your Temp folder reads a bait, the way a stealer would.\n{}",
            WORDS.test_nothing_leaves
        ),
        "Run the safe test",
        "Not now",
        true,
    );
    if err.is_err() || !run {
        println!("{}", ui::hint("Any time:", "aba test"));
        return Ok(());
    }
    println!();
    run_test()
}

/// The "you're protected" summary at the end of setup, built from what was
/// actually saved.
fn done_card(first: bool) -> String {
    let Ok(cfg) = config::load_config() else {
        return format!(
            "{} A Better Antivirus is installed.",
            ui::GOOD.render(ui::ICON_OK)
        );
    };
    // Go passes nil for what can't be read: empty ones make the same card.
    let st = config::load_state().unwrap_or_default();
    let sec = config::load_secrets().unwrap_or_default();
    render_done_card(&cfg, &st, &sec, first)
}

fn row(k: &str, v: String) -> [String; 2] {
    [k.to_string(), v]
}

pub(super) fn render_done_card(cfg: &Config, st: &State, sec: &Secrets, first: bool) -> String {
    let w = ui::width().saturating_sub(2).min(84);
    let inner = w.saturating_sub(6);

    let active = st.baits.values().filter(|b| b.status != "retired").count();
    let head = if first {
        "You're protected."
    } else {
        "All set. You're protected."
    };
    let mut rows = vec![
        row("Baits", watched_by(active)),
        row(
            "Response",
            cfg.preset_name() + &ui::FAINTER.render(&format!("  ·  {}", response_line(cfg))),
        ),
    ];
    if cfg.learning(Local::now()) && cfg.learning_matters() {
        rows.push(row(
            "Learning",
            ui::until(cfg.learning_until)
                + &ui::FAINTER.render("  ·  critical threats are stopped meanwhile"),
        ));
    }
    if sec.phone.enabled() {
        rows.push(row("Phone", sec.phone.describe()));
    } else {
        rows.push(row(
            "Phone",
            ui::FAINTER.render("off  ·  ") + &ui::CODE.render("aba configure"),
        ));
    }
    match (cfg.clipboard_bait, cfg.miner_trap) {
        (true, true) => rows.push(row(
            "Also catches",
            "clippers and hidden crypto miners".into(),
        )),
        (true, false) => rows.push(row("Also catches", "clippers".into())),
        (false, true) => rows.push(row("Also catches", "hidden crypto miners".into())),
        _ => {}
    }
    if cfg.auto_update {
        rows.push(row(
            "Updates",
            "automatic".to_string() + &ui::FAINTER.render("  ·  signed releases only"),
        ));
    } else {
        rows.push(row(
            "Updates",
            "manual".to_string() + &ui::FAINTER.render("  ·  ") + &ui::CODE.render("aba update"),
        ));
    }

    let body = [
        ui::GOOD.bold(true).render(&format!("{} ", ui::ICON_OK)) + &ui::BOLD.render(head),
        String::new(),
        ui::kv(&rows),
        String::new(),
        ui::cmd(&[
            row("aba test", "watch it catch a harmless fake stealer".into()),
            row("aba", "live dashboard: health and alerts".into()),
            row("aba doctor", "check that everything is armed".into()),
        ]),
        String::new(),
        ui::callout(
            &format!(
                "Don't open the bait files yourself: that counts as a read. To look at one safely: {}",
                ui::CODE.render("aba bait show <id>")
            ),
            inner,
        ),
    ];
    let card = ui::Style::new()
        .border(ui::BorderKind::Rounded, ui::LEAF)
        .padding(1, 2)
        .width(w);
    card.render(&body.join("\n"))
        + "\n"
        + &ui::FAINTER.render("  New terminal windows have the aba command on their PATH.")
}

/// Says in a few words what happens to a critical reader.
pub(super) fn response_line(cfg: &Config) -> String {
    let acts = cfg
        .responses
        .get(&config::TIER_CRITICAL)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    if acts.is_empty() {
        return "alerts only, never acts".into();
    }
    if config::has(acts, &config::ACTION_ISOLATE) {
        return format!("critical: frozen, {} cut off the network", platform::PC);
    }
    if config::has(acts, &config::ACTION_KILL) {
        return "critical: killed".into();
    }
    if config::has(acts, &config::ACTION_FREEZE) && config::has(acts, &config::ACTION_BLOCK_PROGRAM)
    {
        return "critical: frozen and cut off the internet".into();
    }
    if config::has(acts, &config::ACTION_FREEZE) {
        return "critical: frozen".into();
    }
    "critical: blocked".into()
}

fn run_uninstall(purge: bool, yes: bool) -> anyhow::Result<()> {
    require_admin()?;
    println!();
    println!("{}", ui::banner("uninstall"));
    println!();
    if !yes && ui::is_tty() {
        let mut desc = WORDS.uninstall_desc.to_string();
        if !purge {
            desc += "\nYour alert history is kept (add --purge to delete it too).";
        }
        let (ok, _) = confirm(
            "Uninstall A Better Antivirus?",
            &desc,
            "Uninstall",
            "Cancel",
            false,
        );
        if !ok {
            println!("{}", ui::DIM.render("Cancelled. Nothing was changed."));
            return Ok(());
        }
        println!();
    }
    ui::run_steps(
        "Removing A Better Antivirus",
        install::uninstall_steps(purge),
    )?;
    println!(
        "\n{} {}{}",
        ui::GOOD.render(ui::ICON_OK),
        ui::BOLD.render("A Better Antivirus is uninstalled."),
        ui::DIM.render(WORDS.uninstall_done)
    );
    Ok(())
}
