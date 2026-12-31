//! The commands of upstream 0.12.3 that the public Go source doesn't have
//! (ioc, preset, agents, undo, netshield, canary, recent, tray,
//! open-at-startup) and the subcommands added to older ones (alerts done,
//! bait replant, phone set/off/tier/weekly, update auto/channel, learn
//! --days/--trust, trust --once). Reconstructed from aba.exe 0.12.3: help
//! texts are the shipped ones, messages the strings in the binary; where the
//! binary keeps a sentence in pieces, the joins are marked `guess:`. Engine
//! work goes through `closed_hooks`.

use chrono::{Duration, Local};
use clap::{ArgMatches, Command, parser::ValueSource};
use serde::{Deserialize, Serialize};

use super::closed_hooks as hooks;
use super::cobra::{self, CmdExt, Rule, cmd};
use super::elevate_windows::require_admin;
use super::json::{set_details, step};
use crate::appapi::act::prepare::NETSHIELD_LISTS;
use crate::appapi::views_trust;
use crate::config::{self, PhoneConfig};
use crate::{install, ui};

fn exitf(s: impl Into<String>) -> anyhow::Error {
    anyhow::anyhow!(s.into())
}

fn ok_line(s: &str) {
    println!("{} {s}", ui::GOOD.render(ui::ICON_OK));
}

fn on_off(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}

fn first(m: &ArgMatches) -> Option<String> {
    cobra::args(m).first().cloned()
}

fn given(m: &ArgMatches, name: &str) -> bool {
    m.try_contains_id(name).unwrap_or(false)
        && m.value_source(name) == Some(ValueSource::CommandLine)
}

pub(super) fn commands() -> Vec<Command> {
    vec![
        ioc_cmd(),
        cmd(
            "preset [alert|balanced|strict|custom]",
            "How ABA responds when something takes a bait",
        )
        .long(
            "alert, balanced or strict; or custom with your own actions for suspicious (--warn) and critical\n\
             (--critical) readers, comma-separated, from: freeze, block-program, kill, isolate, disable-adapters.\n\
             Every reader is alerted on either way; an empty list means only that.",
        )
        .example(
            "  aba preset balanced\n  aba preset custom --warn block-program --critical freeze,block-program,kill",
        )
        .rule(Rule::Max(1))
        .string_flag(
            "warn",
            None,
            "custom: actions for suspicious readers, comma-separated",
            "",
        )
        .string_flag(
            "critical",
            None,
            "custom: actions for critical readers, comma-separated",
            "",
        ),
        cmd(
            "agents [on|off]",
            "Trust AI coding agents (Claude Code, Codex, Cursor…) going through your files",
        )
        .long(
            "AI coding agents read and search your files, and so do the shells and tools they start: to ABA\n\
             that looks like a stealer going through your baits. Signed agents (and the global npm installs\n\
             of Codex, Claude Code and Gemini CLI, typed at a terminal) are trusted: their reads are noted\n\
             quietly and never frozen. Anything else in the chain is still judged. Off: agents are judged\n\
             like any other program. On unless you switch it off.",
        )
        .rule(Rule::Max(1)),
        undo_cmd(),
        netshield_cmd(),
        cmd(
            "canary [on]",
            "Canary tokens: baits that email you when someone uses them",
        )
        .long(
            "Canary tokens are fake AWS keys and a link, made with the free canarytokens.org service and hidden in\n\
             your baits. If a stealer gets away with your files and uses them later, you get an email, even if this\n\
             computer never got the chance to warn you. Your email address is shared with canarytokens.org.\n\n\
             `aba canary on --email you@example.com` makes them (or the address as JSON on standard input:\n\
             {\"email\": \"you@example.com\"}). Baits planted from then on carry them. Once made, a token can only be\n\
             switched off at canarytokens.org.",
        )
        .rule(Rule::NoArgs)
        .sub(
            cmd("on", "Make canary tokens that email this address").string_flag(
                "email",
                None,
                "where canarytokens.org writes (else read as JSON on standard input)",
                "",
            ),
        ),
        cmd("recent [on|off]", "Keep baits out of your Recent files")
            .long(
                "If you open a bait yourself, Windows lists it under Recent files, and apps like Copilot then read it.\n\
                 With this on (the default), ABA removes those shortcuts.",
            )
            .rule(Rule::Max(1)),
        cmd("tray [on|off]", "ABA's icon in the taskbar's corner")
            .long(
                "ABA's icon sits in the corner of the taskbar, next to the clock, for everyone who signs in to this PC:\n\
                 it shows at a glance whether you're protected or something was caught, and opens ABA. On unless\n\
                 switched off. (Windows may tuck it under the ^ arrow: drag it out to keep it in sight.)",
            )
            .rule(Rule::Max(1)),
        cmd("open-at-startup [on|off]", "Open ABA's window as you sign in")
            .long(
                "Opens ABA's window each time someone signs in to this PC, the usual way: Windows asks for\n\
                 administrator rights first. Off unless switched on.",
            )
            .rule(Rule::Max(1)),
    ]
}

pub(super) fn run(name: &str, m: &ArgMatches) -> Option<anyhow::Result<()>> {
    Some(match name {
        "ioc" => run_ioc(m),
        "preset" => run_preset(m),
        "agents" => switch(m, Switch::Agents),
        "recent" => switch(m, Switch::Recent),
        "tray" => switch(m, Switch::Tray),
        "open-at-startup" => switch(m, Switch::OpenAtStartup),
        "undo" => run_undo(m),
        "netshield" => run_netshield(m),
        "canary" => run_canary(m),
        _ => return None,
    })
}

// ---- on/off settings (Go: onOffSetting, agentsCmd, recentCmd) ----

#[derive(Clone, Copy)]
enum Switch {
    Agents,
    Recent,
    Tray,
    OpenAtStartup,
}

impl Switch {
    fn name(self) -> &'static str {
        match self {
            Switch::Agents => "agents",
            Switch::Recent => "recent",
            Switch::Tray => "tray",
            Switch::OpenAtStartup => "open-at-startup",
        }
    }
    fn get(self, c: &config::Config) -> bool {
        match self {
            Switch::Agents => !c.no_agent_trust,
            Switch::Recent => c.clean_recent,
            Switch::Tray => !c.tray_off,
            Switch::OpenAtStartup => c.open_at_startup,
        }
    }
    fn set(self, c: &mut config::Config, on: bool) {
        match self {
            Switch::Agents => c.no_agent_trust = !on,
            Switch::Recent => c.clean_recent = on,
            Switch::Tray => c.tray_off = !on,
            Switch::OpenAtStartup => c.open_at_startup = on,
        }
    }
    /// What it is, on or off.
    // guess: the sentences; the binary has their starts ("ABA's icon is in",
    // "No icon in the taskbar's corner.", "ABA's window ope", "ABA's window
    // doesn't open by itsel", " Trust in AI coding agents ", " Keeping baits
    // out of Recent files: ").
    fn says(self, on: bool) -> String {
        match (self, on) {
            (Switch::Agents, _) => format!("Trust in AI coding agents {}", on_off(on)),
            (Switch::Recent, _) => format!("Keeping baits out of Recent files: {}", on_off(on)),
            (Switch::Tray, true) => "ABA's icon is in the taskbar's corner.".into(),
            (Switch::Tray, false) => "No icon in the taskbar's corner.".into(),
            (Switch::OpenAtStartup, true) => "ABA's window opens as you sign in.".into(),
            (Switch::OpenAtStartup, false) => "ABA's window doesn't open by itself.".into(),
        }
    }
}

fn switch(m: &ArgMatches, s: Switch) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let name = s.name();
    let Some(arg) = first(m) else {
        let on = s.get(&cfg);
        set_details("on", on);
        let mut l = s.says(on);
        if !l.ends_with('.') {
            l.push('.');
        }
        println!(
            "{l}  {}",
            ui::hint("Change:", &format!("aba {name} on|off"))
        );
        return Ok(());
    };
    let on = match arg.to_lowercase().as_str() {
        "on" => true,
        "off" => false,
        _ => return Err(exitf(format!("use `aba {name} on` or `aba {name} off`"))),
    };
    s.set(&mut cfg, on);
    config::save_config(&cfg)?;
    set_details("on", on);
    ok_line(&s.says(on));
    install::reload()
}

// ---- preset ----

/// Go: cli.parseActions.
fn parse_actions(s: &str) -> anyhow::Result<Vec<config::Action>> {
    let mut out: Vec<config::Action> = Vec::new();
    for a in s.split(',').map(str::trim).filter(|a| !a.is_empty()) {
        let Some(act) = config::ALL_ACTIONS.iter().find(|x| x.0 == a) else {
            let all: Vec<&str> = config::ALL_ACTIONS.iter().map(|x| x.0.as_ref()).collect();
            return Err(exitf(format!(
                "no action {} (use {})",
                cobra::go_quote(a),
                all.join(", ")
            )));
        };
        if out.contains(act) {
            return Err(exitf(format!("{a} is there twice")));
        }
        out.push(act.clone());
    }
    Ok(out)
}

fn run_preset(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let arg = first(m);
    let (warn, crit) = (cobra::string(m, "warn"), cobra::string(m, "critical"));
    let custom_flags = given(m, "warn") || given(m, "critical");
    match arg.as_deref() {
        None => {
            set_details("preset", &cfg.preset);
            println!(
                "Protection level: {} ({}).  {}",
                cfg.preset_name(),
                super::install::response_line(&cfg),
                ui::hint("Change:", "aba preset alert|balanced|strict")
            );
            return Ok(());
        }
        Some("custom") => {
            if !custom_flags {
                return Err(exitf(
                    "say what happens: `aba preset custom --warn <actions> --critical <actions>`",
                ));
            }
            let w = parse_actions(&warn).map_err(|e| exitf(format!("--warn: {e}")))?;
            let c = parse_actions(&crit).map_err(|e| exitf(format!("--critical: {e}")))?;
            cfg.preset = "custom".into();
            cfg.responses =
                config::Responses::from([(config::TIER_WARN, w), (config::TIER_CRITICAL, c)]);
        }
        Some(_) if custom_flags => {
            return Err(exitf("--warn and --critical go with `aba preset custom`"));
        }
        Some(p) => {
            if cfg.apply_preset(p).is_err() {
                return Err(exitf(
                    "use `aba preset alert`, `balanced`, `strict` or `custom`",
                ));
            }
        }
    }
    config::save_config(&cfg)?;
    set_details("preset", &cfg.preset);
    ok_line(&format!(
        "Protection level: {} ({}).",
        cfg.preset_name(),
        super::install::response_line(&cfg)
    ));
    install::reload()
}

// ---- ioc ----

fn ioc_cmd() -> Command {
    cmd(
        "ioc",
        "Where a caught program was sending, and shutting its webhook down",
    )
    .long(
        "The addresses the autopsy found a caught program sending to, numbered (aba ioc list <alert-id>).\n\n\
         A Discord webhook can be deleted by whoever has its address: aba ioc webhook-delete <alert-id> <n> does that,\n\
         with one request to Discord and nothing of yours in it, and the thief's program can't send there any more.\n\
         A Telegram bot can only be shut down by Telegram: aba ioc bot-report <alert-id> <n> writes the report for you\n\
         to send. ABA never uses the bot's key itself.",
    )
    .rule(Rule::NotRunnable)
    .sub(
        cmd(
            "list <alert-id>",
            "Number the addresses a caught program was sending to",
        )
        .rule(Rule::Exact(1)),
    )
    .sub(
        cmd(
            "webhook-delete <alert-id> <n>",
            "Delete the Discord webhook a caught program was sending to",
        )
        .long(
            "Deletes the n-th address of `aba ioc list <alert-id>`, which must be a Discord webhook: one DELETE request to\n\
             the webhook's own address, which Discord allows anyone holding it to make. Nothing of yours is sent. What\n\
             happened is kept in the alert (deleted, already gone, failed, or Discord asked to wait).",
        )
        .rule(Rule::Exact(2)),
    )
    .sub(
        cmd(
            "bot-report <alert-id> <n>",
            "Write a report for Telegram about the bot a caught program was sending to",
        )
        .long(
            "Only Telegram can shut a bot down. This writes the email for its abuse desk (abuse@telegram.org) about the\n\
             n-th address of `aba ioc list <alert-id>`: the bot's ID and token and the program's fingerprint, nothing of\n\
             yours. ABA sends nothing: you send it, from any device. (ABA never uses the bot's token: an outsider can't\n\
             delete a bot, and logging it out only keeps it off Telegram for ten minutes.)",
        )
        .rule(Rule::Exact(2)),
    )
}

fn run_ioc(m: &ArgMatches) -> anyhow::Result<()> {
    let Some((sub, sm)) = m.subcommand() else {
        return Ok(());
    };
    require_admin()?;
    let a = cobra::args(sm);
    require_admin()?;
    let out = match sub {
        "list" => hooks::ioc_list(&a[0])?,
        "webhook-delete" => hooks::ioc_webhook_delete(&a[0], &a[1])?,
        "bot-report" => hooks::ioc_bot_report(&a[0], &a[1])?,
        _ => return Ok(()),
    };
    println!("{out}");
    Ok(())
}

// ---- alerts done, trust --once, bait replant, learn ----

pub(super) fn alerts_done_cmd() -> Command {
    cmd(
        "done <alert-id> <step>",
        "Tick off a step of what to do after a catch",
    )
    .long(
        "Ticks off step <step> of the alert's \"Do these now\" (its number, as aba alerts show and aba autopsy print\n\
         them, or the step's ID from the app). --undo takes the tick away. The ticks are kept in the alert.",
    )
    .rule(Rule::Exact(2))
    .bool_flag("undo", None, "take the tick away", false)
}

pub(super) fn alerts_done(m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let a = cobra::args(m);
    println!(
        "{}",
        hooks::alerts_done(&a[0], &a[1], cobra::boolean(m, "undo"))?
    );
    Ok(())
}

/// trust --once: undo what ABA did this once, and trust nothing.
// guess: the same as `aba release <alert-id>` (both undo the response and
// add no rule); upstream's trustCmd branches on the flag.
pub(super) fn trust_once(id: &str) -> anyhow::Result<()> {
    super::commands::run_release(&[id.to_string()])
}

pub(super) fn bait_replant_cmd() -> Command {
    cmd("replant <id>", "Plant a bait again with fresh fake content")
        .long(
            "Takes the bait away and plants it again under the same name, with new fake passwords, keys and tokens (for\n\
             the same fake person). After a catch, the thief has the old ones. Only a bait whose files are all ABA's, as\n\
             ABA left them: a file of yours, or one something rewrote since, is never written over.",
        )
        .rule(Rule::Exact(1))
}

pub(super) fn bait_replant(id: &str) -> anyhow::Result<()> {
    require_admin()?;
    let r = install::replant_bait(&config::load_config()?, id);
    // The service re-reads the baits either way: anything that did change, it
    // has to know about.
    let rerr = install::reload();
    ok_line(&r?);
    rerr
}

/// The rules of the suggestions whose IDs are in list (comma-separated).
fn pick_suggestions(
    mut sugg: Vec<views_trust::Suggestion>,
    list: &str,
) -> anyhow::Result<Vec<config::IgnoreRule>> {
    let mut out = Vec::new();
    let mut seen = std::collections::HashSet::new();
    for id in list.split(',').map(|s| s.trim().to_lowercase()) {
        if id.is_empty() || !seen.insert(id.clone()) {
            continue;
        }
        let Some(i) = sugg.iter().position(|s| s.id == id) else {
            return Err(exitf(format!(
                "no program {} to trust (see `aba learn`: it may be trusted already)",
                cobra::go_quote(&id)
            )));
        };
        out.push(sugg.swap_remove(i).rule);
    }
    if out.is_empty() {
        return Err(exitf("--trust takes the IDs `aba learn --json` lists"));
    }
    Ok(out)
}

/// learn --days / --trust; None: neither given (the usual learn).
pub(super) fn learn(m: &ArgMatches) -> Option<anyhow::Result<()>> {
    if given(m, "trust") {
        return Some((|| {
            require_admin()?;
            let cfg = config::load_config()?;
            let list = crate::alerts::list(0).unwrap_or_default();
            let sugg = views_trust::suggest(&list, &cfg.ignore);
            super::commands::add_ignore(pick_suggestions(sugg, &cobra::string(m, "trust"))?)
        })());
    }
    if !given(m, "days") {
        return None;
    }
    Some((|| {
        require_admin()?;
        let days = cobra::int(m, "days");
        if !(0..=365).contains(&days) {
            return Err(exitf("--days is 0 (end learning mode) to 365"));
        }
        let mut cfg = config::load_config()?;
        if days == 0 {
            cfg.learning_until = None;
            ok_line(&format!(
                "Learning mode ended. ABA now responds as configured ({}).",
                cfg.preset_name()
            ));
        } else {
            let until = Local::now() + Duration::hours(24 * days);
            cfg.learning_until = Some(until);
            ok_line(&format!(
                "Learning mode until {}",
                until.format("%a %b %-d %H:%M")
            ));
        }
        config::save_config(&cfg)?;
        install::reload()
    })())
}

// ---- phone set/off/tier/weekly ----

pub(super) fn phone_cmd(c: Command) -> Command {
    c.sub(
        cmd("set", "Set up phone alerts from JSON on standard input")
            .long(
                "Reads phone alerts' settings as JSON on standard input, saves them and sends a test.\n\
                 A secret left out (token, webhook, keys, password) keeps the one saved now, if phone alerts\n\
                 already go the same way. The guided way is `aba configure`.",
            )
            .example(
                "  echo {\"kind\":\"ntfy\",\"ntfy\":{\"topic\":\"my-secret-topic\"}} | aba phone set\n  \
                 aba phone set < discord.json      {\"kind\":\"discord\",\"discord\":{\"webhookUrl\":\"<the webhook address you copied from Discord>\"}}\n  \
                 aba phone set < email.json        {\"kind\":\"email\",\"email\":{\"host\":\"smtp.gmail.com\",\"port\":587,\"username\":\"…\",\"password\":\"…\",\"to\":\"me@example.com\"},\"minTier\":\"critical\"}",
            )
            .rule(Rule::NoArgs)
            .bool_flag("no-test", None, "don't send a test alert", false),
    )
    .sub(cmd("off", "No more phone alerts").rule(Rule::NoArgs))
    .sub(cmd("tier [info|warn|critical]", "Which alerts reach your phone").rule(Rule::Max(1)))
    .sub(
        cmd(
            "weekly [on|off]",
            "A short summary on your phone once a week",
        )
        .long(
            "Once a week (Sunday evening, or when this PC is next on), one short message to the phone alerts you set\n\
             up: how many baits are armed, what was caught, what NetShield blocked. Counts only: never a file, a\n\
             program's name or a site. It comes whichever alerts you chose to get, since you asked for it. Off unless\n\
             switched on, and only with phone alerts set up.",
        )
        .rule(Rule::Max(1)),
    )
}

/// What reaches the phone at each tier.
// guess: the info and warn wordings; the binary holds "every alert this PC "
// and "critical alerts only".
fn tier_says(t: &str) -> &'static str {
    match t {
        "info" => "every alert this PC shows you",
        "critical" => "critical alerts only",
        _ => "suspicious and critical alerts",
    }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct PhoneSetting {
    #[serde(flatten)]
    phone: PhoneConfig,
    #[serde(rename = "minTier", skip_serializing_if = "String::is_empty")]
    min_tier: String,
}

/// Go: config.PhoneConfig.KeepSecrets: a secret left out keeps the saved one
/// when alerts go the same way.
fn keep_secrets(new: &mut PhoneConfig, old: &PhoneConfig) {
    if new.kind != old.kind {
        return;
    }
    let keep = |n: &mut String, o: &String| {
        if n.is_empty() {
            n.clone_from(o);
        }
    };
    keep(&mut new.ntfy.token, &old.ntfy.token);
    keep(&mut new.discord.webhook_url, &old.discord.webhook_url);
    keep(&mut new.pushover.app_token, &old.pushover.app_token);
    keep(&mut new.pushover.user_key, &old.pushover.user_key);
    keep(&mut new.email.password, &old.email.password);
}

pub(super) fn run_phone(sub: &str, m: &ArgMatches) -> anyhow::Result<()> {
    match sub {
        "set" => phone_set(m),
        "off" => {
            require_admin()?;
            let mut sec = config::load_secrets()?;
            sec.phone = PhoneConfig::default();
            config::save_secrets(&sec)?;
            println!(
                "{} Phone alerts off. {}",
                ui::GOOD.render(ui::ICON_OK),
                ui::hint("Set them up again:", "aba configure")
            );
            install::reload()
        }
        "tier" => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            let Some(t) = first(m) else {
                set_details("tier", &cfg.phone_min_tier);
                println!(
                    "Your phone gets {}.  {}",
                    tier_says(cfg.phone_min_tier.0.as_ref()),
                    ui::hint("Change:", "aba phone tier info|warn|critical")
                );
                return Ok(());
            };
            let Some(tier) = config::TIERS.iter().find(|x| x.0 == t.as_str()) else {
                return Err(exitf(
                    "use `aba phone tier info` (everything this PC shows you), `warn` (suspicious and critical) or `critical`",
                ));
            };
            cfg.phone_min_tier = tier.clone();
            config::save_config(&cfg)?;
            set_details("tier", tier);
            ok_line(&format!("Your phone gets {}.", tier_says(&t)));
            install::reload()
        }
        "weekly" => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            let Some(a) = first(m) else {
                set_details("on", cfg.weekly_summary);
                println!(
                    "The weekly summary is {}.  {}",
                    on_off(cfg.weekly_summary),
                    ui::hint("Change:", "aba phone weekly on|off")
                );
                return Ok(());
            };
            let on = match a.as_str() {
                "on" => true,
                "off" => false,
                _ => return Err(exitf("use `aba phone weekly on` or `off`")),
            };
            if on && !config::load_secrets()?.phone.enabled() {
                return Err(exitf(
                    "phone alerts aren't set up: set them up first (aba phone set, or the app's Settings), then switch the weekly summary on",
                ));
            }
            cfg.weekly_summary = on;
            if on && cfg.weekly_since.is_none() {
                cfg.weekly_since = Some(Local::now());
            }
            config::save_config(&cfg)?;
            set_details("on", on);
            ok_line(if on {
                "Your phone gets a short summary once a week, on Sunday evening."
            } else {
                "No weekly summary."
            });
            install::reload()
        }
        _ => Ok(()),
    }
}

fn phone_set(m: &ArgMatches) -> anyhow::Result<()> {
    let mut s: PhoneSetting =
        super::json::read_stdin_json(&["kind", "ntfy", "pushover", "discord", "email", "minTier"])?;
    require_admin()?;
    if !["", "info", "warn", "critical"].contains(&s.min_tier.as_str()) {
        return Err(exitf("minTier is info, warn or critical"));
    }
    let p = &s.phone;
    let others = [
        ("ntfy", p.ntfy != Default::default()),
        ("pushover", p.pushover != Default::default()),
        ("discord", p.discord != Default::default()),
        ("email", p.email != Default::default()),
    ];
    if others.iter().any(|(k, set)| *set && *k != p.kind) {
        return Err(exitf(format!(
            "these settings are for {} alerts but hold another kind's too",
            p.kind
        )));
    }
    let mut cfg = config::load_config()?;
    let mut sec = config::load_secrets()?;
    keep_secrets(&mut s.phone, &sec.phone);
    crate::appapi::act::prepare::phone_check(&s.phone).map_err(exitf)?;
    sec.phone = s.phone;
    config::save_secrets(&sec)?;
    if let Some(t) = config::TIERS.iter().find(|x| x.0 == s.min_tier.as_str()) {
        cfg.phone_min_tier = t.clone();
    }
    config::save_config(&cfg)?;
    ok_line(&format!(
        "Phone alerts: {} ({}).",
        sec.phone.describe(),
        tier_says(cfg.phone_min_tier.0.as_ref())
    ));
    install::reload()?;
    if cobra::boolean(m, "no-test") {
        return Ok(());
    }
    step("Sending a test alert");
    match super::commands::phone_test() {
        Ok(()) => set_details("tested", true),
        Err(e) => {
            set_details("tested", false);
            set_details("testError", format!("{e:#}"));
        }
    }
    Ok(())
}

// ---- update auto/channel ----

pub(super) fn update_auto_cmd() -> Command {
    cmd("auto [on|off]", "Whether updates install themselves").rule(Rule::Max(1))
}

pub(super) fn update_channel_cmd() -> Command {
    cmd(
        "channel [stable|beta]",
        "Get new versions early (beta), or releases only (stable)",
    )
    .long(
        "On the beta channel, this PC also gets betas: new versions a few days before everyone\n\
         else, signed and checked exactly like releases. When the release comes out, it moves to it.\n\
         Back on stable, a PC that runs a beta stays on it until a release at least as new is out:\n\
         ABA never installs an older version.",
    )
    .example("  aba update channel\n  aba update channel beta\n  aba update channel stable")
    .rule(Rule::Max(1))
}

pub(super) fn run_update_sub(sub: &str, m: &ArgMatches) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let arg = first(m);
    if sub == "auto" {
        let Some(a) = arg else {
            set_details("on", cfg.auto_update);
            println!(
                "Automatic updates are {}.  {}",
                on_off(cfg.auto_update),
                ui::hint("Change:", "aba update auto on|off")
            );
            return Ok(());
        };
        cfg.auto_update = match a.as_str() {
            "on" => true,
            "off" => false,
            _ => return Err(exitf("use `aba update auto on` or `aba update auto off`")),
        };
        config::save_config(&cfg)?;
        set_details("on", cfg.auto_update);
        ok_line(&format!("Automatic updates {}", on_off(cfg.auto_update)));
        return install::reload();
    }
    let channel = |c: &config::Config| {
        if c.update_channel == "beta" {
            "beta"
        } else {
            "stable"
        }
    };
    let Some(a) = arg else {
        set_details("channel", channel(&cfg));
        let says = if channel(&cfg) == "beta" {
            "beta (new versions a few days early)"
        } else {
            "stable (releases only)"
        };
        println!(
            "Update channel: {says}.  {}",
            ui::hint("Change:", "aba update channel stable|beta")
        );
        return Ok(());
    };
    match a.as_str() {
        "beta" => cfg.update_channel = "beta".into(),
        // guess: stable is kept as no value (omitempty), as before 0.12.
        "stable" => cfg.update_channel = String::new(),
        _ => {
            return Err(exitf(
                "use `aba update channel stable` or `aba update channel beta`",
            ));
        }
    }
    config::save_config(&cfg)?;
    set_details("channel", channel(&cfg));
    if a == "beta" {
        ok_line(
            "This PC gets betas now: new versions a few days early, signed and checked like every release.",
        );
    } else if super::version().contains('-') {
        ok_line(&format!(
            "Back to releases only. You have the beta {}, and keep it until a release at least as new is out.",
            super::version()
        ));
    } else {
        ok_line("Releases only.");
    }
    install::reload()
}

// ---- undo ----

fn undo_flags(c: Command) -> Command {
    c.int_flag(
        "cap",
        "the most of the disk ABA's copies may take, in percent: 2, 3 or 5 (Windows only; default 3)",
        0,
    )
    .string_flag(
        "every",
        None,
        "how often to take a copy: 2h, 4h, 8h or 24h",
        "",
    )
    .string_flag("keep", None, "how long to keep copies: 1d, 3d or 7d", "")
}

fn plan_flags(c: Command) -> Command {
    c.rule(Rule::Max(1))
        .string_flag(
            "from",
            None,
            "restore from this copy (see aba undo list) instead of the automatic choice",
            "",
        )
        .string_array_flag(
            "path",
            "only this file or folder (may be given more than once)",
        )
}

fn undo_cmd() -> Command {
    cmd(
        "undo [on|off]",
        "Ransomware undo: copies of your files to restore after a catch",
    )
    .long(
        "With ransomware undo on, ABA keeps the system's own point-in-time copies of your disk (Windows:\n\
         shadow copies, the kind System Restore makes; Mac: APFS snapshots). After ABA stops ransomware,\n\
         it shows which of your files the attack changed and puts them back as they were before it started.\n\n\
         It uses disk space, so it's off until you turn it on. ABA never deletes copies it didn't make.\n\
         Ransomware running as administrator can delete the copies; ABA tells you if that happens.",
    )
    .rule(Rule::Max(1))
    .sub(undo_flags(cmd("on", "Turn it on (and take the first copy)").rule(Rule::NoArgs)))
    .sub(
        cmd("off", "Turn it off (ABA's copies age out by themselves)")
            .rule(Rule::NoArgs)
            .bool_flag(
                "delete-copies",
                None,
                "also delete ABA's copies now (asks first; a terminal only)",
                false,
            ),
    )
    .sub(undo_flags(
        cmd(
            "set",
            "Change how often copies are taken, how long they're kept, how much room they take",
        )
        .rule(Rule::NoArgs),
    ))
    .sub(cmd("now", "Take a copy now").rule(Rule::NoArgs))
    .sub(
        cmd(
            "list",
            "Every copy of your disk on this PC (ABA's and the system's)",
        )
        .rule(Rule::NoArgs),
    )
    .sub(plan_flags(cmd(
        "preview [alert-id]",
        "What a restore would do, changing nothing (the dry run)",
    )))
    .sub(
        plan_flags(cmd(
            "restore [alert-id]",
            "Put back the files an attack changed (asks first)",
        ))
        .string_flag(
            "plan",
            None,
            "the preview's digest: restore only if a fresh look finds exactly that (the app passes it)",
            "",
        )
        .bool_flag(
            "unsure",
            None,
            "also restore the files that changed while it ran without looking encrypted",
            false,
        ),
    )
}

/// --every/--keep/--cap into the settings (Go: cli.undoSettings).
// guess: the error wordings (the binary checks against the same lists).
fn undo_settings(m: &ArgMatches, u: &mut config::Undo) -> anyhow::Result<()> {
    if given(m, "every") {
        let e = cobra::string(m, "every");
        u.every_hours = match e.as_str() {
            "2h" => 2,
            "4h" => 4,
            "8h" => 8,
            "24h" => 24,
            _ => return Err(exitf("--every is 2h, 4h, 8h or 24h")),
        };
    }
    if given(m, "keep") {
        let k = cobra::string(m, "keep");
        u.keep_days = match k.as_str() {
            "1d" => 1,
            "3d" => 3,
            "7d" => 7,
            _ => return Err(exitf("--keep is 1d, 3d or 7d")),
        };
    }
    if given(m, "cap") {
        let c = cobra::int(m, "cap");
        if ![2, 3, 5].contains(&c) {
            return Err(exitf("--cap is 2, 3 or 5"));
        }
        u.cap_percent = c;
    }
    Ok(())
}

/// One line on the settings (Go: cli.undoSettingsLine).
fn undo_line(u: &config::Undo) -> String {
    let or = |v: i64, d: i64| if v == 0 { d } else { v };
    format!(
        "a copy every {}h, kept {}d, at most {}% of the disk",
        or(u.every_hours, 4),
        or(u.keep_days, 3),
        or(u.cap_percent, 3)
    )
}

fn run_undo(m: &ArgMatches) -> anyhow::Result<()> {
    let (sub, sm) = match m.subcommand() {
        Some((s, sm)) => (s.to_string(), sm),
        None => match first(m).as_deref() {
            None => {
                require_admin()?;
                let cfg = config::load_config()?;
                set_details("on", cfg.undo.on);
                println!(
                    "Ransomware undo is {}{}.  {}",
                    on_off(cfg.undo.on),
                    if cfg.undo.on {
                        format!(": {}", undo_line(&cfg.undo))
                    } else {
                        String::new()
                    },
                    ui::hint("Change:", "aba undo on|off")
                );
                return Ok(());
            }
            Some(a @ ("on" | "off")) => (a.to_string(), m),
            Some(_) => return Err(exitf("use `aba undo on` or `aba undo off`")),
        },
    };
    match sub.as_str() {
        "on" | "set" => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            undo_settings(sm, &mut cfg.undo)?;
            if sub == "on" {
                if !cfg.undo.on {
                    cfg.undo.on_since = Some(Local::now());
                }
                cfg.undo.on = true;
            }
            config::save_config(&cfg)?;
            set_details("on", cfg.undo.on);
            ok_line(&format!(
                "Ransomware undo {}: {}",
                on_off(cfg.undo.on),
                undo_line(&cfg.undo)
            ));
            install::reload()?;
            if sub == "on" {
                step("Taking the first copy");
                match hooks::undo_take_copy() {
                    Ok(d) => ok_line(&d),
                    Err(e) => println!("{}", ui::DIM.render(&format!("{e:#}"))),
                }
            }
            Ok(())
        }
        "off" => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            cfg.undo.on = false;
            config::save_config(&cfg)?;
            set_details("on", false);
            ok_line("Ransomware undo off. ABA's copies age out by themselves.");
            install::reload()?;
            if given(sm, "delete-copies") && cobra::boolean(sm, "delete-copies") {
                hooks::undo_delete_copies()?;
            }
            Ok(())
        }
        "now" => {
            require_admin()?;
            step("Taking a copy");
            ok_line(&hooks::undo_take_copy()?);
            Ok(())
        }
        "list" => {
            require_admin()?;
            println!("{}", hooks::undo_list()?);
            Ok(())
        }
        "restore" => {
            // The restore isn't safe yet in this port (owner check, ACLs and
            // attributes aren't ported, and it runs as administrator in
            // folders the user can write to): refuse before anything runs.
            Err(exitf("Restore isn't available in this build yet."))
        }
        "preview" => {
            require_admin()?;
            let ask = hooks::UndoAsk {
                alert: first(sm).unwrap_or_default(),
                from: cobra::string(sm, "from"),
                paths: sm
                    .get_many::<String>("path")
                    .map(|v| v.cloned().collect())
                    .unwrap_or_default(),
            };
            step("Looking at what changed");
            println!("{}", hooks::undo_plan(&ask)?);
            Ok(())
        }
        _ => Ok(()),
    }
}

// ---- netshield ----

fn netshield_cmd() -> Command {
    cmd(
        "netshield [on|off|status]",
        "Block malware, ads and trackers for every app (DNS filter)",
    )
    .long(
        "NetShield answers name lookups for sites on the block lists you switch on (malware and\n\
         scams, ads and trackers, adult sites, gambling, and more) with \"nowhere\", for every program on\n\
         this PC, and passes every other lookup to the DNS servers you already use.\n\n\
         The lists are public (HaGeZi's DNS blocklists), fetched once a day. If ABA's service stops,\n\
         lookups go straight to your DNS servers: your internet never depends on ABA running.",
    )
    .example(
        "  aba netshield on\n  aba netshield lists ads off\n  aba netshield allow example.com\n  aba netshield pause 60",
    )
    .rule(Rule::Max(1))
    .string_flag(
        "lists",
        None,
        "with on: the lists to switch on, comma-separated (see `aba netshield lists`; default: the ones on before, or malware,ads)",
        "",
    )
    .sub(
        cmd(
            "lists [<list> on|off]",
            "Show the block lists, or switch one on or off",
        )
        .rule(Rule::Max(2)),
    )
    .sub(cmd("allow <site>", "Unblock a site (and everything under it)").rule(Rule::Exact(1)))
    .sub(
        cmd(
            "unallow <site>",
            "Let the lists block a site you unblocked again",
        )
        .rule(Rule::Exact(1)),
    )
    .sub(
        cmd(
            "pause [minutes|off]",
            "Block nothing for a while (60 minutes unless you say)",
        )
        .rule(Rule::Max(1)),
    )
    .sub(cmd("update", "Fetch the block lists now").rule(Rule::NoArgs))
    .sub(cmd("forget", "Clear the list of recently blocked sites").rule(Rule::NoArgs))
}

/// The most sites NetShield lets through.
// guess: the number; the binary's message takes it as %d.
const MAX_ALLOW: usize = 1000;

/// Go: netshield.ParseCategories: list names, checked.
// guess: the error's wording.
fn parse_lists(s: &str) -> anyhow::Result<Vec<String>> {
    let mut out: Vec<String> = Vec::new();
    for l in s
        .split(',')
        .map(|l| l.trim().to_lowercase())
        .filter(|l| !l.is_empty())
    {
        if !NETSHIELD_LISTS.contains(&l.as_str()) {
            return Err(exitf(format!(
                "no NetShield list {} (lists: {})",
                cobra::go_quote(&l),
                NETSHIELD_LISTS.join(", ")
            )));
        }
        if !out.contains(&l) {
            out.push(l);
        }
    }
    Ok(out)
}

fn run_netshield(m: &ArgMatches) -> anyhow::Result<()> {
    let Some((sub, sm)) = m.subcommand() else {
        return match first(m).as_deref() {
            Some("on") => netshield_switch(m, true),
            Some("off") => netshield_switch(m, false),
            None | Some("status") => netshield_status(),
            Some(_) => Err(exitf("use `aba netshield on`, `off` or `status`")),
        };
    };
    match sub {
        "update" => {
            require_admin()?;
            step("Fetching the block lists");
            ok_line(&hooks::netshield_update_lists()?);
            Ok(())
        }
        "forget" => {
            require_admin()?;
            hooks::netshield_forget()?;
            ok_line("Recently blocked sites cleared");
            Ok(())
        }
        _ => {
            require_admin()?;
            let mut cfg = config::load_config()?;
            let ns = &mut cfg.net_shield;
            let a = cobra::args(sm);
            let line = match sub {
                "lists" => match a.len() {
                    0 => {
                        set_details("lists", &ns.categories);
                        for l in NETSHIELD_LISTS {
                            let on = ns.categories.iter().any(|c| c == l);
                            println!("  {l:<10} {}", on_off(on));
                        }
                        println!(
                            "{}",
                            ui::hint("Change one:", "aba netshield lists <list> on|off")
                        );
                        return Ok(());
                    }
                    2 if a[1] == "on" || a[1] == "off" => {
                        parse_lists(&a[0])?;
                        ns.categories.retain(|c| *c != a[0]);
                        if a[1] == "on" {
                            ns.categories.push(a[0].clone());
                        }
                        format!("{} {}", a[0], a[1])
                    }
                    1 => {
                        return Err(exitf(format!(
                            "use `aba netshield lists {} on` or `off`",
                            a[0]
                        )));
                    }
                    _ => return Err(exitf("use `aba netshield lists <list> on` or `off`")),
                },
                "allow" | "unallow" => {
                    let site = hooks::netshield_parse_site(&a[0])?;
                    let had = ns.allow.contains(&site);
                    if sub == "allow" {
                        if !had {
                            if ns.allow.len() >= MAX_ALLOW {
                                return Err(exitf(format!(
                                    "NetShield already lets {MAX_ALLOW} sites through, the most it keeps. Take some off first (aba netshield unallow <site>)"
                                )));
                            }
                            ns.allow.push(site.clone());
                        }
                        format!("{site} unblocked")
                    } else if had {
                        ns.allow.retain(|s| *s != site);
                        format!("{site} is up to the lists again")
                    } else {
                        ok_line(&format!("{site} wasn't unblocked: nothing to do"));
                        return Ok(());
                    }
                }
                "pause" => {
                    let arg = a.first().cloned().unwrap_or_else(|| "60".into());
                    if arg == "off" {
                        ns.paused_until = None;
                        "NetShield is blocking again".to_string()
                    } else {
                        let min = cobra::parse_int_atoi(&arg)
                            .filter(|n| (1..=1440).contains(n))
                            .ok_or_else(|| {
                                exitf("pause takes a number of minutes, 1 to 1440, or off")
                            })?;
                        if !ns.on {
                            return Err(exitf("NetShield is off: nothing to pause"));
                        }
                        let until = Local::now() + Duration::minutes(min);
                        ns.paused_until = Some(until);
                        format!("NetShield paused until {}", until.format("%H:%M"))
                    }
                }
                _ => return Ok(()),
            };
            config::save_config(&cfg)?;
            ok_line(&line);
            install::reload()
        }
    }
}

fn netshield_switch(m: &ArgMatches, on: bool) -> anyhow::Result<()> {
    require_admin()?;
    let mut cfg = config::load_config()?;
    let ns = &mut cfg.net_shield;
    if on {
        if given(m, "lists") {
            ns.categories = parse_lists(&cobra::string(m, "lists"))?;
        }
        if ns.categories.is_empty() {
            ns.categories = vec!["malware".into(), "ads".into()];
        }
    }
    ns.on = on;
    let lists = ns.categories.join(", ");
    config::save_config(&cfg)?;
    set_details("on", on);
    if on {
        ok_line(&format!(
            "NetShield on: {lists}. The lists download in the background."
        ));
    } else {
        ok_line("NetShield off");
    }
    install::reload()
}

fn netshield_status() -> anyhow::Result<()> {
    require_admin()?;
    let cfg = config::load_config()?;
    let ns = &cfg.net_shield;
    set_details("on", ns.on);
    println!(
        "NetShield is {}{}.  {}",
        on_off(ns.on),
        if ns.on {
            format!(": {}", ns.categories.join(", "))
        } else {
            String::new()
        },
        ui::hint("Change:", "aba netshield on|off")
    );
    if ns.on
        && let Ok(s) = hooks::netshield_status()
    {
        println!("{s}");
    }
    Ok(())
}

// ---- canary ----

#[derive(Default, Deserialize)]
#[serde(default)]
struct CanaryArg {
    email: String,
}

fn run_canary(m: &ArgMatches) -> anyhow::Result<()> {
    let Some(("on", sm)) = m.subcommand() else {
        require_admin()?;
        let cfg = config::load_config()?;
        let sec = config::load_secrets()?;
        let n = sec.canary.tokens.len();
        set_details("on", cfg.canary_enabled && n > 0);
        if cfg.canary_enabled && n > 0 {
            // guess: how the pieces join ("Canary tokens are ", ", emailing ", ": ").
            println!(
                "Canary tokens are on, emailing {}: {n} token(s).",
                sec.canary.email
            );
        } else {
            println!(
                "Canary tokens are off.  {}",
                ui::hint("Make them:", "aba canary on --email you@example.com")
            );
        }
        return Ok(());
    };
    let email = if given(sm, "email") {
        cobra::string(sm, "email")
    } else {
        super::json::read_stdin_json::<CanaryArg>(&["email"])?.email
    };
    require_admin()?;
    if !crate::appapi::act::prepare::valid_email(&email) {
        return Err(exitf(format!(
            "{} isn't an email address",
            cobra::go_quote(&email)
        )));
    }
    let mut cfg = config::load_config()?;
    step("Making canary tokens");
    let mut sec = config::load_secrets()?;
    let n = install::make_canary_tokens(&mut cfg, &mut sec, &email)?;
    set_details("tokens", n);
    ok_line(&format!("{n} canary token(s), alerts go to {email}"));
    install::reload()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggestions_by_id() {
        let s = |id: &str| views_trust::Suggestion {
            id: id.into(),
            rule: config::IgnoreRule {
                path: id.into(),
                ..Default::default()
            },
            count: 1,
            tier: "info".into(),
            last: None,
            alerts: Vec::new(),
        };
        let all = || vec![s("aa"), s("bb"), s("cc")];
        let r = pick_suggestions(all(), " BB,aa,bb,").unwrap();
        assert_eq!(
            (r[0].path.as_str(), r[1].path.as_str(), r.len()),
            ("bb", "aa", 2)
        );
        assert!(pick_suggestions(all(), "aa,zz").is_err());
        assert!(pick_suggestions(all(), " , ").is_err());
    }
}
