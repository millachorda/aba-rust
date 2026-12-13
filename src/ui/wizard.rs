//! The setup wizard: the questions `aba install` and `aba configure` ask.

use std::borrow::Cow;
use std::collections::HashMap;
use std::rc::Rc;

use super::form::{ErrUserAborted, Field, Form, Group, Value, option};
use super::theme::{CODE, DIM, FAINTER, GOOD, PLAIN, WARN, kv, rand_byte, truncate, width};
use crate::baits::{self, Availability};
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_FREEZE, Action, Config, EmailConfig, NtfyConfig, Secrets,
    TIER_CRITICAL, TIER_INFO, TIER_WARN, Tier, UserInfo,
};
use crate::install::{self, Options};
use crate::{minertrap, paths, platform};

/// TrapsAvailable says which traps setup offers: the clipboard bait and the
/// miner trap, where they work. (Go keeps it in a variable so the previews
/// show the Windows screens from any system; on Windows both always work.)
pub fn traps_available() -> (bool, bool) {
    (install::clipboard_bait_supported(), minertrap::supported())
}

// The two traps' questions, in the words of the setup program too
// (installer/aba.iss).
const CLIPPERS_TITLE: &str = "Detect clippers?";
const CLIPPERS_WHY: &str = "Clippers swap a crypto wallet address you copy for the attacker's. When you're away from your PC, ABA puts a fake address on the clipboard and freezes any program that swaps it. Your clipboard is put back.";
const MINERS_TITLE: &str = "Detect hidden crypto miners?";

fn miners_why() -> String {
    format!(
        "Hidden crypto miners use your {pc} to make money for someone else. ABA points the known mining pools at a fake one on this {pc} and freezes any program that tries to mine there. Turn it off if you mine on purpose.",
        pc = platform::PC
    )
}

/// WizardInput is what the wizard knows before asking.
#[derive(Clone, Debug, Default)]
pub struct WizardInput {
    pub user: UserInfo,
    pub plan: Vec<Availability>,
    /// None on first install
    pub existing: Option<Config>,
    /// may be empty
    pub secrets: Option<Secrets>,
    /// `aba configure`: start on "Change settings"
    pub change: bool,
}

// Setup modes. A first install offers Recommended (three questions) or
// Customize (everything); a re-run offers Keep (repair/upgrade with the
// current settings) or Customize.
pub(crate) const MODE_RECOMMENDED: &str = "recommended";
pub(crate) const MODE_CUSTOM: &str = "custom";
pub(crate) const MODE_KEEP: &str = "keep";

/// What the form's hide functions, review and finish need besides the answers.
struct Ctx {
    ex: Option<Config>,
    sec: Secrets,
    /// the options before any answer (baits and preset come from the form)
    o: Options,
    sync_note: String,
    sync_ids: Vec<String>,
    clip_ok: bool,
    miner_ok: bool,
    traps_unasked: bool,
    update_unasked: bool,
}

impl Ctx {
    fn traps_asked(&self, f: &Form) -> bool {
        (self.clip_ok || self.miner_ok) && (f.str("mode") != MODE_KEEP || self.traps_unasked)
    }
}

/// wizard is the setup form plus what turns its answers into install options.
pub(crate) struct Wizard {
    pub(crate) form: Form,
    ctx: Rc<Ctx>,
}

/// RunWizard asks everything and returns install options. ok=false if cancelled.
pub fn run_wizard(r#in: WizardInput) -> anyhow::Result<(Options, bool)> {
    let mut w = new_wizard(r#in);
    if let Err(e) = w.form.run() {
        if e.downcast_ref::<ErrUserAborted>().is_some() {
            return Ok((Options::default(), false));
        }
        return Err(e);
    }
    Ok(w.finish())
}

/// KeepOptions is the "Keep my settings" answer without showing the form:
/// what's installed now is repaired or upgraded in place, and nothing is asked
/// (`aba install --yes --keep-settings`, which the setup program uses).
pub fn keep_options(r#in: WizardInput) -> Options {
    let ex_update = r#in.existing.as_ref().map(|e| e.auto_update);
    let (mut o, _) = new_wizard(r#in).finish();
    if let Some(u) = ex_update {
        // The form would ask an install from before automatic updates existed
        // whether it wants them. Nobody is being asked here, so nothing changes.
        o.auto_update = u;
    }
    // The same for the traps: what's there stays (None: as it is).
    o.clipboard_bait = None;
    o.miner_trap = None;
    o
}

fn s(v: impl Into<String>) -> Value {
    Value::Str(v.into())
}

fn row(k: &str, v: impl Into<String>) -> [String; 2] {
    [k.to_string(), v.into()]
}

fn pad(s: &str, w: usize) -> String {
    format!("{s}{}", " ".repeat(w.saturating_sub(s.chars().count())))
}

pub(crate) fn new_wizard(r#in: WizardInput) -> Wizard {
    let ex = r#in.existing.clone();
    let sec = r#in.secrets.clone().unwrap_or_default();
    let mut o = Options {
        clean_recent: true,
        preset: "balanced".into(),
        learning_days: 3,
        phone_min_tier: TIER_WARN,
        ..Default::default()
    };
    let mut mode = MODE_RECOMMENDED;
    if let Some(ex) = &ex {
        mode = if r#in.change { MODE_CUSTOM } else { MODE_KEEP };
        o.preset = ex.preset.clone();
        o.clean_recent = ex.clean_recent;
        o.phone_min_tier = ex.phone_min_tier.clone();
        o.keep_learning = true;
        o.learning_days = 0;
        for b in &ex.baits {
            if !b.path.is_empty() {
                o.custom_baits.push(b.path.clone());
            }
        }
    }

    // ---- baits ----
    let existing: HashMap<&str, bool> = ex
        .iter()
        .flat_map(|e| &e.baits)
        .map(|b| (b.id.as_str(), true))
        .collect();
    let form_w = width().saturating_sub(2).min(96);
    let mut opts = Vec::new();
    let mut skipped = Vec::new();
    let name_w = r#in
        .plan
        .iter()
        .filter(|a| a.available)
        .map(|a| a.spec.name.len())
        .max()
        .unwrap_or(0);
    // One line per bait: name, then its note cut to what fits (border,
    // cursor and tick take 7 columns).
    let note_w = form_w.saturating_sub(7 + name_w + 2);
    for a in &r#in.plan {
        if !a.available {
            skipped.push(format!("{} ({})", a.spec.name, a.reason));
            continue;
        }
        let mut pre = a.spec.default;
        if let Some(ex) = &ex {
            // What you had, plus recommended baits that didn't exist yet when
            // you last went through setup.
            pre = existing.contains_key(a.spec.id.as_str())
                || (a.spec.default && a.spec.since > ex.version);
        }
        if pre {
            o.baits.push(a.spec.id.clone());
        }
        let synced = a
            .spec
            .synced
            .as_ref()
            .map(|f| f(&r#in.user))
            .unwrap_or_default();
        let note = if !synced.is_empty() {
            WARN.render("syncs")
                + &FAINTER.render(&format!(
                    " · {}",
                    truncate(&synced, note_w.saturating_sub(8))
                ))
        } else if !a.spec.caveat.is_empty() {
            WARN.render("opt-in")
                + &FAINTER.render(&format!(
                    " · {}",
                    truncate(&a.spec.caveat, note_w.saturating_sub(9))
                ))
        } else {
            FAINTER.render(&truncate(&a.spec.description, note_w))
        };
        opts.push(
            option(
                format!("{}  {note}", pad(&a.spec.name, name_w)),
                a.spec.id.clone(),
            )
            .selected(pre),
        );
    }
    let mut baits_desc =
        "Every one is fake and harmless. The recommended ones are already ticked.".to_string();
    if !skipped.is_empty() {
        baits_desc += &format!(
            "\n{}",
            FAINTER.render(&format!(
                "Left out so fake data never gets in the way of your real apps: {}.",
                skipped.join(", ")
            ))
        );
    }

    // Baits in folders that sync to a cloud: the recommended setup asks once
    // whether to plant them there too (yes by default).
    let (sync_note, sync_ids) = baits::sync_note(&r#in.plan, &r#in.user, &o.baits);

    // ---- response ----
    let opt_w = config::PRESETS
        .iter()
        .map(|p| p.name.len())
        .max()
        .unwrap_or(0);
    let mut preset_opts: Vec<_> = config::PRESETS
        .iter()
        .map(|p| {
            option(
                format!("{}  ", pad(&p.name, opt_w)) + &FAINTER.render(&preset_short(&p.id)),
                p.id.clone(),
            )
        })
        .collect();
    preset_opts.push(option(
        format!("{}  ", pad("Custom", opt_w)) + &FAINTER.render(&preset_short("custom")),
        "custom",
    ));
    let (warn_acts, crit_acts) = match &ex {
        Some(ex) if ex.preset == "custom" => {
            let get = |t: &Tier| -> Vec<String> {
                ex.responses
                    .get(t)
                    .into_iter()
                    .flatten()
                    .map(|a| a.as_str().to_string())
                    .collect()
            };
            (get(&TIER_WARN), get(&TIER_CRITICAL))
        }
        _ => (
            Vec::new(),
            vec![
                ACTION_FREEZE.as_str().to_string(),
                ACTION_BLOCK_PROGRAM.as_str().to_string(),
            ],
        ),
    };
    let action_opts = || {
        config::ALL_ACTIONS
            .iter()
            .map(|a| option(a.describe(), a.as_str()))
            .collect::<Vec<_>>()
    };

    let mut learning = o.learning_days.to_string();
    let mut learn_opts = vec![
        option(format!("3 days {}", FAINTER.render("recommended")), "3"),
        option("7 days", "7"),
        option("No, respond fully right away", "0"),
    ];
    if ex.is_some() {
        learn_opts.insert(0, option("Keep the current setting", "keep"));
        learning = "keep".into();
    }

    // ---- phone ----
    let p = &sec.phone;
    let mut ntfy_server = p.ntfy.server.clone();
    if ntfy_server.is_empty() {
        ntfy_server = "https://ntfy.sh".into();
    }
    let mut ntfy_topic = p.ntfy.topic.clone();
    if ntfy_topic.is_empty() {
        ntfy_topic = format!("aba-{}", random_word().to_lowercase());
    }
    let em = &p.email;
    let em_port = if em.port != 0 {
        em.port.to_string()
    } else {
        "587".into()
    };

    // ---- extras ----
    let canary_on = !sec.canary.email.is_empty();
    // Configs from before auto-update existed haven't chosen yet: suggest on.
    let update_unasked = ex.as_ref().is_some_and(|e| e.version < 2);
    let auto_update = ex.is_none() || update_unasked || ex.as_ref().is_some_and(|e| e.auto_update);
    // The traps: recommended, so suggested on, except to an install that
    // already chose (from config version 5, setup asks).
    let (clip_ok, miner_ok) = traps_available();
    let traps_unasked = ex
        .as_ref()
        .is_some_and(|e| e.version < config::TRAPS_ASKED_SINCE);
    let catch_clippers =
        ex.is_none() || traps_unasked || ex.as_ref().is_some_and(|e| e.clipboard_bait);
    let catch_miners = ex.is_none() || traps_unasked || ex.as_ref().is_some_and(|e| e.miner_trap);
    let mut trap_fields = Vec::new();
    if clip_ok {
        trap_fields.push(
            Field::confirm("clippers", CLIPPERS_TITLE)
                .description(format!("{} {CLIPPERS_WHY}", GOOD.render("Recommended.")))
                .affirmative("Yes, detect them")
                .negative("No")
                .value(Value::Bool(catch_clippers)),
        );
    }
    if miner_ok {
        trap_fields.push(
            Field::confirm("miners", MINERS_TITLE)
                .description(format!(
                    "{} {}",
                    GOOD.render(&format!(
                        "Recommended, unless you mine crypto on this {} yourself.",
                        platform::PC
                    )),
                    miners_why()
                ))
                .affirmative("Yes, detect them")
                .negative("No")
                .value(Value::Bool(catch_miners)),
        );
    }
    if trap_fields.is_empty() {
        trap_fields.push(Field::note("")); // never shown: a group can't be empty
    }

    let ctx = Rc::new(Ctx {
        ex: ex.clone(),
        sec: sec.clone(),
        o: o.clone(),
        sync_note: sync_note.clone(),
        sync_ids,
        clip_ok,
        miner_ok,
        traps_unasked,
        update_unasked,
    });
    let custom = |f: &Form| f.str("mode") == MODE_CUSTOM;
    let keep = |f: &Form| f.str("mode") == MODE_KEEP;

    // ---- the intro ----
    let (intro, mode_sel) = if ex.is_none() {
        (
            Field::note("Let's set up your tripwires").description(format!(
                "ABA plants fake passwords, wallets and app data around your {}. Nothing legitimate ever reads them, so when something does, ABA freezes it, cuts its internet and tells you, before your real data leaves.\n\n{}{}{}",
                platform::PC,
                DIM.render("Protecting "),
                PLAIN.render(&r#in.user.name),
                DIM.render(&format!("  ·  {}", r#in.user.profile))
            )),
            Field::select("mode", "How would you like to set it up?").options(vec![
                option(
                    format!(
                        "Recommended  {}",
                        FAINTER.render(&format!(
                            "{} baits · Balanced response · a few quick questions",
                            o.baits.len()
                        ))
                    ),
                    MODE_RECOMMENDED,
                ),
                option(
                    format!(
                        "Customize    {}",
                        FAINTER.render("pick baits, response, phone alerts and extras")
                    ),
                    MODE_CUSTOM,
                ),
            ]),
        )
    } else {
        (
            Field::note("Change your setup").description(format!(
                "A Better Antivirus is already installed for {}.\n{}",
                PLAIN.render(&r#in.user.name),
                DIM.render("Your alerts, trusted programs and planted baits are kept either way.")
            )),
            Field::select("mode", "What would you like to do?").options(vec![
                option(
                    format!(
                        "Keep my settings  {}",
                        FAINTER.render("repair or upgrade the install, change nothing")
                    ),
                    MODE_KEEP,
                ),
                option(
                    format!(
                        "Change settings   {}",
                        FAINTER.render("baits, response, phone alerts, extras")
                    ),
                    MODE_CUSTOM,
                ),
            ]),
        )
    };

    let review = {
        let c = ctx.clone();
        move |f: &Form| {
            let mode = f.str("mode");
            let mut tr = TrapAnswers {
                asked: c.traps_asked(f),
                clip_ok: c.clip_ok,
                miner_ok: c.miner_ok,
                clippers: f.bool("clippers"),
                miners: f.bool("miners"),
            };
            if let (false, Some(ex)) = (tr.asked, &c.ex) {
                (tr.clippers, tr.miners) = (ex.clipboard_bait, ex.miner_trap);
            }
            let preset = f.str("preset");
            review_summary(
                &mode,
                f.list("baits").len() + c.o.custom_baits.len(),
                &preset,
                &f.str("phone"),
                &f.str("ntfy_topic"),
                f.bool("canary") && mode == MODE_CUSTOM
                    || (mode == MODE_KEEP && !f.str("canary_email").is_empty()),
                f.bool("auto_update"),
                &f.str("learning"),
                warn_responds(&preset, &f.list("warn_acts")),
                &tr,
            )
        }
    };

    let c1 = ctx.clone();
    let c2 = ctx.clone();
    let c3 = ctx.clone();
    let form = Form::new(vec![
        Group::new(vec![intro, mode_sel.value(s(mode))]),
        Group::new(vec![
            Field::confirm(
                "plant_synced",
                "Plant decoys in the folders that sync to the cloud too?",
            )
            .description(sync_note)
            .affirmative("Yes, plant them")
            .negative("No, leave those folders out")
            .value(Value::Bool(true)),
        ])
        .hide(move |f| f.str("mode") != MODE_RECOMMENDED || c1.sync_note.is_empty()),
        Group::new(vec![
            Field::multi_select("baits", "Which baits should ABA plant?")
                .description(baits_desc)
                .height((opts.len() + 2).min(14))
                .options(opts)
                .value(Value::List(o.baits.clone()))
                .validate_list(|v| {
                    if v.is_empty() {
                        return Err("pick at least one bait");
                    }
                    Ok(())
                }),
        ])
        .hide(move |f| !custom(f)),
        Group::new(vec![
            Field::select(
                "preset",
                "What should happen when something takes the bait?",
            )
            .description_fn(|f| preset_detail(&f.str("preset")))
            .options(preset_opts)
            .value(s(o.preset.clone())),
        ])
        .hide(move |f| !custom(f)),
        Group::new(vec![
            Field::multi_select("warn_acts", "For SUSPICIOUS readers")
                .description("Signed apps in user folders, scripting runtimes, Windows programs.")
                .options(action_opts())
                .value(Value::List(warn_acts)),
            Field::multi_select("crit_acts", "For CRITICAL readers")
                .description("Unsigned programs in Temp/AppData/Downloads, script hosts, anything that sweeps several apps' data.")
                .options(action_opts())
                .value(Value::List(crit_acts)),
        ])
        .hide(move |f| !custom(f) || f.str("preset") != "custom"),
        Group::new(vec![
            Field::select("learning", "Start in learning mode?")
                .description("Critical threats are stopped either way. Learning mode only holds back the response to merely suspicious programs for a few days, so your own apps just raise an alert you can answer with one click: \"It's mine\".")
                .options(learn_opts)
                .value(s(learning)),
        ])
        .hide(move |f| !custom(f) || !warn_responds(&f.str("preset"), &f.list("warn_acts"))),
        Group::new(vec![
            Field::select("phone", "Get alerts on your phone too?")
                .description(format!(
                    "They reach you when you're away, and still get out while the {} is isolated.",
                    platform::PC
                ))
                .options(vec![
                    option("Not now", ""),
                    option(format!("ntfy      {}", FAINTER.render("free app, no account: the easiest")), "ntfy"),
                    option(format!("Discord   {}", FAINTER.render("a webhook into your server")), "discord"),
                    option(format!("Pushover  {}", FAINTER.render("if you already use it")), "pushover"),
                    option(format!("Email     {}", FAINTER.render("through your mail provider's SMTP")), "email"),
                ])
                .value(s(p.kind.clone())),
        ])
        .hide(keep),
        Group::new(vec![
            Field::note("Phone alerts with ntfy").description(format!(
                "{}  Install the free {} app from the App Store or Google Play.\n{}  Tap {} and subscribe to the topic below.\n{}  That's it. Setup ends by sending a test, so you'll know it works.",
                GOOD.render("1"),
                PLAIN.render("ntfy"),
                GOOD.render("2"),
                PLAIN.render("+"),
                GOOD.render("3")
            )),
            Field::input("ntfy_topic", "Topic")
                .description("Anyone who knows it can read your alerts, so keep it hard to guess.")
                .value(s(ntfy_topic))
                .validate(not_empty),
            Field::input("ntfy_server", "Server")
                .value(s(ntfy_server))
                .validate(valid_url),
            Field::input("ntfy_token", "Access token")
                .description("Only for protected topics on your own server.")
                .password()
                .value(s(p.ntfy.token.clone())),
        ])
        .hide(move |f| keep(f) || f.str("phone") != "ntfy"),
        Group::new(vec![
            Field::input("webhook", "Discord webhook URL")
                .description("Server Settings › Integrations › Webhooks › New Webhook › Copy Webhook URL")
                .password()
                .value(s(p.discord.webhook_url.clone()))
                .validate(valid_url),
        ])
        .hide(move |f| keep(f) || f.str("phone") != "discord"),
        Group::new(vec![
            Field::input("po_app", "Pushover application token")
                .password()
                .value(s(p.pushover.app_token.clone()))
                .validate(not_empty),
            Field::input("po_user", "Pushover user key")
                .password()
                .value(s(p.pushover.user_key.clone()))
                .validate(not_empty),
        ])
        .hide(move |f| keep(f) || f.str("phone") != "pushover"),
        Group::new(vec![
            Field::input("em_host", "SMTP server")
                .placeholder("smtp.gmail.com")
                .value(s(em.host.clone()))
                .validate(not_empty),
            Field::input("em_port", "Port")
                .description("587 = STARTTLS, 465 = TLS")
                .value(s(em_port))
                .validate(|v| match go_atoi(v) {
                    Some(_) => Ok(()),
                    None => Err("a number"),
                }),
            Field::input("em_user", "Username").value(s(em.username.clone())),
            Field::input("em_pass", "Password")
                .description("For Gmail and Outlook, an app password.")
                .password()
                .value(s(em.password.clone())),
            Field::input("em_to", "Send alerts to")
                .value(s(em.to.clone()))
                .validate(valid_email),
        ])
        .hide(move |f| keep(f) || f.str("phone") != "email"),
        Group::new(vec![
            Field::select("min_tier", "Which alerts should reach your phone?")
                .options(vec![
                    option(
                        format!("Suspicious and critical {}", FAINTER.render("recommended")),
                        TIER_WARN.as_str(),
                    ),
                    option("Critical only", TIER_CRITICAL.as_str()),
                    option("Everything", TIER_INFO.as_str()),
                ])
                .value(s(o.phone_min_tier.as_str())),
        ])
        .hide(move |f| !custom(f) || f.str("phone").is_empty()),
        Group::new(trap_fields).hide(move |f| !c2.traps_asked(f)),
        Group::new(vec![
            Field::confirm("canary", "Add canary tokens?")
                .description(format!(
                    "ABA hides fake AWS keys and a tracking link inside your baits, made with the free canarytokens.org service. If a stealer gets away with your files and USES them later, you get an email, even if this {} never got the chance to warn you.\n{}",
                    platform::PC,
                    FAINTER.render("Your email address is shared with canarytokens.org.")
                ))
                .value(Value::Bool(canary_on)),
        ])
        .hide(move |f| !custom(f)),
        Group::new(vec![
            Field::input("canary_email", "Email for canary alerts")
                .value(s(sec.canary.email.clone()))
                .validate(valid_email),
        ])
        .hide(move |f| !custom(f) || !f.bool("canary")),
        Group::new(vec![
            Field::confirm("clean_recent", "Keep baits out of your Recent files?")
                .description("If you open a bait yourself, Windows lists it under Recent files, and apps like Copilot then read it. ABA removes those shortcuts automatically.")
                .value(Value::Bool(o.clean_recent)),
        ])
        .hide(move |f| !custom(f)),
        Group::new(vec![
            Field::confirm("auto_update", "Keep A Better Antivirus up to date automatically?")
                .description("Once a day it checks GitHub and installs a new version, but only if the release is signed with ABA's release key and the download matches its signed checksum.")
                .affirmative("Yes, automatically")
                .negative("No, I'll update myself")
                .value(Value::Bool(auto_update)),
        ])
        .hide(move |f| keep(f) && !c3.update_unasked),
        Group::new(vec![
            Field::note("Ready").description_fn(review),
            Field::confirm(
                "confirm",
                if ex.is_some() { "Go ahead?" } else { "Install A Better Antivirus?" },
            )
            .affirmative(if ex.is_some() { "Apply" } else { "Install" })
            .negative("Cancel")
            .value(Value::Bool(true)),
        ]),
    ])
    .width(form_w);
    Wizard { form, ctx }
}

impl Wizard {
    /// The install options the answers make; false if the last answer was Cancel.
    pub(crate) fn finish(&self) -> (Options, bool) {
        let (f, c) = (&self.form, &self.ctx);
        let mut o = c.o.clone();
        o.baits = f.list("baits");
        o.preset = f.str("preset");
        if !f.bool("confirm") {
            return (o, false);
        }
        let mode = f.str("mode");
        let custom = mode == MODE_CUSTOM;
        let auto_update = f.bool("auto_update");
        let warn_acts = f.list("warn_acts");
        // The traps: set as answered, and only when they were asked about.
        o.clipboard_bait = None;
        o.miner_trap = None;
        if c.traps_asked(f) {
            if c.clip_ok {
                o.clipboard_bait = Some(f.bool("clippers"));
            }
            if c.miner_ok {
                o.miner_trap = Some(f.bool("miners"));
            }
        }
        if let (MODE_KEEP, Some(ex)) = (mode.as_str(), &c.ex) {
            // Same settings as now; only the install itself is redone.
            if ex.preset == "custom" {
                o.responses = ex.responses.clone();
            }
            o.phone = c.sec.phone.clone();
            o.canary_email = c.sec.canary.email.clone();
            o.auto_update = auto_update;
            return (o, true);
        }
        if o.preset == "custom" {
            o.responses = Default::default();
            for (t, key) in [(TIER_WARN, "warn_acts"), (TIER_CRITICAL, "crit_acts")] {
                let acts: Vec<Action> = f
                    .list(key)
                    .into_iter()
                    .map(|a| Action(Cow::Owned(a)))
                    .collect();
                if !acts.is_empty() {
                    o.responses.insert(t, acts);
                }
            }
        }
        if mode == MODE_RECOMMENDED && !f.bool("plant_synced") {
            o.baits = without(&o.baits, &c.sync_ids);
        }
        let mut learning = f.str("learning");
        if (mode == MODE_RECOMMENDED || !warn_responds(&o.preset, &warn_acts)) && learning != "keep"
        {
            learning = "0".into(); // nothing for learning mode to hold back with this response
        }
        if learning == "keep" {
            o.keep_learning = true;
        } else {
            o.keep_learning = false;
            o.learning_days = go_atoi(&learning).unwrap_or(0);
        }
        o.phone_min_tier = Tier(Cow::Owned(f.str("min_tier")));
        o.clean_recent = f.bool("clean_recent");
        o.auto_update = auto_update;
        let kind = f.str("phone");
        o.phone = config::PhoneConfig {
            kind: kind.clone(),
            ..Default::default()
        };
        let t = |k: &str| f.str(k).trim().to_string();
        match kind.as_str() {
            "ntfy" => {
                o.phone.ntfy = NtfyConfig {
                    server: t("ntfy_server"),
                    topic: t("ntfy_topic"),
                    token: f.str("ntfy_token"),
                }
            }
            "discord" => o.phone.discord.webhook_url = t("webhook"),
            "pushover" => {
                o.phone.pushover.app_token = t("po_app");
                o.phone.pushover.user_key = t("po_user");
            }
            "email" => {
                let port = go_atoi(&f.str("em_port")).unwrap_or(0);
                o.phone.email = EmailConfig {
                    host: t("em_host"),
                    port,
                    username: f.str("em_user"),
                    password: f.str("em_pass"),
                    to: t("em_to"),
                    implicit_tls: port == 465,
                    ..c.sec.phone.email.clone()
                };
            }
            _ => {}
        }
        if f.bool("canary") && custom {
            o.canary_email = t("canary_email");
        } else if mode == MODE_RECOMMENDED {
            o.canary_email = String::new();
        }
        (o, true)
    }

    /// Previews: walk a given path.
    #[cfg(feature = "preview")]
    pub(crate) fn set_mode(&mut self, mode: &str, phone: &str) {
        self.form.set("mode", s(mode));
        self.form.set("phone", s(phone));
    }
}

/// strconv.Atoi: an optional sign and decimal digits, nothing else.
fn go_atoi(s: &str) -> Option<i64> {
    let d = s.strip_prefix(['+', '-']).unwrap_or(s);
    if d.is_empty() || !d.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

/// presetDetail explains a response preset in plain words.
fn preset_detail(id: &str) -> String {
    match id {
        "alert" => "Tell you, and nothing else. ABA never touches a process or the network.".into(),
        "balanced" => format!(
            "A critical reader (an unsigned program from Temp or Downloads, a script host, anything going through several apps' data) is frozen and cut off from the internet; the rest of your {} stays online. Merely suspicious readers just alert you.",
            platform::PC
        ),
        "strict" => format!(
            "Critical readers are frozen and the whole {} is cut off from the network until you say so. Suspicious readers are frozen too: expect to confirm a few of your own apps at first.",
            platform::PC
        ),
        "custom" => "Choose what happens for suspicious and for critical readers yourself.".into(),
        _ => String::new(),
    }
}

/// trapAnswers is what the review says about the traps.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct TrapAnswers {
    /// the questions were on screen
    pub(crate) asked: bool,
    /// offered on this system
    pub(crate) clip_ok: bool,
    pub(crate) miner_ok: bool,
    pub(crate) clippers: bool,
    pub(crate) miners: bool,
}

impl TrapAnswers {
    /// rows are the review's lines about the traps.
    fn rows(&self) -> Vec<[String; 2]> {
        let mut rows = Vec::new();
        if self.clip_ok {
            if self.clippers {
                rows.push(row(
                    "Clippers",
                    "detected".to_string()
                        + &FAINTER
                            .render("  ·  a fake wallet address when you're away from your PC"),
                ));
            } else {
                rows.push(row(
                    "Clippers",
                    FAINTER.render("not watched  ·  turn on later with ")
                        + &CODE.render("aba clipboard on"),
                ));
            }
        }
        if self.miner_ok {
            if self.miners {
                rows.push(row(
                    "Miners",
                    "detected".to_string()
                        + &FAINTER
                            .render(&format!("  ·  a fake mining pool on this {}", platform::PC)),
                ));
            } else {
                rows.push(row(
                    "Miners",
                    FAINTER.render("not watched  ·  turn on later with ")
                        + &CODE.render("aba miners on"),
                ));
            }
        }
        rows
    }
}

/// reviewSummary is the last screen before installing: what's about to happen.
#[allow(clippy::too_many_arguments)]
pub(crate) fn review_summary(
    mode: &str,
    n_baits: usize,
    preset: &str,
    phone: &str,
    topic: &str,
    canary: bool,
    auto_update: bool,
    learning: &str,
    learning_matters: bool,
    traps: &TrapAnswers,
) -> String {
    if mode == MODE_KEEP {
        let mut s = format!(
            "ABA will be reinstalled in place with your current settings:\n{}",
            FAINTER.render("program files, the background service, Windows auditing and your baits are checked and repaired.")
        );
        if traps.asked {
            s += &format!("\n\nAnd from now on:\n{}", kv(&traps.rows()));
        }
        return s;
    }
    let name = match preset {
        "alert" => "Alert only",
        "balanced" => "Balanced",
        "strict" => "Strict",
        "custom" => "Custom",
        _ => "",
    };
    let mut rows = vec![
        row("Baits", format!("{n_baits} fake files and app profiles")),
        row(
            "Response",
            name.to_string() + &FAINTER.render(&format!("  ·  {}", preset_short(preset))),
        ),
    ];
    if learning_matters && learning != "0" && learning != "keep" && mode == MODE_CUSTOM {
        rows.push(row(
            "Learning",
            format!("{learning} days")
                + &FAINTER.render("  ·  critical threats are stopped from the start"),
        ));
    }
    match phone {
        "" => rows.push(row(
            "Phone",
            FAINTER.render("off  ·  turn on later with ") + &CODE.render("aba configure"),
        )),
        "ntfy" => rows.push(row(
            "Phone",
            format!("ntfy, topic {topic}") + &FAINTER.render("  ·  a test is sent at the end"),
        )),
        _ => {
            let mut c = phone.chars();
            let cap: String = c
                .next()
                .map(|x| x.to_uppercase().collect())
                .unwrap_or_default();
            rows.push(row(
                "Phone",
                cap + c.as_str() + &FAINTER.render("  ·  a test is sent at the end"),
            ));
        }
    }
    if canary {
        rows.push(row("Canary", "on"));
    }
    rows.extend(traps.rows());
    if auto_update {
        rows.push(row(
            "Updates",
            "automatic".to_string() + &FAINTER.render("  ·  signed releases only"),
        ));
    } else {
        rows.push(row(
            "Updates",
            "manual".to_string() + &FAINTER.render("  ·  ") + &CODE.render("aba update"),
        ));
    }
    rows.push(row("Installs to", paths::install_dir()));
    kv(&rows)
}

fn preset_short(id: &str) -> String {
    match id {
        "alert" => "alerts only, never acts".into(),
        "balanced" => "critical readers frozen and cut off".into(),
        "strict" => format!("critical: {} isolated · suspicious: frozen", platform::PC),
        _ => "your own choice of actions".into(),
    }
}

/// warnResponds reports whether suspicious (warn) readers get any response
/// beyond an alert; only then does learning mode change anything.
fn warn_responds(preset: &str, custom_warn: &[String]) -> bool {
    if preset == "custom" {
        return !custom_warn.is_empty();
    }
    config::preset_by_id(preset)
        .is_some_and(|p| p.responses.get(&TIER_WARN).is_some_and(|a| !a.is_empty()))
}

fn not_empty(s: &str) -> Result<(), &'static str> {
    if s.trim().is_empty() {
        return Err("required");
    }
    Ok(())
}

/// Go: url.Parse, then an http(s) scheme and a host.
// shortcut: checks the shape (scheme://host…) without Go's full URL grammar;
// use the url crate if odd URLs must be told apart exactly like Go.
pub(crate) fn valid_url(s: &str) -> Result<(), &'static str> {
    const MSG: &str = "enter a full URL starting with https://";
    let s = s.trim();
    let Some((scheme, rest)) = s.split_once("://") else {
        return Err(MSG);
    };
    let scheme = scheme.to_ascii_lowercase();
    if scheme != "https" && scheme != "http" {
        return Err(MSG);
    }
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    if host.is_empty() || s.chars().any(|c| c.is_control() || c == ' ') {
        return Err(MSG);
    }
    Ok(())
}

/// Go: net/mail.ParseAddress ("me@example.com" or "Me <me@example.com>").
// shortcut: dot-atom addresses only (no quoted local parts or comments), as
// people type them; port net/mail's parser if those must pass.
pub(crate) fn valid_email(s: &str) -> Result<(), &'static str> {
    const MSG: &str = "enter a valid email address";
    let s = s.trim();
    let addr = match (s.rfind('<'), s.strip_suffix('>')) {
        (Some(i), Some(_)) => &s[i + 1..s.len() - 1],
        _ => s,
    };
    let Some((local, domain)) = addr.rsplit_once('@') else {
        return Err(MSG);
    };
    let atom = |p: &str| {
        !p.is_empty()
            && p.split('.').all(|a| {
                !a.is_empty()
                    && a.chars().all(|c| {
                        c.is_alphanumeric() || !c.is_ascii() || "!#$%&'*+-/=?^_`{|}~".contains(c)
                    })
            })
    };
    if !atom(local) || !atom(domain) {
        return Err(MSG);
    }
    Ok(())
}

fn random_word() -> String {
    const LETTERS: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    (0..10)
        .map(|_| LETTERS[rand_byte() as usize % LETTERS.len()] as char)
        .collect()
}

/// without returns xs minus the ones in drop.
fn without(xs: &[String], drop: &[String]) -> Vec<String> {
    xs.iter().filter(|x| !drop.contains(x)).cloned().collect()
}
