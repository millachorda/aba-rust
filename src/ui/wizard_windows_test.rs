// wizard_windows_test.go
use std::collections::HashSet;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};

use super::form::{FormState, key};
use super::wizard::{
    MODE_KEEP, MODE_RECOMMENDED, TrapAnswers, new_wizard, review_summary, valid_email, valid_url,
};
use super::*;
use crate::baits;
use crate::config::{
    self, BaitConfig, DiscordConfig, NtfyConfig, PhoneConfig, Secrets, TIER_CRITICAL, UserInfo,
};
use crate::install::Options;

// Keys as a terminal sends them (crossterm's events).
fn enter() -> KeyEvent {
    key(KeyCode::Enter)
}
fn down() -> KeyEvent {
    key(KeyCode::Down)
}
fn up() -> KeyEvent {
    key(KeyCode::Up)
}
fn back() -> KeyEvent {
    key(KeyCode::BackTab)
}
fn ch(c: char) -> KeyEvent {
    key(KeyCode::Char(c))
}
fn ctrl_c() -> KeyEvent {
    KeyEvent::new(KeyCode::Char('c'), KeyModifiers::CONTROL)
}

fn wizard_input() -> WizardInput {
    let u = UserInfo {
        name: r"PC\bob".into(),
        profile: r"C:\Users\bob".into(),
        desktop: r"C:\Users\bob\Desktop".into(),
        documents: r"C:\Users\bob\Documents".into(),
        downloads: r"C:\Users\bob\Downloads".into(),
        local_app_data: r"C:\Users\bob\AppData\Local".into(),
        roaming_app_data: r"C:\Users\bob\AppData\Roaming".into(),
        ..Default::default()
    };
    let mut plan = baits::plan(&u, &HashSet::new());
    for a in &mut plan {
        a.available = true;
    }
    WizardInput {
        user: u,
        plan,
        ..Default::default()
    }
}

/// drive runs the real setup form, typing keys one at a time the way a person
/// would, and returns its result. Rewritten: Go pipes the keys into huh with a
/// pause after each; here they go straight into the form, and keys after the
/// form is done are dropped (as they were in Go).
fn drive(r#in: WizardInput, keys: &[KeyEvent]) -> (Options, bool) {
    let mut w = new_wizard(r#in);
    for k in keys {
        if w.form.state() != FormState::Normal {
            break;
        }
        w.form.update(*k);
    }
    match w.form.state() {
        FormState::Aborted => (Options::default(), false),
        FormState::Completed => w.finish(),
        FormState::Normal => panic!(
            "setup didn't finish after {} keys (stuck on a screen?):\n{}",
            keys.len(),
            w.form.view()
        ),
    }
}

#[test]
fn setup_recommended_just_enter() {
    // Recommended → phone: not now → clippers: yes → miners: yes → auto-update: yes
    // → Install (the review text needs no key).
    let (o, ok) = drive(wizard_input(), &[enter(); 6]);
    assert!(ok);
    assert!(
        o.preset == "balanced"
            && !o.phone.enabled()
            && o.auto_update
            && o.learning_days == 0
            && o.canary_email.is_empty()
            && o.clean_recent,
        "recommended defaults: {o:?}"
    );
    assert!(
        o.clipboard_bait == Some(true) && o.miner_trap == Some(true),
        "both traps are recommended: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
    let want = wizard_input()
        .plan
        .iter()
        .filter(|a| a.spec.default)
        .count();
    assert_eq!(o.baits.len(), want, "baits: want the recommended ones");
}

#[test]
fn setup_recommended_with_ntfy_no_updates() {
    // Recommended → phone: ntfy → topic, server, token (the steps above them need no key)
    // → clippers, miners: yes → auto-update: n → Install.
    let keys = [
        enter(),
        down(),
        enter(),
        enter(),
        enter(),
        enter(),
        enter(),
        enter(),
        ch('n'),
        enter(),
    ];
    let (o, ok) = drive(wizard_input(), &keys);
    assert!(ok);
    assert!(
        o.phone.kind == "ntfy"
            && o.phone.ntfy.server == "https://ntfy.sh"
            && o.phone.ntfy.topic.len() >= 8,
        "ntfy: {:?}",
        o.phone
    );
    assert!(!o.auto_update, "answered No to automatic updates");
}

#[test]
fn setup_customize_strict_with_learning() {
    // Customize → baits (keep) → response: Strict → learning: 3 days → phone: not now
    // → clippers, miners: yes → canary: No → recent files: Yes → auto-update: Yes → Install.
    let mut keys = vec![down(), enter(), enter(), down()];
    keys.extend([enter(); 9]);
    let (o, ok) = drive(wizard_input(), &keys);
    assert!(ok);
    assert!(
        o.preset == "strict" && o.learning_days == 3 && !o.keep_learning,
        "strict + learning: preset={} learning={} keep={}",
        o.preset,
        o.learning_days,
        o.keep_learning
    );
}

#[test]
fn setup_cancel_at_review() {
    let (_, ok) = drive(
        wizard_input(),
        &[enter(), enter(), enter(), enter(), enter(), ch('n')],
    );
    assert!(!ok, "Cancel must not install");
}

#[test]
fn setup_escape_quits() {
    let (_, ok) = drive(wizard_input(), &[ctrl_c()]);
    assert!(!ok, "ctrl+c must not install");
}

fn strict_existing(version: i64) -> config::Config {
    let mut ex = config::default();
    ex.apply_preset("strict").unwrap();
    ex.auto_update = false;
    ex.version = version;
    ex
}

fn bait(id: &str, path: &str) -> BaitConfig {
    BaitConfig {
        id: id.into(),
        path: path.into(),
    }
}

#[test]
fn setup_rerun_keep_settings() {
    let mut r#in = wizard_input();
    let mut ex = strict_existing(config::CURRENT_CONFIG_VERSION);
    ex.baits = vec![
        bait("desktop-passwords", ""),
        bait("discord", ""),
        bait("custom-1234", r"D:\secret.txt"),
    ];
    r#in.existing = Some(ex);
    r#in.secrets = Some(Secrets {
        phone: PhoneConfig {
            kind: "discord".into(),
            discord: DiscordConfig {
                webhook_url: "https://discord.com/api/webhooks/1/x".into(),
            },
            ..Default::default()
        },
        ..Default::default()
    });
    // Keep my settings → review → Apply.
    let (o, ok) = drive(r#in, &[enter(), enter()]);
    assert!(ok);
    assert!(
        o.preset == "strict"
            && !o.auto_update
            && o.phone.kind == "discord"
            && o.custom_baits.len() == 1
            && o.baits.len() == 2
            && o.keep_learning,
        "keep must keep everything: {o:?}"
    );
}

#[test]
fn setup_go_back_and_change_your_mind() {
    // Recommended → phone: ntfy → shift+tab back → up to "Not now" → clippers, miners
    // → auto-update → Install.
    let keys = [
        enter(),
        down(),
        enter(),
        back(),
        up(),
        enter(),
        enter(),
        enter(),
        enter(),
        enter(),
    ];
    let (o, ok) = drive(wizard_input(), &keys);
    assert!(ok);
    assert!(
        !o.phone.enabled(),
        "went back and chose Not now, got {:?}",
        o.phone
    );
}

// `aba install --yes --keep-settings` (what the setup program runs on a PC
// that already has ABA): the same result as choosing "Keep my settings", with
// no form shown.
#[test]
fn keep_options_changes_nothing() {
    let mut r#in = wizard_input();
    let mut ex = strict_existing(config::CURRENT_CONFIG_VERSION);
    ex.clean_recent = false;
    ex.phone_min_tier = TIER_CRITICAL;
    ex.baits = vec![
        bait("desktop-passwords", ""),
        bait("discord", ""),
        bait("custom-1234", r"D:\secret.txt"),
    ];
    r#in.existing = Some(ex);
    let mut sec = Secrets {
        phone: PhoneConfig {
            kind: "ntfy".into(),
            ntfy: NtfyConfig {
                server: "https://ntfy.sh".into(),
                topic: "aba-keepme".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        ..Default::default()
    };
    sec.canary.email = "me@example.com".into();
    r#in.secrets = Some(sec);

    let o = keep_options(r#in);
    assert!(
        o.preset == "strict"
            && !o.auto_update
            && !o.clean_recent
            && o.phone_min_tier == TIER_CRITICAL
            && o.keep_learning,
        "settings changed: {o:?}"
    );
    assert!(
        o.phone.ntfy.topic == "aba-keepme" && o.canary_email == "me@example.com",
        "phone alerts or canary tokens changed: {o:?}"
    );
    assert!(
        o.baits.len() == 2 && o.custom_baits == [r"D:\secret.txt"],
        "baits changed: {:?} + {:?}",
        o.baits,
        o.custom_baits
    );
}

// An install from before automatic updates existed was never asked about
// them. The guided setup asks; a setup with no questions leaves them off.
#[test]
fn keep_options_does_not_turn_on_updates_unasked() {
    let mut r#in = wizard_input();
    let mut ex = config::default();
    ex.version = 1;
    ex.auto_update = false;
    ex.baits = vec![bait("desktop-passwords", "")];
    r#in.existing = Some(ex);
    assert!(
        !keep_options(r#in).auto_update,
        "automatic updates were switched on without asking"
    );
}

// Recommended, answering No to both traps.
#[test]
fn setup_recommended_traps_off() {
    let (o, ok) = drive(
        wizard_input(),
        &[enter(), enter(), ch('n'), ch('n'), enter(), enter()],
    );
    assert!(ok);
    assert!(
        o.clipboard_bait == Some(false) && o.miner_trap == Some(false),
        "answered No to both: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
}

// One yes, one no: each answer goes where it belongs.
#[test]
fn setup_recommended_only_clippers() {
    let (o, ok) = drive(
        wizard_input(),
        &[enter(), enter(), enter(), ch('n'), enter(), enter()],
    );
    assert!(ok);
    assert!(
        o.clipboard_bait == Some(true) && o.miner_trap == Some(false),
        "clippers yes, miners no: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
}

// An install from before setup asked about the traps: "Keep my settings"
// asks the two questions once, and changes nothing else.
#[test]
fn setup_keep_asks_traps_once() {
    let mut r#in = wizard_input();
    let mut ex = strict_existing(config::TRAPS_ASKED_SINCE - 1);
    ex.baits = vec![bait("desktop-passwords", "")];
    r#in.existing = Some(ex.clone());
    // Keep my settings → clippers: yes → miners: no → Apply.
    let (o, ok) = drive(r#in.clone(), &[enter(), enter(), ch('n'), enter()]);
    assert!(ok);
    assert!(
        o.clipboard_bait == Some(true) && o.miner_trap == Some(false),
        "answers: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
    assert!(
        o.preset == "strict" && !o.auto_update && !o.baits.is_empty() && o.keep_learning,
        "everything else must be kept: {o:?}"
    );
    // Asked once: a config saved by this version isn't asked again.
    ex.version = config::CURRENT_CONFIG_VERSION;
    ex.clipboard_bait = true;
    ex.miner_trap = false;
    r#in.existing = Some(ex);
    let (o, ok) = drive(r#in, &[enter(), enter()]);
    assert!(ok);
    assert!(
        o.clipboard_bait.is_none() && o.miner_trap.is_none(),
        "asked again, or changed: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
}

// Changing settings shows the traps as they are now.
#[test]
fn setup_change_shows_traps_as_they_are() {
    let mut r#in = wizard_input();
    let mut ex = config::default();
    ex.version = config::CURRENT_CONFIG_VERSION;
    ex.baits = vec![bait("desktop-passwords", "")];
    ex.clipboard_bait = false;
    ex.miner_trap = true;
    r#in.existing = Some(ex);
    r#in.change = true;
    // Change settings (already selected) → baits → response → phone → traps as
    // they are → canary → recent → updates → Apply.
    let (o, ok) = drive(r#in, &[enter(); 10]);
    assert!(ok);
    assert!(
        o.clipboard_bait == Some(false) && o.miner_trap == Some(true),
        "defaults should be what's set: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
}

// The setup program on a PC that has ABA (and `aba install --yes
// --keep-settings`): never switches a trap on, asked or not.
#[test]
fn keep_options_leaves_traps_alone() {
    let mut r#in = wizard_input();
    let mut ex = config::default();
    ex.version = config::TRAPS_ASKED_SINCE - 1;
    r#in.existing = Some(ex);
    let o = keep_options(r#in);
    assert!(
        o.clipboard_bait.is_none() && o.miner_trap.is_none(),
        "traps changed without asking: {:?} {:?}",
        o.clipboard_bait,
        o.miner_trap
    );
}

#[test]
fn review_mentions_traps() {
    let all = TrapAnswers {
        asked: true,
        clip_ok: true,
        miner_ok: true,
        ..Default::default()
    };
    let review = |mode, t: &TrapAnswers| {
        theme::strip(&review_summary(
            mode, 17, "balanced", "", "", false, true, "0", false, t,
        ))
    };
    let on = review(
        MODE_RECOMMENDED,
        &TrapAnswers {
            clippers: true,
            miners: true,
            ..all
        },
    );
    let off = review(MODE_RECOMMENDED, &all);
    assert!(
        on.contains("Clippers") && on.contains("Miners") && on.contains("fake mining pool"),
        "on: {on}"
    );
    assert!(
        off.contains("aba clipboard on") && off.contains("aba miners on"),
        "off: {off}"
    );
    let keep = review(
        MODE_KEEP,
        &TrapAnswers {
            miners: true,
            ..all
        },
    );
    assert!(
        keep.contains("And from now on") && keep.contains("aba clipboard on"),
        "keep: {keep}"
    );
    let k = review(
        MODE_KEEP,
        &TrapAnswers {
            asked: false,
            ..all
        },
    );
    assert!(!k.contains("Miners"), "keep, not asked: {k}");
}

// Not in Go: the hand-written stand-ins for url.Parse and mail.ParseAddress
// accept and refuse what the setup questions need.
#[test]
fn validators_match_go() {
    for ok in [
        "https://ntfy.sh",
        " http://10.0.0.2:8080/x ",
        "HTTPS://Discord.com/api/webhooks/1/x",
    ] {
        assert_eq!(valid_url(ok), Ok(()), "{ok}");
    }
    for bad in [
        "",
        "ntfy.sh",
        "ftp://x",
        "https://",
        "https:///x",
        "https://a b",
    ] {
        assert!(valid_url(bad).is_err(), "{bad}");
    }
    for ok in ["me@example.com", "Me <me@example.com>", "a.b+c@d"] {
        assert_eq!(valid_email(ok), Ok(()), "{ok}");
    }
    for bad in ["", "me", "me@", "@x", "a..b@c", "a b@c"] {
        assert!(valid_email(bad).is_err(), "{bad}");
    }
}

// Not in Go: a required field blocks the way on with huh's message.
#[test]
fn input_validation_blocks() {
    let mut w = new_wizard(wizard_input());
    // Recommended → phone: Email → SMTP server left empty.
    for k in [enter(), down(), down(), down(), down(), enter(), enter()] {
        w.form.update(k);
    }
    assert_eq!(w.form.state(), FormState::Normal);
    let v = theme::strip(&w.form.view());
    assert!(v.contains("SMTP server *") && v.contains("required"), "{v}");
    for c in "smtp.example.com".chars() {
        w.form.update(ch(c));
    }
    w.form.update(enter());
    assert!(theme::strip(&w.form.view()).contains("Port"));
}

// Not in Go: AltGr comes in as ctrl+alt on Windows ("@" on a Spanish
// keyboard); it types, while ctrl+c still quits.
#[test]
fn altgr_types_into_inputs() {
    let mut w = new_wizard(wizard_input());
    for k in [enter(), down(), down(), down(), down(), enter()] {
        w.form.update(k);
    }
    w.form.update(ch('a'));
    w.form.update(KeyEvent::new(
        KeyCode::Char('@'),
        KeyModifiers::CONTROL | KeyModifiers::ALT,
    ));
    assert!(theme::strip(&w.form.view()).contains("> a@"));
    w.form.update(ctrl_c());
    assert_eq!(w.form.state(), FormState::Aborted);
}
