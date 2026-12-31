//! The engine work behind the 0.12.3 commands (NetShield's DNS filter,
//! ransomware undo's shadow copies, the IOC actions, ticking off steps),
//! apart from the commands that print it.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use chrono::Local;
use serde_json::json;

use super::cobra;
use super::json::set_details;
use crate::alerts::{self, Address, Alert, Takedown};
use crate::appapi::alert_todo::todo;
use crate::appapi::types::TodoStep;
use crate::{autopsy, config, httpx, platform, takedown, ui};

// ---- NetShield (src/netshield) ----

/// Go: cli.netshieldStatus / readShieldStats: what NetShield blocked lately,
/// as lines to print under the on/off line.
pub(super) fn netshield_status() -> anyhow::Result<String> {
    let mut out = Vec::new();
    let (on, why) = crate::netshield::engaged();
    out.push(if on {
        "Lookups go through NetShield.".to_string()
    } else {
        format!(
            "Lookups don't go through NetShield yet{}",
            if why.is_empty() {
                String::new()
            } else {
                format!(": {why}")
            }
        )
    });
    if let Some(v) = crate::netshield::load_stats() {
        out.push(format!(
            "Blocked today: {}",
            crate::netshield::blocked_today(&v)
        ));
        for b in v.recent.iter().take(10) {
            out.push(format!("  {} ({})", b.name, b.category));
        }
    }
    Ok(out.join("\n"))
}

/// Go: cli.netshieldUpdate: fetch the block lists now; the line to print.
pub(super) fn netshield_update_lists() -> anyhow::Result<String> {
    let cfg = crate::config::load_config()?;
    let cats = cfg.net_shield.categories.clone();
    if cats.is_empty() {
        anyhow::bail!("NetShield has no lists on");
    }
    let cancel = std::sync::atomic::AtomicBool::new(false);
    let (n, r) = crate::netshield::update(&cancel, &cats, true, None);
    r?;
    Ok(format!("NetShield's lists are up to date ({n} changed)"))
}

/// Go: cli.svcForgetShield: clear the recently blocked sites.
pub(super) fn netshield_forget() -> anyhow::Result<()> {
    crate::netshield::forget()
}

/// Go: netshield.ParseSite: a site's name from what was typed.
pub(super) fn netshield_parse_site(s: &str) -> anyhow::Result<String> {
    crate::appapi::act::prepare::parse_site(s).map_err(anyhow::Error::msg)
}

// ---- ransomware undo (src/undo) ----

/// Go: cli.undoTake: take a copy of the disk now; the line to print.
pub(super) fn undo_take_copy() -> anyhow::Result<String> {
    let cfg = crate::config::load_config()?;
    let u = crate::undo::Undo::real();
    let _l = u.lock(std::time::Duration::from_secs(30))?;
    let (made, detail) = u.take(&cfg, "now")?;
    Ok(if made {
        format!("Took a copy of the disk. {detail}")
            .trim()
            .to_string()
    } else {
        detail
    })
}

/// Go: cli.undoCmd's list: every copy of the disk, as text.
pub(super) fn undo_list() -> anyhow::Result<String> {
    let cfg = crate::config::load_config()?;
    let copies = crate::undo::Undo::real().all(&cfg)?;
    if copies.is_empty() {
        return Ok("No copies of the disk.".into());
    }
    Ok(copies
        .iter()
        .map(|c| {
            let when = c
                .created
                .map(|t| t.format("%Y-%m-%d %H:%M").to_string())
                .unwrap_or_default();
            format!(
                "{when}  {}  {}{}",
                c.volume,
                c.id,
                if c.ours { "  (ABA)" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

/// Go: cli.undoOff --delete-copies: delete ABA's copies.
pub(super) fn undo_delete_copies() -> anyhow::Result<()> {
    let u = crate::undo::Undo::real();
    let _l = u.lock(std::time::Duration::from_secs(30))?;
    u.turn_off().map(|_| ())
}

/// What `undo preview` asks for. (`undo restore` is refused before it gets
/// here: the restore isn't safe in this port yet.)
#[derive(Debug, Default, Clone)]
pub(super) struct UndoAsk {
    pub alert: String,
    pub from: String,
    pub paths: Vec<String>,
}

/// Go: cli.undoPlan / printPlan: a restore's dry run (undo::plan_for); the
/// text to print. The preview's digest goes into the answer's details as
/// `digest` (the window passes it back to restore).
pub(super) fn undo_plan(ask: &UndoAsk) -> anyhow::Result<String> {
    let cfg = crate::config::load_config()?;
    let a = if ask.alert.is_empty() {
        None
    } else {
        Some(crate::alerts::load(&ask.alert)?)
    };
    let only = ask.paths.first().map(String::as_str).unwrap_or("");
    let u = crate::undo::Undo::real();
    let p = crate::undo::plan_for(&u, &cfg, a.as_ref(), &ask.from, only, chrono::Local::now())?;
    super::json::set_details("digest", &p.digest);
    let c = &p.counts;
    Ok(format!(
        "A restore would put back {} files; {} unsure, {} kept as they are.",
        c.restore, c.unsure, c.kept
    ))
}

// ---- IOC actions (src/takedown) ----

/// Go: cli.addressAt: the address numbered n (from 1) in an alert's autopsy.
fn address_at<'a>(a: &'a Alert, n: &str) -> anyhow::Result<(usize, &'a Address)> {
    let list = a.autopsy.as_ref().map_or(&[][..], |x| &x.addresses);
    if list.is_empty() {
        bail!(
            "ABA found no address this program was sending to (alert {})",
            a.id
        );
    }
    n.parse::<usize>()
        .ok()
        .filter(|_| n.len() <= 4)
        .and_then(|i| Some((i, list.get(i.checked_sub(1)?)?)))
        .ok_or_else(|| {
            anyhow!(
                "no address {}: the numbers are 1 to {} (aba ioc list {})",
                cobra::go_quote(n),
                list.len(),
                alerts::short_id(&a.id)
            )
        })
}

/// Go: cli.iocListCmd: the numbered addresses a caught program sent to.
pub(super) fn ioc_list(alert: &str) -> anyhow::Result<String> {
    let a = alerts::load(alert)?;
    let list = a.autopsy.as_ref().map_or(&[][..], |x| &x.addresses);
    set_details(
        "addresses",
        list.iter()
            .enumerate()
            .map(|(i, x)| {
                let mut v = json!({"n": i + 1, "kind": x.kind, "value": x.value});
                if let Some(t) = a.takedown_of(x) {
                    v["takedown"] = json!(t);
                }
                v
            })
            .collect::<Vec<_>>(),
    );
    if list.is_empty() {
        return Ok(ui::DIM.render("ABA found no address this program was sending to."));
    }
    let id = alerts::short_id(&a.id);
    let mut out = Vec::new();
    for (i, x) in list.iter().enumerate() {
        let n = i + 1;
        out.push(format!("{n:>3}. {:<16} {}", x.kind, x.value));
        let delete = format!("aba ioc webhook-delete {id} {n}");
        match a.takedown_of(x) {
            Some(t) => {
                let when = t
                    .time
                    .map(|t| t.format("%b %-d %H:%M").to_string())
                    .unwrap_or_default();
                out.push(format!(
                    "     {}",
                    ui::DIM.render(&format!("{} ({when})", t.words))
                ));
                if !t.done() {
                    out.push(format!("     {}", ui::hint("Try again:", &delete)));
                }
            }
            None if x.kind == autopsy::KIND_DISCORD => {
                out.push(format!("     {}", ui::hint("Shut it down:", &delete)));
            }
            None if x.kind == autopsy::KIND_TELEGRAM => out.push(format!(
                "     {}",
                ui::hint(
                    "Report it to Telegram:",
                    &format!("aba ioc bot-report {id} {n}")
                )
            )),
            None => {}
        }
    }
    Ok(out.join("\n"))
}

/// Go: cli.webhookDeleteCmd: shut down the n-th address, a Discord webhook.
pub(super) fn ioc_webhook_delete(alert: &str, n: &str) -> anyhow::Result<String> {
    let a = alerts::load(alert)?;
    let offline = config::load_state().is_ok_and(|st| st.isolation.is_some());
    let (i, t) = delete_webhook(&a, n, offline, &takedown::Client::default(), |t| {
        alerts::update(&a.id, |a| a.set_takedown(t)).map(|_| ())
    })?;
    set_details("n", i);
    set_details("takedown", &t);
    if !t.done() {
        bail!("{}", t.words);
    }
    Ok(format!("{} {}", ui::GOOD.render(ui::ICON_OK), t.words))
}

/// Go: cli.deleteWebhook; save notes the outcome in the alert.
fn delete_webhook(
    a: &Alert,
    n: &str,
    offline: bool,
    client: &takedown::Client,
    save: impl FnOnce(Takedown) -> anyhow::Result<()>,
) -> anyhow::Result<(usize, Takedown)> {
    let (i, x) = address_at(a, n)?;
    if x.kind == autopsy::KIND_TELEGRAM {
        bail!(
            "address {i} is a Telegram bot: nobody but Telegram can shut one down. aba ioc bot-report {} {i} writes the report",
            alerts::short_id(&a.id)
        );
    }
    if x.kind != autopsy::KIND_DISCORD {
        bail!("address {i} isn't a Discord webhook: ABA only deletes those");
    }
    if let Some(t) = a.takedown_of(x) {
        if t.done() {
            return Ok((i, t.clone()));
        }
        if let Some(at) = t.retry_at.filter(|at| Local::now() < *at)
            && t.state == "rate-limited"
        {
            bail!(
                "Discord asked to wait: try again after {}",
                at.format("%H:%M:%S")
            );
        }
    }
    if offline {
        bail!(
            "this {} is offline: ABA cut it off from the internet after a catch, so it can't reach Discord. Reconnect it first (once the caught program is killed: aba release), then try again",
            platform::PC
        );
    }
    let o = httpx::with_deadline(None, Duration::from_secs(30), |c| {
        client.delete_webhook(c, &x.value)
    });
    let now = Local::now();
    let t = Takedown {
        kind: x.kind.clone(),
        value: x.value.clone(),
        retry_at: (o.state == "rate-limited").then(|| now + o.retry_after),
        state: o.state,
        words: o.words,
        time: Some(now),
    };
    if let Err(e) = save(t.clone()) {
        bail!("{}; and it couldn't be noted in the alert: {e:#}", t.words);
    }
    Ok((i, t))
}

/// Go: cli.botReportCmd: the abuse report for the n-th address, a Telegram
/// bot, to send yourself.
pub(super) fn ioc_bot_report(alert: &str, n: &str) -> anyhow::Result<String> {
    let a = alerts::load(alert)?;
    let (i, x) = address_at(&a, n)?;
    if x.kind != autopsy::KIND_TELEGRAM {
        bail!("address {i} isn't a Telegram bot");
    }
    let sha = a.process.as_ref().map_or("", |p| p.sha256.as_str());
    let r = takedown::bot_report(&x.value, sha, a.time)?;
    set_details("n", i);
    set_details("report", &r);
    let mut out = format!(
        "{}\n  {}\n{}\n  {}\n{}\n",
        ui::BOLD.render("To"),
        r.to,
        ui::BOLD.render("Subject"),
        r.subject,
        ui::BOLD.render("Message")
    );
    for l in r.body.trim_end_matches('\n').split('\n') {
        out += &format!("  {l}\n");
    }
    for note in &r.notes {
        out += &format!("\n{}", ui::DIM.render(note));
    }
    Ok(out)
}

/// Go: cli.writeNew: write data to a file of its own in dir (never over
/// another), adding " (2)", " (3)"… to the name; the path written.
pub(super) fn write_new(dir: &str, name: &str, ext: &str, data: &[u8]) -> anyhow::Result<String> {
    if !Path::new(dir).is_absolute() {
        bail!("ABA doesn't know your Downloads folder");
    }
    // Not through a link: this runs as administrator.
    if !std::fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir()) {
        bail!("your Downloads folder isn't there ({dir})");
    }
    for i in 1..=50 {
        let file = if i == 1 {
            format!("{name}{ext}")
        } else {
            format!("{name} ({i}){ext}")
        };
        let p = Path::new(dir).join(file);
        let mut f = match std::fs::File::create_new(&p) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| p.display().to_string()),
        };
        if let Err(e) = f.write_all(data) {
            drop(f);
            let _ = std::fs::remove_file(&p);
            return Err(e).with_context(|| p.display().to_string());
        }
        return Ok(p.display().to_string());
    }
    bail!("too many files named {name}{ext} in {dir}")
}

// ---- alerts done ----

/// Go: cli.stepOf: a step of the alert's "Do these now", by number or ID.
fn step_of(a: &Alert, step: &str) -> anyhow::Result<TodoStep> {
    let id = alerts::short_id(&a.id);
    let steps = todo(a).map(|t| t.steps).unwrap_or_default();
    if steps.is_empty() {
        bail!("alert {id} has no steps to tick off");
    }
    if let Ok(n) = step.parse::<i64>()
        && step.len() <= 3
    {
        return usize::try_from(n - 1)
            .ok()
            .and_then(|i| steps.get(i).cloned())
            .ok_or_else(|| anyhow!("no step {n}: the steps are 1 to {}", steps.len()));
    }
    steps.into_iter().find(|s| s.id == step).ok_or_else(|| {
        anyhow!(
            "alert {id} has no step {} (the list may have changed: look again)",
            cobra::go_quote(step)
        )
    })
}

/// Go: cli.alertsDoneCmd: tick off (or untick) a step of an alert's
/// "Do these now" (its number or 12-hex ID).
pub(super) fn alerts_done(alert: &str, step: &str, undo: bool) -> anyhow::Result<String> {
    let s = step_of(&alerts::load(alert)?, step)?;
    let a = alerts::update(alert, |a| {
        a.ticks.retain(|t| *t != s.id);
        if !undo {
            a.ticks.push(s.id.clone());
        }
    })?;
    let t = todo(&a).unwrap_or_default();
    set_details("step", &s.id);
    set_details("done", !undo);
    set_details("doneCount", t.done);
    set_details("total", t.steps.len());
    Ok(format!(
        "{} {}: {}\n{}",
        ui::GOOD.render(ui::ICON_OK),
        if undo { "Not done" } else { "Done" },
        s.text,
        ui::DIM.render(&format!("{} of {} done.", t.done, t.steps.len()))
    ))
}

/// Go: ignoreCmd's remove by [id] (12 hex digits) instead of number.
pub(super) fn ignore_remove_id(id: &str) -> anyhow::Result<String> {
    let mut cfg = crate::config::load_config()?;
    let Some(i) = cfg
        .ignore
        .iter()
        .position(|r| crate::appapi::settings_rules::rule_id(r) == id)
    else {
        anyhow::bail!("no trust rule {id}");
    };
    let r = cfg.ignore.remove(i);
    crate::config::save_config(&cfg)?;
    Ok(format!("Removed the rule for {}", r.path))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{Autopsy, Process};

    fn caught() -> Alert {
        let addr = |kind: &str, value: String| Address {
            kind: kind.into(),
            value,
            ..Default::default()
        };
        Alert {
            id: "20261231-120000-abcd".into(),
            kind: "read".into(),
            tier: config::TIER_CRITICAL,
            process: Some(Process::default()),
            autopsy: Some(Autopsy {
                addresses: vec![
                    addr("url", "https://example.com".into()),
                    // In pieces: antivirus engines flag whole ones.
                    addr(
                        autopsy::KIND_DISCORD,
                        format!(
                            "https://discord.com/api/{}/123456789012345678/{}",
                            "webhooks",
                            "a".repeat(40)
                        ),
                    ),
                    addr(autopsy::KIND_TELEGRAM, format!("123456:{}", "b".repeat(35))),
                ],
                ..Default::default()
            }),
            ..Default::default()
        }
    }

    #[test]
    fn addresses_by_number() {
        let a = caught();
        assert_eq!(address_at(&a, "1").unwrap().1.kind, "url");
        for bad in ["0", "4", "-1", "x", "", "00001"] {
            let e = address_at(&a, bad).unwrap_err().to_string();
            assert!(
                e.contains("the numbers are 1 to 3 (aba ioc list abcd)"),
                "{e}"
            );
        }
        assert!(address_at(&Alert::default(), "1").is_err());
    }

    #[test]
    fn webhook_is_only_deleted_when_it_should() {
        // Nothing listens here: a request that goes out fails.
        let c = takedown::Client {
            api: "https://127.0.0.1:1/".into(),
            ..Default::default()
        };
        let never = |_| panic!("nothing to save");
        let mut a = caught();
        let err = |a: &Alert, n, off| {
            delete_webhook(a, n, off, &c, never)
                .unwrap_err()
                .to_string()
        };
        assert!(err(&a, "1", false).contains("isn't a Discord webhook"));
        assert!(err(&a, "3", false).contains("aba ioc bot-report abcd 3"));
        assert!(err(&a, "2", true).contains("is offline"));

        let mut saved = None;
        let (_, t) = delete_webhook(&a, "2", false, &c, |t| {
            saved = Some(t);
            Ok(())
        })
        .unwrap();
        assert_eq!(
            t.state, "failed",
            "never claims a delete that didn't happen"
        );
        assert_eq!(saved, Some(t.clone()));

        a.set_takedown(Takedown {
            state: "rate-limited".into(),
            retry_at: Some(Local::now() + chrono::Duration::hours(1)),
            ..t.clone()
        });
        assert!(err(&a, "2", false).contains("Discord asked to wait"));
        a.set_takedown(Takedown {
            state: "deleted".into(),
            ..t
        });
        assert_eq!(a.takedowns.len(), 1);
        assert!(delete_webhook(&a, "2", false, &c, never).unwrap().1.done());
    }

    #[test]
    fn steps_by_number_or_id() {
        let a = caught();
        let first = step_of(&a, "1").unwrap();
        assert_eq!(step_of(&a, &first.id).unwrap().text, first.text);
        assert!(
            step_of(&a, "0")
                .unwrap_err()
                .to_string()
                .contains("no step 0")
        );
        assert!(step_of(&a, "99").is_err() && step_of(&a, "abcdefabcdef").is_err());
        assert!(step_of(&Alert::default(), "1").is_err());
    }

    #[test]
    fn new_files_never_overwrite() {
        let d = config::test_dir("write-new");
        let dir = d.to_str().unwrap();
        let a = write_new(dir, "ioc", ".json", b"1").unwrap();
        let b = write_new(dir, "ioc", ".json", b"2").unwrap();
        assert!(a.ends_with("ioc.json") && b.ends_with("ioc (2).json"));
        assert_eq!(std::fs::read(a).unwrap(), b"1");
        assert!(write_new("", "ioc", ".json", b"").is_err());
        assert!(write_new(&format!("{dir}\\no"), "ioc", ".json", b"").is_err());
        let _ = std::fs::remove_dir_all(d);
    }
}
