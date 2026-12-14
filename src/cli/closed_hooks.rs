//! The engine work behind the 0.12.3 commands that other parts of the port
//! do (NetShield's DNS filter, ransomware undo's shadow copies, the IOC
//! actions, canary tokens). The commands call only these functions; until
//! the engines are merged, each answers honestly that it isn't there yet.
//! Merging an engine means filling in its functions here, nothing else.

fn missing(what: &str) -> anyhow::Error {
    anyhow::anyhow!("{what} isn't in this build of ABA yet")
}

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

// ---- IOC actions (src/autopsy) ----

/// Go: cli.iocListCmd: the numbered addresses a caught program sent to.
pub(super) fn ioc_list(alert: &str) -> anyhow::Result<String> {
    let _ = alert;
    Err(missing("Listing a caught program's addresses"))
}

/// Go: cli.deleteWebhook: delete the n-th address, a Discord webhook.
pub(super) fn ioc_webhook_delete(alert: &str, n: usize) -> anyhow::Result<String> {
    let _ = (alert, n);
    Err(missing("Deleting a Discord webhook"))
}

/// Go: cli.botReportCmd: the abuse report for the n-th address, a Telegram bot.
pub(super) fn ioc_bot_report(alert: &str, n: usize) -> anyhow::Result<String> {
    let _ = (alert, n);
    Err(missing("Writing a report about a Telegram bot"))
}

/// Go: cli.exportIOCCmd --downloads: write the IOC file to the protected
/// person's Downloads folder under a new name; the path written.
pub(super) fn export_ioc_to_downloads(alert: &str) -> anyhow::Result<String> {
    let _ = alert;
    Err(missing("Writing to the Downloads folder"))
}

/// Go: cli.alertsDoneCmd: tick off (or untick) a step of an alert's
/// "Do these now" (its number or 12-hex ID).
pub(super) fn alerts_done(alert: &str, step: &str, undo: bool) -> anyhow::Result<String> {
    let _ = (alert, step, undo);
    Err(missing("Ticking off a step"))
}

// ---- baits, learning, canary ----

/// Go: install.MakeCanaryTokens: make canary tokens emailing this address;
/// how many were made.
pub(super) fn canary_make(email: &str) -> anyhow::Result<usize> {
    let _ = email;
    Err(missing("Making canary tokens"))
}

/// Go: baitCmd's replant: plant a bait again with fresh fake content.
pub(super) fn bait_replant(id: &str) -> anyhow::Result<String> {
    let _ = id;
    Err(missing("Replanting a bait"))
}

/// Go: learnCmd --trust: trust these learned programs (12-hex IDs).
pub(super) fn learn_trust(ids: &[String]) -> anyhow::Result<String> {
    let _ = ids;
    Err(missing("Trusting learned programs"))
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
