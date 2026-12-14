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
    Err(missing("NetShield's status"))
}

/// Go: cli.netshieldUpdate: fetch the block lists now; the line to print.
pub(super) fn netshield_update_lists() -> anyhow::Result<String> {
    Err(missing("Fetching NetShield's lists"))
}

/// Go: cli.svcForgetShield: clear the recently blocked sites.
pub(super) fn netshield_forget() -> anyhow::Result<()> {
    Err(missing("Clearing NetShield's blocked sites"))
}

/// Go: netshield.ParseSite: a site's name from what was typed.
pub(super) fn netshield_parse_site(s: &str) -> anyhow::Result<String> {
    crate::appapi::act::prepare::parse_site(s).map_err(anyhow::Error::msg)
}

// ---- ransomware undo (src/undo) ----

/// Go: cli.undoTake: take a copy of the disk now; the line to print.
pub(super) fn undo_take_copy() -> anyhow::Result<String> {
    Err(missing("Taking a copy of the disk"))
}

/// Go: cli.undoCmd's list: every copy of the disk, as text.
pub(super) fn undo_list() -> anyhow::Result<String> {
    Err(missing("Listing the copies of the disk"))
}

/// Go: cli.undoOff --delete-copies: delete ABA's copies.
pub(super) fn undo_delete_copies() -> anyhow::Result<()> {
    Err(missing("Deleting ABA's copies"))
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
    let UndoAsk { alert, from, paths } = ask;
    let _ = (alert, from, paths);
    Err(missing("Restoring from a copy of the disk"))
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
    let _ = id;
    Err(missing("Removing a rule by its ID"))
}
