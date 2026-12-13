//! The status dashboard, the alert list and one alert in full.

use std::collections::HashMap;
use std::io::Write;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use chrono::{DateTime, Local, NaiveDate};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};

use super::form::RawMode;
use super::theme::{
    BAD, BOLD, BorderKind, CARD, DIM, FAINTER, GOOD, ICON_BAD, ICON_DOT, ICON_OK, ICON_WARN, INFO,
    JAW, PLAIN, SECTION, Style, TAGLINE, WARN, ago, banner, cells, check, cmd, heading, hint,
    join_horizontal, kv, tier_badge, tier_dot, tier_word, truncate, until, width,
};
use super::wizard::traps_available;
use crate::alerts::{self, Alert};
use crate::config::{
    self, ACTION_BLOCK_PROGRAM, ACTION_DISABLE_ADAPTERS, ACTION_FREEZE, ACTION_ISOLATE,
    ACTION_KILL, ACTION_LEFT_RUNNING, Action, Config, State, TIER_CRITICAL, TIER_WARN,
};
use crate::{platform, report, svcctl};

/// StatusData is everything the dashboard shows.
#[derive(Debug)]
pub struct StatusData {
    pub cfg: Option<Config>,
    pub state: Option<State>,
    /// Go's zero value is ""; here a failed query is Unknown, as svcctl.Status
    /// returns with its error.
    pub service: svcctl::State,
    pub alerts: Vec<Alert>,
    pub err: Option<anyhow::Error>,
    pub at: Option<DateTime<Local>>,
    /// Limited: not running as administrator. ABA's own files (which list every
    /// bait and alert) can't be read then, so the dashboard shows the summary the
    /// service publishes for everyone: health and counts, no details.
    pub limited: bool,
    pub alert_count: usize,
    pub open_count: usize,
}

impl Default for StatusData {
    fn default() -> StatusData {
        StatusData {
            cfg: None,
            state: None,
            service: svcctl::State::Unknown,
            alerts: Vec::new(),
            err: None,
            at: None,
            limited: false,
            alert_count: 0,
            open_count: 0,
        }
    }
}

pub fn load_status() -> StatusData {
    let mut d = StatusData {
        at: Some(Local::now()),
        service: svcctl::status().unwrap_or(svcctl::State::Unknown),
        ..Default::default()
    };
    match config::load_config() {
        Ok(c) => {
            d.cfg = Some(c);
            d.state = config::load_state().ok();
            d.alerts = alerts::list(8).unwrap_or_default();
            return d;
        }
        Err(e) => {
            let not_installed = e.downcast_ref::<config::ErrNotInstalled>().is_some();
            d.err = Some(e);
            if not_installed {
                return d;
            }
        }
    }
    // No access: fall back to the public summary.
    let Ok(public) = config::load_public() else {
        if d.service == svcctl::State::Running {
            d.err = Some(anyhow!(
                "ABA is running, but its status isn't available yet (it's published within a minute of starting)"
            ));
        }
        return d;
    };
    d.err = None;
    d.limited = true;
    let (c, s) = public.view();
    d.cfg = Some(c);
    d.state = Some(s);
    d.alert_count = public.alerts;
    d.open_count = public.open_alerts;
    d
}

/// actionList says in plain words what happens to a reader of some tier.
fn action_list(acts: &[Action]) -> String {
    if acts.is_empty() {
        return DIM.render("alert only");
    }
    acts.iter()
        .map(|a| match a {
            a if *a == ACTION_FREEZE => "frozen".to_string(),
            a if *a == ACTION_BLOCK_PROGRAM => "internet cut".to_string(),
            a if *a == ACTION_KILL => "killed".to_string(),
            a if *a == ACTION_ISOLATE => format!("{} isolated", platform::capital(platform::PC)),
            a if *a == ACTION_DISABLE_ADAPTERS => "adapters off".to_string(),
            _ => String::new(),
        })
        .collect::<Vec<_>>()
        .join(" + ")
}

/// plural: "1 program", "3 programs".
fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        return format!("1 {one}");
    }
    format!("{n} {many}")
}

/// Formats a time like Go's Format; None is Go's zero time.
fn fmt_time(t: Option<DateTime<Local>>, f: &str) -> String {
    match t {
        Some(t) => t.format(f).to_string(),
        None => NaiveDate::from_ymd_opt(1, 1, 1)
            .and_then(|d| d.and_hms_opt(0, 0, 0))
            .map(|t| t.format(f).to_string())
            .unwrap_or_default(),
    }
}

fn since(t: DateTime<Local>) -> chrono::Duration {
    Local::now() - t
}

fn row(k: &str, v: impl Into<String>) -> [String; 2] {
    [k.to_string(), v.into()]
}

/// RenderStatus draws the dashboard.
pub fn render_status(d: &StatusData) -> String {
    let mut b = format!("{}\n\n", banner(TAGLINE));
    if let Some(e) = &d.err {
        b += &format!(
            "{}{e:#}\n\n{}\n",
            BAD.render(&format!("{ICON_BAD} ")),
            hint("Set it up with", "aba install")
        );
        return b;
    }
    let zero = Config::default();
    let cfg = d.cfg.as_ref().unwrap_or(&zero);
    let st = d.state.as_ref();
    let w = width();

    // Emergency banner.
    let incident = st.is_some_and(|st| {
        st.isolation.is_some() || !st.frozen.is_empty() || !st.blocked.is_empty()
    });
    if let (true, Some(st)) = (incident, st) {
        let mut lines = Vec::new();
        if let Some(iso) = &st.isolation {
            lines.push(format!(
                "This {} is cut off from the network since {} (alert {}).",
                platform::PC,
                fmt_time(iso.since, "%b %-d %H:%M"),
                short_id(&iso.alert_id)
            ));
        }
        if !st.frozen.is_empty() {
            lines.push(plural(st.frozen.len(), "process", "processes") + " frozen.");
        }
        if !st.blocked.is_empty() {
            lines.push(
                plural(st.blocked.len(), "program", "programs") + " cut off from the internet.",
            );
        }
        let look = if d.limited {
            hint("Look at it:", "aba alerts")
        } else {
            hint("Look at it:", "aba alerts show <id>")
        };
        lines.push(String::new());
        lines.push(format!(
            "{look}     {}",
            hint("Undo everything when safe:", "aba release")
        ));
        let bx = Style::new()
            .border(BorderKind::Thick, JAW)
            .padding(0, 2)
            .width(w.saturating_sub(2))
            .render(&format!(
                "{}\n{}",
                BAD.bold(true).render("● RESPONSE ACTIVE"),
                lines.join("\n")
            ));
        b += &format!("{bx}\n\n");
    }

    // Protection card.
    let svc_ok = d.service == svcctl::State::Running;
    let mut svc_line = check(svc_ok, &format!("Service {}", d.service.as_str()));
    if let (true, Some(hb)) = (svc_ok, st.and_then(|s| s.heartbeat))
        && since(hb) > chrono::Duration::minutes(3)
    {
        svc_line = format!(
            "{} Service running, but quiet since {}",
            WARN.render(ICON_WARN),
            ago(Some(hb))
        );
    }
    let mut prot = vec![svc_line];
    let (mut healthy, mut total) = (0, 0);
    if let Some(st) = st {
        for h in &st.health {
            if h.name == "Baits" || h.name == "Network guard" {
                continue;
            }
            prot.push(check(h.ok, &format!("{}: {}", h.name, h.detail)));
        }
        for bs in st.baits.values() {
            if bs.status == "retired" {
                continue;
            }
            total += 1;
            if bs.status == "ok" {
                healthy += 1;
            }
        }
    }
    let baits_ok = total > 0 && healthy == total;
    prot.push(check(
        baits_ok,
        &format!("{healthy} of {total} baits healthy"),
    ));
    if let Some(hb) = st.and_then(|s| s.heartbeat) {
        prot.push(FAINTER.render(&format!("last check {}", ago(Some(hb)))));
    }

    // Response card.
    let mut resp = Vec::new();
    if d.limited {
        // How ABA is set to respond isn't published either: a stealer that can
        // read "alerts only" knows nothing will stop it.
        resp.push(DIM.render("settings    ") + "shown to administrators");
    } else {
        let acts = |t| cfg.responses.get(t).map(Vec::as_slice).unwrap_or_default();
        resp.push(BOLD.render(&cfg.preset_name()));
        resp.push(DIM.render("critical    ") + &action_list(acts(&TIER_CRITICAL)));
        resp.push(DIM.render("suspicious  ") + &action_list(acts(&TIER_WARN)));
        if cfg.learning(Local::now()) && cfg.learning_matters() {
            resp.push(
                WARN.render(&format!("learning, {}", until(cfg.learning_until)))
                    + &DIM.render(": only critical is stopped"),
            );
        }
    }
    let (clip_ok, miner_ok) = traps_available();
    if !d.limited && (clip_ok || miner_ok) {
        let on_off = |name: &str, on: bool| {
            if on {
                format!("{name} {}", GOOD.render("on"))
            } else {
                format!("{name} {}", FAINTER.render("off"))
            }
        };
        let mut t = Vec::new();
        if clip_ok {
            t.push(on_off("clippers", cfg.clipboard_bait));
        }
        if miner_ok {
            t.push(on_off("miners", cfg.miner_trap));
        }
        resp.push(DIM.render("traps       ") + &t.join(&DIM.render(" · ")));
    }
    if st.is_some_and(|s| s.isolation.is_some()) {
        resp.push(DIM.render("network     ") + &BAD.bold(true).render("isolated"));
    } else {
        resp.push(DIM.render("network     ") + &GOOD.render("online"));
    }
    let mut ver = match st {
        Some(s) if !s.service_version.is_empty() => s.service_version.clone(),
        _ => "version ?".to_string(),
    };
    let updated = st
        .and_then(|s| s.update.as_ref())
        .and_then(|u| u.updated_at)
        .filter(|t| since(*t) < chrono::Duration::days(7));
    match (cfg.auto_update, updated) {
        (true, Some(t)) => ver += &format!(" · updated {}", ago(Some(t))),
        (true, None) => ver += " · auto-update on",
        _ => ver += " · auto-update off",
    }
    resp.push(FAINTER.render(&ver));

    // The one line that matters: is this PC protected right now?
    let status = if incident {
        BAD.bold(true).render("● Responding to a threat") + &DIM.render("  ·  see below")
    } else if !svc_ok {
        BAD.bold(true).render("● Not protected")
            + &DIM.render("  ·  the service isn't running: ")
            + &super::theme::CODE.render("aba doctor --fix")
    } else if !baits_ok {
        WARN.bold(true).render("● Needs attention")
            + &DIM.render("  ·  some baits are missing or changed: ")
            + &super::theme::CODE.render("aba doctor --fix")
    } else {
        GOOD.bold(true).render("● Protected") + &DIM.render(&format!("  ·  {healthy} baits armed"))
    };
    if !incident {
        b += &format!(" {status}\n\n");
    }

    let half = w.saturating_sub(3) / 2;
    // One row per line in the cards: cut what doesn't fit (card border and
    // padding take 6 columns).
    let fit = |lines: &[String], width: usize| {
        lines
            .iter()
            .map(|l| {
                if cells(l) > width.saturating_sub(6) {
                    truncate(l, width.saturating_sub(6))
                } else {
                    l.clone()
                }
            })
            .collect::<Vec<_>>()
            .join("\n")
    };
    let rw = w.saturating_sub(3) - half;
    let left = CARD.width(half).render(&format!(
        "{}\n{}",
        SECTION.render("Protection"),
        fit(&prot, half)
    ));
    let right = CARD.width(rw).render(&format!(
        "{}\n{}",
        SECTION.render("Response"),
        fit(&resp, rw)
    ));
    if w < 70 {
        b += &format!("{left}\n{right}\n");
    } else {
        b += &format!("{}\n", join_horizontal(&[&left, " ", &right]));
    }

    // Alerts.
    b += &format!("{}\n", heading(" Recent alerts"));
    let reports = || {
        format!(
            "  {}{}\n",
            hint("Full reports, in your web browser:", "aba reports"),
            FAINTER.render(&format!("  ({})", report::WHERE))
        )
    };
    let nothing = || {
        format!(
            "{}{}\n",
            DIM.render("  Nothing has touched your baits yet. "),
            hint("See what a catch looks like:", "aba test")
        )
    };
    if d.limited {
        // What touched which bait is for administrators' eyes only.
        if d.alert_count == 0 {
            b += &nothing();
        } else if d.open_count > 0 {
            b += &format!(
                "  {}{}{}\n",
                WARN.render(&format!(
                    "{} waiting for your answer",
                    plural(d.open_count, "alert is", "alerts are")
                )),
                DIM.render(&format!(" ({} in total).  ", d.alert_count)),
                hint("See them:", "aba alerts")
            );
        } else {
            b += &format!(
                "{}{}\n",
                DIM.render(&format!(
                    "  {} in the history, all answered.  ",
                    plural(d.alert_count, "alert", "alerts")
                )),
                hint("See them:", "aba alerts")
            );
        }
        b += &format!(
            "{}\n",
            FAINTER.render(
                "  Alerts and baits are only shown to administrators (the commands ask for it)."
            )
        );
        b += &reports();
    } else if d.alerts.is_empty() {
        b += &nothing();
    } else {
        b += &format!("{}\n", alert_table(&d.alerts, w));
        b += &reports();
    }
    b
}

/// actionTag is what an alert list says about something ABA did ("" for
/// nothing worth a word).
fn action_tag(a: &Action) -> String {
    match a {
        a if *a == ACTION_LEFT_RUNNING => "left running".to_string(),
        a => action_list(std::slice::from_ref(a)),
    }
}

/// AlertTable renders a compact list of alerts.
pub fn alert_table(list: &[Alert], w: usize) -> String {
    // "PROGRAM", or the longest name up to 22
    let who_w = list
        .iter()
        .map(|a| cells(&a.exe_name()).min(22))
        .fold(8, usize::max);
    let what_w = (w as isize - 2 - 12 - 2 - 12 - 2 - who_w as isize - 2 - 6).max(0) as usize;
    let head = format!(
        "  {:<12}  {:<12}  {:<who_w$}  {:<what_w$}  {}",
        "WHEN", "SEVERITY", "PROGRAM", "WHAT IT READ", "ID"
    );
    let mut b = format!("{}\n", FAINTER.render(&head));
    for a in list {
        let when = fmt_time(a.time, "%b %d %H:%M");
        let what = match a.baits.first() {
            Some(first) if a.baits.len() > 1 => {
                format!("{} +{} more", first.name, a.baits.len() - 1)
            }
            Some(first) => first.name.clone(),
            None => a.title.clone(),
        };
        let mut tags = Vec::new();
        if a.test {
            tags.push("test".to_string());
        }
        if a.verdict.swept.len() > 1 {
            tags.push("sweep".to_string());
        }
        if a.learning {
            tags.push("learning".to_string());
        }
        for r in &a.actions {
            if !r.ok {
                continue;
            }
            let tag = action_tag(&r.action);
            if !tag.is_empty() {
                tags.push(tag);
            }
        }
        let status = match a.status.as_str() {
            "resolved" if a.note.is_empty() => GOOD.render("✓ resolved"),
            "resolved" => GOOD.render(&format!("✓ {}", a.note)),
            alerts::STATUS_NOTED => FAINTER.render("noted quietly: looks legitimate"),
            _ => String::new(),
        };
        let tier =
            Style::new()
                .width(12)
                .render(&format!("{} {}", tier_dot(&a.tier), tier_word(&a.tier)));
        let who = Style::new()
            .width(who_w)
            .render(&PLAIN.render(&truncate(&a.exe_name(), who_w)));
        let what_col = Style::new().width(what_w).render(&truncate(&what, what_w));
        b += &format!(
            "  {}  {tier}  {who}  {what_col}  {}\n",
            DIM.render(&when),
            FAINTER.render(short_id(&a.id))
        );
        // A second line only when there's something to say about it.
        if !tags.is_empty() || !status.is_empty() {
            let mut sub = " ".repeat(2 + 12 + 2 + 12 + 2);
            if !tags.is_empty() {
                sub += &DIM.render(&tags.join(" · "));
                if !status.is_empty() {
                    sub += &DIM.render("  ·  ");
                }
            }
            b += &format!("{sub}{status}\n");
        }
    }
    b.trim_end_matches('\n').to_string()
}

/// AlertDetail renders one alert fully.
pub fn alert_detail(a: &Alert) -> String {
    let w = width().saturating_sub(2);
    let wrap = |s: &str, indent: usize| Style::new().padding_left(indent).width(w).render(s);
    let mut b = format!("\n{} {}\n", tier_badge(&a.tier), BOLD.render(&a.title));
    b += &format!(
        "{}\n",
        DIM.render(&format!(
            "{}  ·  alert {}",
            fmt_time(a.time, "%a %b %-d %Y, %H:%M:%S"),
            short_id(&a.id)
        ))
    );
    if !a.summary.is_empty() {
        b += &format!("\n{}\n", wrap(&PLAIN.render(&a.summary), 0));
    }
    if a.test {
        b += &format!("{}\n", INFO.render("This was a test run by `aba test`."));
    }
    if a.learning {
        b += &format!(
            "{}{}\n",
            WARN.render("Learning mode: no action was taken. "),
            hint("Review with", "aba learn")
        );
    }
    if !a.baits.is_empty() {
        b += &format!("{}\n", heading("Baits touched"));
        for h in &a.baits {
            b += &format!(
                "  {} {} {}\n    {}\n",
                DIM.render(&fmt_time(h.time, "%H:%M:%S%.3f")),
                h.access,
                BOLD.render(&h.name),
                FAINTER.render(&h.path)
            );
        }
    }
    if let Some(ap) = &a.autopsy {
        b += &format!("{}\n", heading("Did it take your real data?"));
        let style = match ap.answer.as_str() {
            alerts::ANSWER_READ => BAD,
            alerts::ANSWER_NO_SIGN => GOOD,
            _ => WARN,
        };
        b += &format!("{}\n", wrap(&style.render(&ap.headline), 2));
        for (i, st) in ap.steps.iter().enumerate() {
            if i == 3 {
                b += &format!(
                    "{}\n",
                    FAINTER.render(&format!("    + {} more", ap.steps.len() - 3))
                );
                break;
            }
            b += &format!("{}\n", wrap(&format!("{}. {st}", i + 1), 4));
        }
        b += &format!(
            "  {}\n",
            hint(
                "The full report, in your browser:",
                &format!("aba report {}", short_id(&a.id))
            )
        );
    }
    if let Some(p) = &a.process {
        let tw = width().saturating_sub(14);
        b += &format!("{}\n", heading("Reader"));
        let mut rows = vec![row("Process", format!("{} (pid {})", a.exe_name(), p.pid))];
        if !p.image.is_empty() {
            rows.push(row("Path", p.image.clone()));
        }
        let sig = p.signature.to_string();
        let sig = if p.signature.valid {
            GOOD.render(&sig)
        } else {
            BAD.render(&sig)
        };
        rows.push(row("Signature", sig));
        if !p.command_line.is_empty() {
            rows.push(row("Command", truncate(&p.command_line, tw)));
        }
        if !p.user.is_empty() {
            rows.push(row("User", p.user.clone()));
        }
        if !p.sha256.is_empty() {
            rows.push(row("SHA-256", p.sha256.clone()));
        }
        if let Some(o) = &p.origin {
            rows.push(row("Downloaded", truncate(&o.where_(), tw)));
            if !o.url.is_empty() && !o.referrer.is_empty() {
                rows.push(row("  from page", truncate(&o.referrer, tw)));
            }
            if !o.via.is_empty() && !o.url.is_empty() {
                rows.push(row("  by", o.via.clone()));
            }
            // shortcut: Unicode lower-casing for strings.EqualFold.
            if o.file.to_lowercase() != p.image.to_lowercase() {
                rows.push(row("  marked on", truncate(&o.file, tw)));
            }
        }
        for (i, par) in p.parents.iter().enumerate() {
            let label = if i > 0 {
                format!("{}└ parent", " ".repeat(2 * i))
            } else {
                "Parent".to_string()
            };
            let v = if par.exited {
                format!("pid {} (exited)", par.pid)
            } else {
                format!("{} (pid {})", par.image, par.pid)
            };
            rows.push([label, v]);
        }
        b += &format!("{}\n", indent(&kv(&rows), 2));
        if !p.connections.is_empty() {
            // What matters is anything talking to another machine; listening
            // sockets and connections to this PC itself are summarised.
            let mut local = 0;
            let mut order: Vec<String> = Vec::new();
            let mut count: HashMap<String, usize> = HashMap::new();
            for c in &p.connections {
                let r = &c.remote;
                if r.is_empty()
                    || c.state == "LISTEN"
                    || ["0.0.0.0", "[::]", "127.", "[::1]"]
                        .iter()
                        .any(|x| r.starts_with(x))
                {
                    local += 1;
                    continue;
                }
                let key = format!("{} {r}", c.proto);
                let n = count.entry(key.clone()).or_default();
                if *n == 0 {
                    order.push(key);
                }
                *n += 1;
            }
            let mut remote = Vec::new();
            for (i, k) in order.iter().enumerate() {
                if i == 8 {
                    remote.push(
                        FAINTER.render(&format!("  + {} more destinations", order.len() - 8)),
                    );
                    break;
                }
                let (proto, addr) = k.split_once(' ').unwrap_or((k, ""));
                let mut line = format!(
                    "  {} → {}",
                    DIM.render(&format!("{proto:<4}")),
                    BOLD.render(addr)
                );
                if count[k] > 1 {
                    line += &FAINTER.render(&format!("  ×{}", count[k]));
                }
                remote.push(line);
            }
            b += &format!("{}\n", heading("Network at detection"));
            for l in &remote {
                b += &format!("{l}\n");
            }
            if remote.is_empty() {
                b += &format!(
                    "  {}{}\n",
                    GOOD.render("no open connections to other machines"),
                    FAINTER.render(&format!(
                        "  ({local} local; ones it had already closed aren't known)"
                    ))
                );
            } else if local > 0 {
                b += &format!(
                    "{}\n",
                    FAINTER.render(&format!("  + {local} local or listening"))
                );
            }
        }
    }
    if !a.verdict.reasons.is_empty() {
        b += &format!("{}\n", heading("Why this severity"));
        for r in &a.verdict.reasons {
            let body = Style::new().width(w.saturating_sub(4)).render(r);
            for (i, l) in body.split('\n').enumerate() {
                let mark = if i == 0 {
                    DIM.render(ICON_DOT) + " "
                } else {
                    "  ".to_string()
                };
                b += &format!("  {mark}{l}\n");
            }
        }
    }
    if !a.actions.is_empty() {
        b += &format!("{}\n", heading("Response"));
        for r in &a.actions {
            b += &format!("  {}\n", check(r.ok, &r.action.describe()));
            if !r.detail.is_empty() {
                b += &format!("{}\n", wrap(&FAINTER.render(&r.detail), 4));
            }
        }
        if a.latency_ms > 0 {
            let mut when = if a.instant {
                // (Only one named while its open was still held never got a
                // byte; one found by who woke up may have read the bait's
                // fake contents first.)
                "after it opened the bait"
            } else {
                "after the read was logged"
            };
            let access = a.baits.first().map(|h| h.access.as_str());
            if a.kind == alerts::KIND_MINER || access == Some("mine") {
                when = "after it logged in to mine";
            } else if a.kind == alerts::KIND_CLIPPER || access == Some("swap") {
                when = "after it swapped the address";
            }
            b += &format!(
                "  {}{}\n",
                GOOD.render(&format!("{} ms", a.latency_ms)),
                DIM.render(&format!(" {when}"))
            );
        }
    }
    if a.status == alerts::STATUS_NOTED {
        b += &format!("\n{}\n", DIM.render("Noted quietly: it looks legitimate, so ABA didn't interrupt you about it. Nothing waits for an answer; if it's yours, trusting it keeps it out of the history too."));
    }
    if a.status == "resolved" {
        b += &format!(
            "\n{}\n",
            GOOD.render(&format!("{ICON_OK} Resolved: {}", a.note))
        );
    } else {
        let rows = alerts::next_steps(a);
        if !rows.is_empty() {
            b += &format!("{}\n{}\n", heading("What now"), indent(&cmd(&rows), 2));
        }
    }
    if a.tier == TIER_CRITICAL && !a.test && a.status != "resolved" {
        b += &format!("{}\n", heading("If you didn't cause this"));
        for (i, s) in alerts::checklist(a).iter().enumerate() {
            let l = Style::new()
                .padding_left(5)
                .width(width().saturating_sub(2))
                .render(&format!("{}. {s}", i + 1));
            b += &format!("{}\n", &l[3..]);
        }
    }
    b
}

fn short_id(id: &str) -> &str {
    alerts::short_id(id)
}

fn indent(s: &str, n: usize) -> String {
    let pad = " ".repeat(n);
    format!("{pad}{}", s.replace('\n', &format!("\n{pad}")))
}

// ---- live dashboard ----

fn dashboard_view(d: &StatusData) -> String {
    format!(
        "{}\n{}\n",
        render_status(d),
        FAINTER.render("  q quit · r refresh · live, updates every 2s")
    )
}

/// RunDashboard shows the live dashboard (or a single snapshot without a TTY).
pub fn run_dashboard(once: bool) -> anyhow::Result<()> {
    let mut d = load_status();
    if once || !super::theme::is_tty() {
        print!("{}", render_status(&d));
        return Ok(());
    }
    let _raw = RawMode::on()?;
    let mut out = std::io::stdout();
    crossterm::execute!(out, crossterm::terminal::EnterAlternateScreen)?;
    let res = (|| -> anyhow::Result<()> {
        let mut next = Instant::now() + Duration::from_secs(2);
        loop {
            let view = dashboard_view(&d).replace('\n', "\r\n");
            write!(out, "\x1b[H\x1b[2J{view}")?;
            out.flush()?;
            let wait = next.saturating_duration_since(Instant::now());
            if event::poll(wait)? {
                if let Event::Key(k) = event::read()?
                    && k.kind != KeyEventKind::Release
                {
                    match k.code {
                        KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                        KeyCode::Char('c') if k.modifiers.contains(KeyModifiers::CONTROL) => {
                            return Ok(());
                        }
                        KeyCode::Char('r') => d = load_status(),
                        _ => {}
                    }
                }
                continue;
            }
            d = load_status();
            next = Instant::now() + Duration::from_secs(2);
        }
    })();
    let _ = crossterm::execute!(out, crossterm::terminal::LeaveAlternateScreen);
    res
}
