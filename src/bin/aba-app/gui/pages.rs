//! The sidebar's other screens: History (every catch and note), Baits
//! (what's armed and where), Trusted (programs allowed to open baits) and
//! Settings (the protection level, the traps, phone alerts, updates, and
//! starting at sign-in). Each is a title, a line, and cards of rows.

use std::collections::HashMap;

use aba::app;
use aba::config::{self, Config};
use aba::ui::StatusData;
use chrono::Local;
use eframe::egui::{Align2, Color32, Id, Rect, ScrollArea, Stroke, Ui, UiBuilder, pos2, vec2};

use super::kit::{self, G, Kind, Pal};
use super::{App, Screen, home};

/// A page's column: where its cards go, and the scale.
struct Col {
    x0: f32,
    x1: f32,
    g: G,
}

impl Col {
    fn w(&self) -> f32 {
        self.x1 - self.x0
    }
    fn l(&self, v: f32) -> f32 {
        self.g.l(v)
    }
}

/// page: a scrolling page with a big title and the line under it; `body`
/// draws from y down and returns where it ended.
fn page(ui: &mut Ui, g: &G, title: &str, line: &str, body: impl FnOnce(&mut Ui, &Col, f32) -> f32) {
    let area = Rect::from_min_max(pos2(g.xl(110.0), g.area.top() + g.l(48.0)), g.area.max);
    ui.scope_builder(UiBuilder::new().max_rect(area), |ui| {
        let out = ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                let p = Pal::of(ui);
                let top = ui.max_rect().top();
                let col = Col {
                    x0: g.xl(152.0),
                    x1: g.area.right() - g.l(32.0),
                    g: *g,
                };
                kit::text(
                    ui,
                    pos2(col.x0 - g.l(3.0), top + g.l(70.0)),
                    Align2::LEFT_CENTER,
                    title,
                    kit::semibold(g.l(64.0)),
                    p.text,
                );
                let h = kit::wrapped(
                    ui,
                    pos2(col.x0, top + g.l(118.0)),
                    line,
                    kit::font(g.l(21.0)),
                    p.dim,
                    col.w(),
                );
                let end = body(ui, &col, top + g.l(140.0) + h);
                ui.allocate_space(vec2(area.width() - g.l(20.0), end - top + g.l(110.0)));
            });
        // More below: the list fades out at the bottom edge.
        let view = out.inner_rect;
        if out.content_size.y > out.state.clamped_offset().y + view.height() + 1.0 {
            let p = Pal::of(ui);
            kit::vgrad(
                ui,
                Rect::from_min_max(pos2(view.left(), view.bottom() - g.l(44.0)), view.max),
                Color32::TRANSPARENT,
                p.bg,
            );
        }
    });
}

/// section: a card from y with a heading, `h` tall below the heading; its
/// inner rect.
fn section(ui: &Ui, c: &Col, y: f32, title: &str, h: f32) -> Rect {
    let p = Pal::of(ui);
    let r = Rect::from_min_max(pos2(c.x0, y), pos2(c.x1, y + c.l(62.0) + h + c.l(22.0)));
    kit::card(ui, r, c.g.cr(28.0), p);
    kit::text(
        ui,
        pos2(r.left() + c.l(26.0), r.top() + c.l(35.0)),
        Align2::LEFT_CENTER,
        title,
        kit::font(c.g.l(17.0)),
        p.dim,
    );
    Rect::from_min_max(
        pos2(r.left() + c.l(26.0), r.top() + c.l(62.0)),
        pos2(r.right() - c.l(26.0), r.bottom() - c.l(22.0)),
    )
}

/// restart: the card a non-administrator gets in place of the details.
fn restart_card(app: &mut App, ui: &mut Ui, c: &Col, y: f32, what: &str) -> f32 {
    let p = Pal::of(ui);
    let inner = section(ui, c, y, "Needs administrator rights", c.l(60.0));
    kit::text(
        ui,
        pos2(inner.left(), inner.center().y),
        Align2::LEFT_CENTER,
        what,
        kit::font(c.l(16.0)),
        p.text,
    );
    let br = Rect::from_min_size(
        pos2(inner.right() - c.l(260.0), inner.center().y - c.l(23.0)),
        vec2(c.l(260.0), c.l(46.0)),
    );
    if kit::button(
        ui,
        &c.g,
        br,
        "page-admin",
        kit::I_ADMIN,
        "Restart as administrator",
        "",
        Kind::Plain,
        15.0,
    )
    .clicked()
    {
        app.restart_admin();
    }
    inner.bottom() + c.l(22.0)
}

/// home_short: a path with the user's folder as ~.
fn short_path(path: &str, cfg: Option<&Config>) -> String {
    let home = cfg
        .map(|c| c.user.profile.as_str())
        .filter(|h| !h.is_empty());
    let home = home.map_or_else(
        || {
            // The demo (and an older config) has no profile: the usual one.
            path.find(r"\Users\")
                .and_then(|i| {
                    let rest = &path[i + 7..];
                    rest.find('\\').map(|j| path[..i + 7 + j].to_string())
                })
                .unwrap_or_default()
        },
        str::to_string,
    );
    match path.strip_prefix(&home) {
        Some(rest) if !home.is_empty() => format!("~{rest}"),
        _ => path.to_string(),
    }
}

impl App {
    pub(super) fn history(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let n = if d.limited {
            d.alert_count
        } else {
            d.alerts.len()
        };
        let line = match n {
            0 => "Nothing has touched your baits yet.".to_string(),
            1 => "One program has touched your baits.".to_string(),
            n => format!("{n} times something touched your baits, newest first."),
        };
        let mut open = None;
        page(ui, g, "History", &line, |ui, c, y| {
            if d.limited {
                return restart_card(self, ui, c, y, "Restart as administrator to see each one.");
            }
            let p = Pal::of(ui);
            let now = Local::now();
            let rows = d.alerts.len().max(1) as f32;
            let inner = section(ui, c, y, "Everything at the baits", c.l(76.0 * rows - 12.0));
            if d.alerts.is_empty() {
                kit::text(
                    ui,
                    pos2(inner.left(), inner.top() + c.l(30.0)),
                    Align2::LEFT_CENTER,
                    "Every program that opens a bait shows up here.",
                    kit::font(c.l(16.0)),
                    p.dim,
                );
            }
            for (i, a) in d.alerts.iter().enumerate() {
                let row = Rect::from_min_size(
                    pos2(inner.left(), inner.top() + c.l(76.0) * i as f32),
                    vec2(inner.width(), c.l(64.0)),
                );
                let resp = kit::hit(
                    ui,
                    row,
                    Id::unique(("hist", i)),
                    &a.exe_name(),
                    c.g.cr(16.0),
                );
                ui.painter().rect_filled(
                    row,
                    c.g.cr(16.0),
                    if resp.hovered() { p.border } else { p.raised },
                );
                let inner_row =
                    Rect::from_min_max(row.min, pos2(row.right() - c.l(34.0), row.max.y));
                home::event_row(ui, &c.g, inner_row, a, now, d);
                kit::glyph(
                    ui,
                    pos2(row.right() - c.l(20.0), row.center().y),
                    kit::I_CHEVRON,
                    c.l(12.0),
                    p.dim,
                );
                if resp.clicked() {
                    open = Some(a.clone());
                }
            }
            inner.bottom() + c.l(22.0)
        });
        if let Some(a) = open {
            self.open_report(&a, Screen::History);
        }
    }

    pub(super) fn baits(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let (healthy, total) = app::bait_counts(d.state.as_ref());
        let line = if total == healthy {
            format!("{total} armed. Each is a fake secret no honest program has a reason to open.")
        } else {
            format!(
                "{healthy} of {total} armed: some are missing or changed. Check them now to put them back."
            )
        };
        let mut check = false;
        page(ui, g, "Baits", &line, |ui, c, y| {
            let p = Pal::of(ui);
            let br = Rect::from_min_size(
                pos2(c.x1 - c.l(200.0), y - c.l(100.0)),
                vec2(c.l(200.0), c.l(46.0)),
            );
            check = kit::button(
                ui,
                &c.g,
                br,
                "baits-check",
                kit::I_REFRESH,
                "Check them now",
                "",
                Kind::Plain,
                15.0,
            )
            .clicked();
            let mut y = y;
            if d.limited {
                y = restart_card(
                    self,
                    ui,
                    c,
                    y,
                    "Restart as administrator to see each bait and where it is.",
                ) + c.l(20.0);
            } else if let Some(st) = &d.state {
                let live: Vec<_> = st
                    .baits
                    .values()
                    .filter(|b| b.status != "retired")
                    .collect();
                let rows = live.len().max(1) as f32;
                let inner = section(ui, c, y, "Armed baits", c.l(70.0 * rows - 10.0));
                let now = Local::now();
                for (i, b) in live.iter().enumerate() {
                    let row = Rect::from_min_size(
                        pos2(inner.left(), inner.top() + c.l(70.0) * i as f32),
                        vec2(inner.width(), c.l(60.0)),
                    );
                    ui.painter().rect_filled(row, c.g.cr(14.0), p.raised);
                    let ir = Rect::from_center_size(
                        pos2(row.left() + c.l(32.0), row.center().y),
                        vec2(c.l(38.0), c.l(38.0)),
                    );
                    kit::tile(ui, ir, home::bait_icon(&b.kind, &b.name), p.card, p.text);
                    kit::text(
                        ui,
                        pos2(row.left() + c.l(64.0), row.center().y - c.l(1.0)),
                        Align2::LEFT_BOTTOM,
                        &b.name,
                        kit::semibold(c.l(17.0)),
                        p.text,
                    );
                    let place = b
                        .files
                        .first()
                        .map(|f| short_path(&f.path, d.cfg.as_ref()))
                        .unwrap_or_default();
                    let w = row.width() - c.l(64.0 + 260.0);
                    kit::text(
                        ui,
                        pos2(row.left() + c.l(64.0), row.center().y + c.l(2.0)),
                        Align2::LEFT_TOP,
                        &kit::fit(ui, &place, &kit::font(c.l(14.0)), w),
                        kit::font(c.l(14.0)),
                        p.dim,
                    );
                    let (word, col) = match b.status.as_str() {
                        "ok" => ("Armed", p.green),
                        "missing" => ("Missing", p.amber),
                        _ => ("Changed", p.amber),
                    };
                    let checked = b
                        .last_check
                        .map(|t| format!("checked {}", app::ago(t, now).to_lowercase()))
                        .unwrap_or_default();
                    kit::text(
                        ui,
                        pos2(row.right() - c.l(120.0), row.center().y),
                        Align2::RIGHT_CENTER,
                        &checked,
                        kit::font(c.l(14.0)),
                        p.dim,
                    );
                    ui.painter().circle_filled(
                        pos2(row.right() - c.l(96.0), row.center().y),
                        c.l(4.0),
                        col,
                    );
                    kit::text(
                        ui,
                        pos2(row.right() - c.l(84.0), row.center().y),
                        Align2::LEFT_CENTER,
                        word,
                        kit::semibold(c.l(15.0)),
                        col,
                    );
                }
                y = inner.bottom() + c.l(42.0);
            }
            // What keeps them watched.
            let health = d
                .state
                .as_ref()
                .map(|s| s.health.clone())
                .unwrap_or_default();
            if !health.is_empty() {
                let inner = section(
                    ui,
                    c,
                    y,
                    "What keeps them watched",
                    c.l(40.0 * health.len() as f32 - 10.0),
                );
                for (i, h) in health.iter().enumerate() {
                    let cy = inner.top() + c.l(15.0 + 40.0 * i as f32);
                    let (ico, col) = if h.ok {
                        (kit::I_CHECK, p.green)
                    } else {
                        (kit::I_WARN, p.amber)
                    };
                    kit::glyph(ui, pos2(inner.left() + c.l(10.0), cy), ico, c.l(15.0), col);
                    let x = kit::text(
                        ui,
                        pos2(inner.left() + c.l(34.0), cy),
                        Align2::LEFT_CENTER,
                        &h.name,
                        kit::semibold(c.l(16.0)),
                        p.text,
                    )
                    .right();
                    kit::text(
                        ui,
                        pos2(x + c.l(12.0), cy),
                        Align2::LEFT_CENTER,
                        &h.detail,
                        kit::font(c.l(15.0)),
                        p.dim,
                    );
                }
                y = inner.bottom() + c.l(22.0);
            }
            y
        });
        if check {
            self.check_now();
        }
    }

    pub(super) fn trusted(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let line = "Programs allowed to open your baits. Remove one and ABA watches it again.";
        let mut remove = None;
        page(ui, g, "Trusted", line, |ui, c, y| {
            if d.limited {
                return restart_card(self, ui, c, y, "Restart as administrator to see them.");
            }
            let p = Pal::of(ui);
            let rules = d.cfg.as_ref().map(|c| c.ignore.clone()).unwrap_or_default();
            let names: HashMap<String, String> = d
                .state
                .as_ref()
                .map(|s| {
                    s.baits
                        .iter()
                        .map(|(id, b)| (id.clone(), b.name.clone()))
                        .collect()
                })
                .unwrap_or_default();
            // Shown sorted by name; each keeps its number in the file,
            // which is what `aba ignore remove` takes.
            let mut order: Vec<usize> = (0..rules.len()).collect();
            order.sort_by_cached_key(|&i| rules[i].path.to_lowercase());
            let rows = rules.len().max(1) as f32;
            let inner = section(ui, c, y, "Trusted programs", c.l(86.0 * rows - 12.0));
            if rules.is_empty() {
                kit::wrapped(
                    ui,
                    inner.min,
                    "Nothing trusted. When a program of yours opens a bait, \u{201c}It's mine\u{201d} on the catch adds it here.",
                    kit::font(c.l(16.0)),
                    p.dim,
                    inner.width(),
                );
            }
            for (row_i, &i) in order.iter().enumerate() {
                let r = &rules[i];
                let row = Rect::from_min_size(
                    pos2(inner.left(), inner.top() + c.l(86.0) * row_i as f32),
                    vec2(inner.width(), c.l(74.0)),
                );
                ui.painter().rect_filled(row, c.g.cr(16.0), p.raised);
                let ir = Rect::from_center_size(
                    pos2(row.left() + c.l(34.0), row.center().y),
                    vec2(c.l(40.0), c.l(40.0)),
                );
                kit::tile(ui, ir, kit::I_APP, p.card, p.green);
                let name = if !r.path.is_empty() {
                    r.path
                        .rsplit(['\\', '/'])
                        .next()
                        .unwrap_or(&r.path)
                        .to_string()
                } else if !r.command_line.is_empty() {
                    r.command_line.clone()
                } else {
                    r.signer.clone()
                };
                let w = row.width() - c.l(68.0 + 150.0);
                kit::text(
                    ui,
                    pos2(row.left() + c.l(68.0), row.top() + c.l(22.0)),
                    Align2::LEFT_CENTER,
                    &kit::fit(ui, &name, &kit::semibold(c.l(17.0)), w),
                    kit::semibold(c.l(17.0)),
                    p.text,
                );
                let what = trusted_line(r, &names);
                kit::text(
                    ui,
                    pos2(row.left() + c.l(68.0), row.top() + c.l(43.0)),
                    Align2::LEFT_CENTER,
                    &kit::fit(ui, &capital(&what), &kit::font(c.l(14.0)), w),
                    kit::font(c.l(14.0)),
                    p.dim,
                );
                kit::text(
                    ui,
                    pos2(row.left() + c.l(68.0), row.top() + c.l(61.0)),
                    Align2::LEFT_CENTER,
                    &kit::fit(
                        ui,
                        &short_path(&r.path, d.cfg.as_ref()),
                        &kit::font(c.l(13.0)),
                        w,
                    ),
                    kit::font(c.l(13.0)),
                    p.dim,
                );
                let br = Rect::from_min_size(
                    pos2(row.right() - c.l(130.0), row.center().y - c.l(20.0)),
                    vec2(c.l(114.0), c.l(40.0)),
                );
                if self.untrust == Some(i) {
                    // Asked once more: removing it lets it set off the baits.
                    let yes = Rect::from_min_size(
                        pos2(row.right() - c.l(196.0), br.top()),
                        vec2(c.l(84.0), c.l(40.0)),
                    );
                    let no = Rect::from_min_size(
                        pos2(row.right() - c.l(100.0), br.top()),
                        vec2(c.l(84.0), c.l(40.0)),
                    );
                    kit::text(
                        ui,
                        pos2(yes.left() - c.l(14.0), row.center().y),
                        Align2::RIGHT_CENTER,
                        "Remove?",
                        kit::semibold(c.l(15.0)),
                        p.text,
                    );
                    if kit::button(
                        ui,
                        &c.g,
                        yes,
                        &format!("untrust-yes-{i}"),
                        "",
                        "Yes",
                        "",
                        Kind::Danger,
                        14.5,
                    )
                    .clicked()
                    {
                        remove = Some(i + 1);
                        self.untrust = None;
                    }
                    if kit::button(
                        ui,
                        &c.g,
                        no,
                        &format!("untrust-no-{i}"),
                        "",
                        "No",
                        "",
                        Kind::Ghost,
                        14.5,
                    )
                    .clicked()
                    {
                        self.untrust = None;
                    }
                } else if kit::button(
                    ui,
                    &c.g,
                    br,
                    &format!("untrust-{i}"),
                    kit::I_DELETE,
                    "Remove",
                    "",
                    Kind::Ghost,
                    14.5,
                )
                .clicked()
                {
                    self.untrust = Some(i);
                }
            }
            inner.bottom() + c.l(22.0)
        });
        if let Some(n) = remove {
            self.run(&["ignore", "remove", &n.to_string()], true);
        }
    }

    pub(super) fn settings(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let line = "How ABA answers a catch, and the traps it sets. Changes go through ABA as administrator.";
        let cfg = d.cfg.clone().filter(|_| !d.limited);
        let mut run: Option<(Vec<String>, bool)> = None;
        let mut autostart = None;
        let auto = self.autostart;
        page(ui, g, "Settings", line, |ui, c, y| {
            let p = Pal::of(ui);
            let mut y = y;
            if d.limited {
                y = restart_card(
                    self,
                    ui,
                    c,
                    y,
                    "Restart as administrator to see and change these.",
                ) + c.l(20.0);
            }
            // Protection level: the three presets.
            let inner = section(ui, c, y, "Protection level", c.l(132.0));
            let at = cfg.as_ref().and_then(|c| aba::app::view::level(c).0);
            let w = (inner.width() - c.l(24.0)) / 3.0;
            for (i, pr) in config::PRESETS.iter().enumerate() {
                let r = Rect::from_min_size(
                    pos2(inner.left() + (w + c.l(12.0)) * i as f32, inner.top()),
                    vec2(w, c.l(132.0)),
                );
                let on = at == Some(i);
                let resp = kit::hit(ui, r, Id::unique(("level", i)), &pr.name, c.g.cr(18.0));
                ui.painter().rect(
                    r,
                    c.g.cr(18.0),
                    if resp.hovered() { p.border } else { p.raised },
                    Stroke::new(
                        if on { 2.0 } else { 1.0 },
                        if on { p.green } else { p.border },
                    ),
                    eframe::egui::StrokeKind::Inside,
                );
                kit::text(
                    ui,
                    pos2(r.left() + c.l(18.0), r.top() + c.l(28.0)),
                    Align2::LEFT_CENTER,
                    aba::app::view::LEVELS[i].1,
                    kit::semibold(c.l(19.0)),
                    p.text,
                );
                if on {
                    kit::text(
                        ui,
                        pos2(r.right() - c.l(18.0), r.top() + c.l(28.0)),
                        Align2::RIGHT_CENTER,
                        "Now",
                        kit::semibold(c.l(14.0)),
                        p.green,
                    );
                }
                kit::wrapped(
                    ui,
                    pos2(r.left() + c.l(18.0), r.top() + c.l(50.0)),
                    &pr.description,
                    kit::font(c.l(14.5)),
                    p.dim,
                    r.width() - c.l(36.0),
                );
                if resp.clicked() && !on && !d.limited {
                    // No one-shot command sets the level: ABA's own setup
                    // asks, in its window.
                    run = Some((vec!["configure".into()], true));
                }
            }
            y = inner.bottom() + c.l(42.0);

            // The traps and the freeze.
            let rows: [(&str, &str, Option<bool>, &str); 4] = [
                (
                    "Instant freeze",
                    "Freeze a program the moment it opens a bait, before it can read it.",
                    cfg.as_ref().map(|c| c.instant_freeze),
                    "instant",
                ),
                (
                    "Clipboard bait",
                    "Now and then, while you're away, a fake wallet address on the clipboard catches clippers.",
                    cfg.as_ref().map(|c| c.clipboard_bait),
                    "clipboard",
                ),
                (
                    "Miner trap",
                    "Mining pools' names lead to a fake pool here: a miner that logs in gets caught.",
                    cfg.as_ref().map(|c| c.miner_trap),
                    "miners",
                ),
                (
                    "Flight recorder",
                    "Notes who opens your real passwords and cookies, so a catch can tell what it took.",
                    cfg.as_ref().map(|c| !c.no_recorder),
                    "recorder",
                ),
            ];
            let inner = section(ui, c, y, "Traps", c.l(68.0 * 4.0 - 12.0));
            for (i, (name, what, on, verb)) in rows.iter().enumerate() {
                let cy = inner.top() + c.l(28.0 + 68.0 * i as f32);
                kit::text(
                    ui,
                    pos2(inner.left(), cy - c.l(1.0)),
                    Align2::LEFT_BOTTOM,
                    name,
                    kit::semibold(c.l(17.0)),
                    p.text,
                );
                kit::text(
                    ui,
                    pos2(inner.left(), cy + c.l(2.0)),
                    Align2::LEFT_TOP,
                    what,
                    kit::font(c.l(14.5)),
                    p.dim,
                );
                let sr = Rect::from_center_size(
                    pos2(inner.right() - c.l(28.0), cy),
                    vec2(c.l(52.0), c.l(28.0)),
                );
                if kit::switch(ui, sr, &format!("sw-{verb}"), name, *on).clicked()
                    && let Some(v) = on
                {
                    let to = if *v { "off" } else { "on" };
                    run = Some((vec![(*verb).into(), to.into()], true));
                }
            }
            y = inner.bottom() + c.l(42.0);

            // Phone alerts and updates, side by side.
            let half = (c.w() - c.l(20.0)) / 2.0;
            let left = Col {
                x0: c.x0,
                x1: c.x0 + half,
                g: c.g,
            };
            let right = Col {
                x0: c.x0 + half + c.l(20.0),
                x1: c.x1,
                g: c.g,
            };
            let inner = section(ui, &left, y, "Phone alerts", c.l(108.0));
            let from = cfg
                .as_ref()
                .map_or("–", |c| match c.phone_min_tier.as_str() {
                    "critical" => "critical catches",
                    "info" => "every alert",
                    _ => "suspicious and critical catches",
                });
            kit::wrapped(
                ui,
                inner.min,
                &format!(
                    "Your phone hears about {from}, through ntfy, Discord, Pushover or email, once it's set up."
                ),
                kit::font(c.l(15.0)),
                p.text,
                inner.width(),
            );
            let b1 = Rect::from_min_size(
                pos2(inner.left(), inner.bottom() - c.l(44.0)),
                vec2(c.l(120.0), c.l(44.0)),
            );
            let b2 = b1.translate(vec2(c.l(132.0), 0.0));
            if kit::button(
                ui,
                &c.g,
                b1,
                "phone-setup",
                kit::I_PHONE,
                "Set up",
                "",
                Kind::Plain,
                15.0,
            )
            .clicked()
            {
                run = Some((vec!["configure".into()], true));
            }
            if kit::button(
                ui,
                &c.g,
                b2,
                "phone-test",
                kit::I_SEND,
                "Send a test",
                "",
                Kind::Ghost,
                15.0,
            )
            .clicked()
            {
                run = Some((vec!["phone".into(), "test".into()], true));
            }
            let inner = section(ui, &right, y, "Updates", c.l(108.0));
            let st = d.state.as_ref();
            let ver = st.map(|s| s.service_version.clone()).unwrap_or_default();
            let checked = st
                .and_then(|s| s.update.as_ref())
                .and_then(|u| u.last_check)
                .map(|t| format!(", checked {}", app::ago(t, Local::now()).to_lowercase()))
                .unwrap_or_default();
            let autoup = d.cfg.as_ref().map(|c| c.auto_update);
            let auto_word = match autoup {
                Some(true) => "Signed updates install by themselves.",
                Some(false) => "Updates wait for you.",
                None => "",
            };
            kit::wrapped(
                ui,
                inner.min,
                &format!("Version {ver}{checked}. {auto_word}"),
                kit::font(c.l(15.0)),
                p.text,
                inner.width(),
            );
            let b1 = Rect::from_min_size(
                pos2(inner.left(), inner.bottom() - c.l(44.0)),
                vec2(c.l(200.0), c.l(44.0)),
            );
            if kit::button(
                ui,
                &c.g,
                b1,
                "update",
                kit::I_REFRESH,
                "Check for updates",
                "",
                Kind::Plain,
                15.0,
            )
            .clicked()
            {
                run = Some((vec!["update".into()], true));
            }
            y = inner.bottom() + c.l(42.0);

            // This window.
            let inner = section(ui, c, y, "This window", c.l(56.0));
            let cy = inner.top() + c.l(26.0);
            kit::text(
                ui,
                pos2(inner.left(), cy - c.l(1.0)),
                Align2::LEFT_BOTTOM,
                "Start at sign-in",
                kit::semibold(c.l(17.0)),
                p.text,
            );
            kit::text(
                ui,
                pos2(inner.left(), cy + c.l(2.0)),
                Align2::LEFT_TOP,
                "Opens in the tray when you sign in to Windows, so catches pop up.",
                kit::font(c.l(14.5)),
                p.dim,
            );
            let sr = Rect::from_center_size(
                pos2(inner.right() - c.l(28.0), cy),
                vec2(c.l(52.0), c.l(28.0)),
            );
            if kit::switch(ui, sr, "sw-autostart", "Start at sign-in", auto).clicked()
                && let Some(v) = auto
            {
                autostart = Some(!v);
            }
            inner.bottom() + c.l(22.0)
        });
        if let Some((args, elevated)) = run {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            self.run(&a, elevated);
        }
        if let Some(on) = autostart {
            self.set_autostart(on);
        }
    }

    fn set_autostart(&mut self, on: bool) {
        if self.shared.demo {
            self.autostart = Some(on);
            self.act(
                Ok(format!(
                    "Demo: this would {} starting at sign-in.",
                    if on { "turn on" } else { "turn off" }
                )),
                None,
            );
            return;
        }
        let r = std::env::current_exe()
            .map_err(|e| e.to_string())
            .and_then(|exe| {
                aba::install::set_app_autostart(&exe.to_string_lossy(), on)
                    .map_err(|e| format!("Couldn't change starting at sign-in: {e:#}"))
            });
        if r.is_ok() {
            self.autostart = Some(on);
        }
        self.act(
            r.map(|()| {
                if on {
                    "ABA's window now starts at sign-in, in the tray.".to_string()
                } else {
                    "ABA's window no longer starts at sign-in.".to_string()
                }
            }),
            None,
        );
    }
}

/// trusted_line: what a trusted program's rule covers, in one line: "Any
/// version signed by X · all baits · trusted from an alert".
fn trusted_line(r: &aba::config::IgnoreRule, names: &HashMap<String, String>) -> String {
    let mut what = aba::trust::describe(r, names).replace("; ", " \u{b7} ");
    if r.sha256.is_empty()
        && let Some(rest) = what
            .strip_prefix("signed by ")
            .or_else(|| what.strip_prefix("Signed by "))
    {
        what = format!("Any version signed by {rest}");
    }
    // Where it came from: `aba trust` writes "trusted <date> from alert
    // <id>"; `aba ignore add` writes the --note given, or nothing.
    let from = if r.note.starts_with("trusted") && r.note.contains("alert") {
        "trusted from an alert".to_string()
    } else if r.note.is_empty() {
        "added by you".to_string()
    } else {
        format!("added by you: {}", r.note)
    };
    what = format!("{what} \u{b7} {from}");
    capital(&what)
}

fn capital(s: &str) -> String {
    let mut c = s.chars();
    c.next()
        .map_or_else(String::new, |f| f.to_uppercase().chain(c).collect())
}

#[cfg(test)]
mod tests {
    #[test]
    fn trusted_lines_read_as_one() {
        let r = aba::config::IgnoreRule {
            path: r"C:\Program Files\Demo Backup\backup.exe".into(),
            signer: "Demo Backup Ltd".into(),
            note: "trusted from an alert".into(),
            ..Default::default()
        };
        assert_eq!(
            super::trusted_line(&r, &Default::default()),
            "Any version signed by Demo Backup Ltd \u{b7} all baits \u{b7} trusted from an alert"
        );
        let dated = aba::config::IgnoreRule {
            note: "trusted 2026-12-13 from alert 20261213-a1b2c3".into(),
            ..r.clone()
        };
        assert!(
            super::trusted_line(&dated, &Default::default()).ends_with("trusted from an alert")
        );
        let mine = aba::config::IgnoreRule {
            note: String::new(),
            ..r
        };
        assert!(super::trusted_line(&mine, &Default::default()).ends_with("added by you"));
    }

    #[test]
    fn paths_start_at_home() {
        assert_eq!(
            super::short_path(r"C:\Users\demo\Desktop\a.txt", None),
            r"~\Desktop\a.txt"
        );
        assert_eq!(super::short_path(r"D:\x\a.txt", None), r"D:\x\a.txt");
    }
}
