//! Home: the big status word ("Protected") and the line under it, the baits
//! floating over the network, the protection level, the traps, the safe
//! test, and what happened at the baits lately.

use aba::alerts::Alert;
use aba::app::{self, Badge, view};
use aba::ui::StatusData;
use chrono::Local;
use eframe::egui::{Align2, Color32, Rect, Stroke, StrokeKind, Ui, pos2, vec2};

use super::kit::{self, G, Kind, Pal};
use super::{App, Screen, art};

/// The chips' places over the network, on the canvas (left, centre y).
const CHIPS: [(f32, f32); 6] = [
    (222.0, 327.0),
    (490.0, 321.0),
    (728.0, 357.0),
    (268.0, 420.0),
    (770.0, 545.0),
    (380.0, 600.0),
];

/// bait_icon: the icon for a bait, by its kind and name.
pub fn bait_icon(kind: &str, name: &str) -> &'static str {
    let n = name.to_lowercase();
    if n.contains("telegram") {
        return kit::I_SEND;
    }
    if n.contains("discord") || n.contains("steam") {
        return kit::I_CHAT;
    }
    match kind {
        "wallet" => kit::I_CARD,
        "browser" => kit::I_GLOBE,
        "keys" => kit::I_KEY,
        "session" => kit::I_CHAT,
        "app" => kit::I_FOLDER,
        _ => kit::I_DOC,
    }
}

/// chip: a bait's name in a dark pill, its icon before it and a dot after
/// it (green: armed). `w` is filled in from the text.
#[allow(clippy::too_many_arguments)]
pub fn chip(ui: &Ui, g: &G, left: f32, cy: f32, ico: &str, name: &str, dot: Color32, hi: bool) {
    let p = Pal::of(ui);
    let f = kit::semibold(g.l(15.0));
    let tw = ui
        .painter()
        .layout_no_wrap(name.to_string(), f.clone(), p.text)
        .size()
        .x;
    let h = g.l(46.0);
    let r = Rect::from_min_size(pos2(left, cy - h / 2.0), vec2(tw + g.l(92.0), h));
    let fill = if p.dark {
        Color32::from_rgba_unmultiplied(0x16, 0x1d, 0x1a, 235)
    } else {
        Color32::from_rgba_unmultiplied(0xff, 0xff, 0xff, 240)
    };
    let stroke = if hi {
        Stroke::new(2.0, p.ice)
    } else {
        Stroke::new(1.0, p.border)
    };
    ui.painter()
        .rect(r, g.cr(14.0), fill, stroke, StrokeKind::Inside);
    let ir = Rect::from_center_size(
        pos2(r.left() + g.l(26.0), r.center().y),
        vec2(g.l(34.0), g.l(34.0)),
    );
    kit::tile(ui, ir, ico, p.raised, p.text);
    kit::text(
        ui,
        pos2(r.left() + g.l(52.0), r.center().y),
        Align2::LEFT_CENTER,
        name,
        f,
        p.text,
    );
    ui.painter()
        .circle_filled(pos2(r.right() - g.l(20.0), r.center().y), g.l(3.5), dot);
}

impl App {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn home(
        &mut self,
        ui: &mut Ui,
        g: &G,
        d: &StatusData,
        b: Badge,
        why: &str,
        frozen: bool,
        t: f32,
    ) {
        let p = Pal::of(ui);
        let ok = b == Badge::Protected;
        let tint = if frozen {
            p.ice
        } else if ok || d.at.is_none() {
            p.art
        } else {
            super::badge_colour(p, b, d)
        };
        // The network behind everything on the left.
        let clip = Rect::from_min_max(
            pos2(g.xl(96.0), g.yt(250.0)),
            pos2(g.x(1176.0), g.area.bottom()),
        );
        art::network(ui, clip, g.p(640.0, 530.0), g.l(720.0), tint, t, p);
        // Its top edge fades in rather than cutting off (from the colour the
        // window's top wash has there, so no seam shows).
        let wash = if p.dark {
            Color32::from_rgb(0x0d, 0x14, 0x11)
        } else {
            Color32::from_rgb(0xe6, 0xee, 0xe9)
        };
        let k = ((clip.top() - g.area.top()) / g.l(300.0)).clamp(0.0, 1.0);
        kit::vgrad(
            ui,
            Rect::from_min_max(clip.min, pos2(clip.right(), clip.top() + g.l(70.0))),
            wash.lerp_to_gamma(p.bg, k),
            Color32::TRANSPARENT,
        );
        // A fade at the bottom, under the "lately" bar.
        kit::vgrad(
            ui,
            Rect::from_min_max(
                pos2(g.xl(100.0), g.y(880.0)),
                pos2(g.x(1170.0), g.area.bottom()),
            ),
            Color32::TRANSPARENT,
            p.bg,
        );

        // The status: a dot and the big word.
        let col = super::badge_colour(p, b, d);
        let dot = g.p(160.0, 120.0);
        ui.painter().circle_filled(dot, g.l(31.0), p.card);
        ui.painter()
            .circle_stroke(dot, g.l(31.0), Stroke::new(1.0, p.border));
        kit::glow(ui.painter(), dot, g.l(24.0), col, 0.6);
        ui.painter().circle_filled(dot, g.l(8.5), col);
        let (word, line) = self.home_words(d, b, why, frozen);
        let size = if word.len() > 10 { 72.0 } else { 92.0 };
        kit::text(
            ui,
            g.p(190.0, 132.0),
            Align2::LEFT_CENTER,
            &word,
            kit::semibold(g.l(size)),
            p.text,
        );
        // The line under it: the numbers stand out.
        let f = kit::font(g.l(24.0));
        let fb = kit::semibold(g.l(24.0));
        let mut runs = Vec::new();
        for (i, part) in line.split(' ').enumerate() {
            let num = part.chars().next().is_some_and(|c| c.is_ascii_digit());
            let sep = if i == 0 { "" } else { " " };
            runs.push((sep.to_string(), f.clone(), p.text));
            runs.push((
                part.to_string(),
                if num && ok { fb.clone() } else { f.clone() },
                p.text,
            ));
        }
        let runs: Vec<(&str, _, _)> = runs
            .iter()
            .map(|(s, f, c)| (s.as_str(), f.clone(), *c))
            .collect();
        let lh = kit::rich(ui, g.p(194.0, 208.0), &runs, g.l(900.0), 0.0).y;
        // What to do about it, when there's something.
        let mut by = g.yt(208.0) + lh + g.l(18.0);
        let review = matches!(b, Badge::Review { .. });
        let admin = d.limited && !matches!(b, Badge::NotInstalled | Badge::NotRunning);
        if admin {
            // Only this window lacks the rights; the service still freezes.
            // A solid backing, so the line and button don't sit on the art.
            let say = if review {
                "Restart as administrator to see it and decide."
            } else {
                "Restart as administrator to see details and decide on catches."
            };
            by += g.l(14.0);
            let tw = ui
                .painter()
                .layout_no_wrap(say.to_string(), kit::font(g.l(17.0)), p.dim)
                .size()
                .x;
            let back = Rect::from_min_size(
                pos2(g.xl(176.0), by - g.l(16.0)),
                vec2(tw.max(g.l(280.0)) + g.l(38.0), g.l(118.0)),
            );
            kit::card(ui, back, g.cr(20.0), p);
            kit::text(
                ui,
                pos2(g.xl(194.0), by),
                Align2::LEFT_TOP,
                say,
                kit::font(g.l(17.0)),
                p.dim,
            );
            by += g.l(36.0);
        }
        let mut bx = g.xl(194.0);
        let mut btn = |ui: &mut Ui, id: &str, ico: &str, label: &str, w: f32| {
            let r = Rect::from_min_size(pos2(bx, by), vec2(g.l(w), g.l(48.0)));
            bx += g.l(w + 12.0);
            kit::button(ui, g, r, id, ico, label, "", Kind::Plain, 16.0).clicked()
        };
        if admin {
            if btn(
                ui,
                "home-admin",
                kit::I_ADMIN,
                "Restart as administrator",
                280.0,
            ) {
                self.restart_admin();
            }
        } else if d.at.is_some() {
            // The one thing to do about it, if there is one.
            let todo: Option<(&str, &str, &str, f32)> = match b {
                Badge::NotInstalled => Some(("home-install", kit::I_ADMIN, "Install", 150.0)),
                Badge::NotRunning => Some(("home-repair", kit::I_ADMIN, "Repair", 150.0)),
                Badge::Attention => Some(("home-check", kit::I_REFRESH, "Check now", 170.0)),
                _ => None,
            };
            if let Some((id, ico, label, w)) = todo
                && btn(ui, id, ico, label, w)
            {
                if b == Badge::Attention {
                    self.check_now();
                } else {
                    self.run(&["install"], true);
                }
            }
        }

        // Baits floating over the network (only with their names: a
        // non-administrator gets counts, no names).
        if !d.limited
            && let Some(st) = &d.state
        {
            let live: Vec<_> = st
                .baits
                .values()
                .filter(|b| b.status != "retired")
                .collect();
            for (i, bait) in live.iter().take(CHIPS.len()).enumerate() {
                let (x, y) = CHIPS[i];
                let dot = if bait.status == "ok" {
                    p.green
                } else {
                    p.amber
                };
                chip(
                    ui,
                    g,
                    g.x(x),
                    g.y(y),
                    bait_icon(&bait.kind, &bait.name),
                    &bait.name,
                    dot,
                    false,
                );
            }
        }

        self.right_column(ui, g, d);
        self.lately(ui, g, d);
    }

    /// home_words: the big word and the line under it.
    fn home_words(&self, d: &StatusData, b: Badge, why: &str, frozen: bool) -> (String, String) {
        if d.at.is_none() {
            return ("Checking…".into(), "Reading ABA's status…".into());
        }
        let armed = app::bait_counts(d.state.as_ref()).1;
        if d.limited && matches!(b, Badge::Review { .. }) {
            let word = if frozen { "Frozen." } else { "Caught." };
            // The way to see it is the button below the line: say it once.
            let mut line = why
                .replace("Restart with administrator rights to see which one.", "")
                .trim()
                .to_string();
            // No timeout: the service holds it until someone answers
            // (procinfo/hold.rs; only a stopped service ends the hold).
            if frozen {
                line.push_str(" It stays frozen until you decide.");
            }
            return (word.into(), line);
        }
        match b {
            Badge::Protected => {
                let quiet = if d.limited {
                    None
                } else {
                    view::quiet_days(
                        &d.alerts,
                        d.cfg.as_ref().and_then(|c| c.installed_at),
                        Local::now(),
                    )
                };
                ("Protected".into(), view::home_line(armed, quiet))
            }
            _ => (b.label().to_string(), why.to_string()),
        }
    }

    fn right_column(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let p = Pal::of(ui);
        let known = !d.limited && d.cfg.is_some();
        // Protection level.
        let r = g.r(1192.0, 76.0, 1568.0, 400.0);
        kit::card(ui, r, g.cr(28.0), p);
        kit::text(
            ui,
            g.p(1218.0, 110.0),
            Align2::LEFT_CENTER,
            "Protection level",
            kit::font(g.l(17.0)),
            p.dim,
        );
        let (at, name, sub) = match d.cfg.as_ref().filter(|_| known) {
            Some(c) => {
                let (i, n, s) = view::level(c);
                (i.map(|i| i as f32 / 2.0), n.to_string(), s)
            }
            // Hidden from this window, not off: the service runs it.
            None => (
                None,
                "Hidden here".to_string(),
                "Your level still applies.\nRestart as administrator to see it.".to_string(),
            ),
        };
        art::dial(ui, g.p(1380.0, 210.0), g.l(92.0), at, p);
        kit::text(
            ui,
            g.p(1247.0, 264.0),
            Align2::CENTER_CENTER,
            "Alert only",
            kit::font(g.l(14.0)),
            p.dim,
        );
        kit::text(
            ui,
            g.p(1499.0, 264.0),
            Align2::CENTER_CENTER,
            "Strict",
            kit::font(g.l(14.0)),
            p.dim,
        );
        let two = sub.contains('\n');
        kit::text(
            ui,
            g.p(1380.0, if two { 318.0 } else { 330.0 }),
            Align2::CENTER_CENTER,
            &name,
            kit::semibold(g.l(32.0)),
            p.text,
        );
        let lines: Vec<&str> = sub.lines().collect();
        for (k, l) in lines.iter().enumerate() {
            let dy = (k as f32 - (lines.len() - 1) as f32 / 2.0) * 21.0;
            kit::text(
                ui,
                g.p(1380.0, if two { 362.0 } else { 364.0 } + dy),
                Align2::CENTER_CENTER,
                l,
                kit::font(g.l(15.5)),
                p.dim,
            );
        }
        let dial = kit::hit(
            ui,
            r,
            eframe::egui::Id::unique("level-card"),
            "Protection level",
            g.cr(28.0),
        );
        if dial.clicked() {
            self.screen = Screen::Settings;
        }

        // Traps.
        let r = g.r(1192.0, 416.0, 1568.0, 677.0);
        kit::card(ui, r, g.cr(28.0), p);
        kit::text(
            ui,
            g.p(1218.0, 451.0),
            Align2::LEFT_CENTER,
            "Traps",
            kit::font(g.l(17.0)),
            p.dim,
        );
        let armed = app::bait_counts(d.state.as_ref()).1;
        let onoff = |v: bool| if v { "On" } else { "Off" };
        let cfg = d.cfg.as_ref().filter(|_| known);
        let tiles = [
            (armed.to_string(), "Baits", true),
            (
                cfg.map_or("", |c| onoff(c.clipboard_bait)).to_string(),
                "Clipboard",
                false,
            ),
            (
                cfg.map_or("", |c| onoff(c.miner_trap)).to_string(),
                "Miner trap",
                false,
            ),
        ];
        for (i, (value, label, lead)) in tiles.iter().enumerate() {
            let x0 = 1218.0 + 112.0 * i as f32;
            let tr = g.r(x0, 477.0, x0 + 100.0, 655.0);
            // While something is frozen, the count isn't the news.
            let held = d.state.as_ref().is_some_and(|s| !s.frozen.is_empty());
            let (fill, fg) = if *lead && !held {
                (p.green_fill, p.on_green)
            } else {
                (p.raised, p.text)
            };
            ui.painter().rect_filled(tr, g.cr(22.0), fill);
            let ib =
                Rect::from_center_size(pos2(tr.center().x, g.y(525.0)), vec2(g.l(74.0), g.l(74.0)));
            ui.painter().rect_filled(
                ib,
                g.cr(18.0),
                if *lead && !held {
                    Color32::from_rgb(0x10, 0x2a, 0x1b)
                } else {
                    p.card
                },
            );
            let ic = if *lead && !held {
                Color32::WHITE
            } else {
                p.text
            };
            match i {
                0 => art::hook(ui, ib.center(), g.l(20.0), ic),
                1 => kit::glyph(ui, ib.center(), kit::I_PASTE, g.l(30.0), ic),
                _ => art::pick(ui, ib.center(), g.l(18.0), ic),
            }
            if value.is_empty() {
                // Not in the public summary: hidden here, still running.
                kit::text(
                    ui,
                    pos2(tr.center().x, g.y(588.0)),
                    Align2::CENTER_CENTER,
                    "\u{2014}",
                    kit::semibold(g.l(28.0)),
                    p.dim,
                );
            } else {
                kit::text(
                    ui,
                    pos2(tr.center().x, g.y(588.0)),
                    Align2::CENTER_CENTER,
                    value,
                    kit::semibold(g.l(28.0)),
                    fg,
                );
            }
            kit::text(
                ui,
                pos2(tr.center().x, g.y(627.0)),
                Align2::CENTER_CENTER,
                label,
                kit::font(g.l(15.0)),
                fg,
            );
            let id = eframe::egui::Id::unique(("trap", i));
            let mut resp = kit::hit(ui, tr, id, label, g.cr(22.0));
            if value.is_empty() {
                resp = resp.on_hover_text("Running in the service. Hidden from this window.");
            }
            if resp.clicked() {
                self.screen = if i == 0 {
                    Screen::Baits
                } else {
                    Screen::Settings
                };
            }
        }

        // The safe test.
        let r = g.r(1192.0, 694.0, 1568.0, 968.0);
        ui.painter().rect(
            r,
            g.cr(28.0),
            if p.dark {
                Color32::from_rgb(0x15, 0x13, 0x0c)
            } else {
                Color32::from_rgb(0xff, 0xf8, 0xe8)
            },
            Stroke::new(1.5, p.amber_fill.gamma_multiply(0.8)),
            StrokeKind::Inside,
        );
        let ir = Rect::from_min_size(g.p(1216.0, 716.0), vec2(g.l(48.0), g.l(48.0)));
        ui.painter().rect_filled(ir, g.cr(12.0), p.raised);
        art::snowflake(ui, ir.center(), g.l(14.0), p.ice);
        kit::text(
            ui,
            g.p(1216.0, 796.0),
            Align2::LEFT_CENTER,
            "Run the safe test",
            kit::semibold(g.l(28.0)),
            p.text,
        );
        kit::wrapped(
            ui,
            g.p(1216.0, 822.0),
            "A harmless fake stealer goes for a bait. Watch it freeze.",
            kit::font(g.l(16.0)),
            p.dim,
            g.l(240.0),
        );
        let play = Rect::from_center_size(g.p(1515.0, 914.0), vec2(g.l(64.0), g.l(64.0)));
        if p.dark {
            kit::glow(ui.painter(), play.center(), g.l(56.0), p.amber_fill, 0.35);
        }
        // `aba test` needs administrator rights: without them, say so
        // before the click (Windows will ask).
        if d.limited {
            kit::glyph(ui, g.p(1226.0, 914.0), kit::I_ADMIN, g.l(16.0), p.dim);
            kit::text(
                ui,
                g.p(1242.0, 914.0),
                Align2::LEFT_CENTER,
                "Runs as administrator",
                kit::font(g.l(14.0)),
                p.dim,
            );
        }
        let resp = kit::button(ui, g, play, "safe-test", "", "", "", Kind::Amber, 16.0)
            .on_hover_text("Run `aba test` as administrator: a harmless fake stealer opens a bait");
        let (c, k) = (play.center() + vec2(g.l(3.0), 0.0), g.l(10.0));
        ui.painter().add(eframe::egui::Shape::convex_polygon(
            vec![
                c + vec2(-k * 0.8, -k),
                c + vec2(k, 0.0),
                c + vec2(-k * 0.8, k),
            ],
            Color32::from_rgb(0x2a, 0x1c, 0x00),
            Stroke::NONE,
        ));
        if resp.clicked() {
            // `aba test` requires administrator rights (require_admin); the
            // fake stealer it starts runs with a restricted token.
            self.run(&["test"], true);
        }
    }

    /// lately: the newest events at the baits, and the way to all of them.
    fn lately(&mut self, ui: &mut Ui, g: &G, d: &StatusData) {
        let p = Pal::of(ui);
        let r = g.r(152.0, 836.0, 1150.0, 968.0);
        kit::card(ui, r, g.cr(26.0), p);
        kit::text(
            ui,
            g.p(176.0, 865.0),
            Align2::LEFT_CENTER,
            "Lately at the baits",
            kit::font(g.l(17.0)),
            p.dim,
        );
        if d.limited {
            kit::text(
                ui,
                g.p(176.0, 918.0),
                Align2::LEFT_CENTER,
                "Restart as administrator to see what touched them.",
                kit::font(g.l(16.0)),
                p.text,
            );
            return;
        }
        if kit::link(
            ui,
            g,
            g.p(1126.0, 865.0),
            Align2::RIGHT_CENTER,
            "all-history",
            "See all history",
            16.0,
        )
        .clicked()
        {
            self.screen = Screen::History;
        }
        let list: Vec<&Alert> = d.alerts.iter().filter(|a| !a.test).take(2).collect();
        if list.is_empty() {
            kit::text(
                ui,
                g.p(176.0, 918.0),
                Align2::LEFT_CENTER,
                "Nothing yet. Every program that touches a bait shows up here.",
                kit::font(g.l(16.0)),
                p.dim,
            );
            return;
        }
        let now = Local::now();
        for (i, a) in list.iter().enumerate() {
            let x0 = 176.0 + 481.0 * i as f32;
            let row = g.r(x0, 887.0, x0 + 469.0, 950.0);
            let resp = kit::hit(
                ui,
                row,
                eframe::egui::Id::unique(("lately", i)),
                &a.exe_name(),
                g.cr(16.0),
            );
            ui.painter().rect_filled(
                row,
                g.cr(16.0),
                if resp.hovered() { p.border } else { p.raised },
            );
            event_row(ui, g, row, a, now, d);
            if resp.clicked() {
                self.open_report(a, Screen::Home);
            }
        }
    }
}

/// event_row: an alert in a row: its icon, the program, what happened and
/// when.
pub fn event_row(
    ui: &Ui,
    g: &G,
    row: Rect,
    a: &Alert,
    now: chrono::DateTime<Local>,
    d: &StatusData,
) {
    let p = Pal::of(ui);
    let (frozen, _) = view::held_now(a, d.state.as_ref());
    let c = pos2(row.left() + g.l(32.0), row.center().y);
    ui.painter().circle_filled(c, g.l(18.0), p.card);
    if frozen {
        art::snowflake(ui, c, g.l(10.0), p.ice);
    } else {
        let (ico, col) = if a.status == aba::alerts::STATUS_NOTED || a.test {
            (kit::I_EYE, p.text)
        } else if app::is_waiting(a) {
            (kit::I_WARN, p.amber)
        } else {
            (kit::I_CHECK, p.green)
        };
        kit::glyph(ui, c, ico, g.l(16.0), col);
    }
    let when = a.time.map(|t| app::ago(t, now)).unwrap_or_default();
    let ww = kit::text(
        ui,
        pos2(row.right() - g.l(14.0), row.center().y),
        Align2::RIGHT_CENTER,
        &when,
        kit::font(g.l(14.0)),
        p.dim,
    )
    .width();
    let x = row.left() + g.l(63.0);
    let w = row.right() - x - ww - g.l(28.0);
    let name = kit::fit(ui, &a.exe_name(), &kit::semibold(g.l(17.0)), w);
    kit::text(
        ui,
        pos2(x, row.center().y - g.l(1.0)),
        Align2::LEFT_BOTTOM,
        &name,
        kit::semibold(g.l(17.0)),
        p.text,
    );
    let line = kit::fit(ui, &view::history_line(a, frozen), &kit::font(g.l(14.0)), w);
    kit::text(
        ui,
        pos2(x, row.center().y + g.l(2.0)),
        Align2::LEFT_TOP,
        &line,
        kit::font(g.l(14.0)),
        p.dim,
    );
}
