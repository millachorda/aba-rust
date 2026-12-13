//! A catch: "Frozen." with what happened, the program, what ABA found, the
//! answers (Kill it, Unfreeze once, It's mine) and the seconds that
//! mattered; and its full report (what it did, what to do now, where it was
//! sending).

use aba::alerts::Alert;
use aba::app::view::{self, Mark, Moment};
use aba::ui::StatusData;
use chrono::Local;
use eframe::egui::{
    self, Align2, Color32, Id, Pos2, Rect, ScrollArea, Stroke, StrokeKind, Ui, UiBuilder, pos2,
    vec2,
};

use super::kit::{self, G, Kind, Pal};
use super::{App, Screen, art, home};

/// step_icon: the icon beside a step of "Do these now", from what it's about.
fn step_icon(title: &str) -> Option<&'static str> {
    let t = title.to_lowercase();
    if ["chrome", "edge", "firefox", "browser", "site"]
        .iter()
        .any(|w| t.contains(w))
    {
        Some(kit::I_GLOBE)
    } else if t.contains("password") {
        Some(kit::I_KEY)
    } else if t.contains("wallet") || t.contains("crypto") {
        Some(kit::I_CARD)
    } else {
        None
    }
}

/// The colour of a moment on the timeline.
fn mark_colour(p: Pal, m: Mark) -> Color32 {
    match m {
        Mark::Start | Mark::Read => p.red,
        Mark::Sent => p.dim,
        Mark::Bait => p.amber,
        Mark::Frozen => p.ice,
    }
}

/// How long it's been held, "0:53".
fn clock(secs: i64) -> String {
    let s = secs.max(0);
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

impl App {
    pub(super) fn catch_view(&mut self, ui: &mut Ui, g: &G, d: &StatusData, a: &Alert, t: f32) {
        let p = Pal::of(ui);
        let (frozen, cut) = view::held_now(a, d.state.as_ref());
        // The network, now icy, behind the block on the right.
        let clip = Rect::from_min_max(pos2(g.xl(96.0), g.yt(56.0)), g.area.max);
        art::network(ui, clip, g.p(1130.0, 470.0), g.l(620.0), p.ice, t, p);
        // A darker wash behind the text, so it reads over the lines.
        kit::hgrad(
            ui,
            Rect::from_min_max(
                pos2(g.area.left(), g.area.top()),
                pos2(g.xl(900.0), g.y(780.0)),
            ),
            p.bg.gamma_multiply(0.92),
            Color32::TRANSPARENT,
        );
        if frozen {
            art::ice(ui, g.p(1125.0, 455.0), g.l(225.0), t, p);
        } else {
            kit::glow(ui.painter(), g.p(1125.0, 440.0), g.l(160.0), p.red, 0.5);
        }
        // The bait it opened, above the block, and how long it's been held.
        if let Some(b) = a.baits.first() {
            let f = kit::semibold(g.l(15.0));
            let w = ui
                .painter()
                .layout_no_wrap(b.name.clone(), f, p.text)
                .size()
                .x
                + g.l(92.0);
            home::chip(
                ui,
                g,
                g.x(1112.0) - w / 2.0,
                g.y(256.0),
                home::bait_icon("", &b.name),
                &b.name,
                p.ice,
                true,
            );
        }
        if frozen {
            let since = d
                .state
                .as_ref()
                .and_then(|s| s.frozen.iter().find(|f| f.alert_id == a.id))
                .and_then(|f| f.since)
                .or(a.time);
            let held = since.map_or(0, |s| (Local::now() - s).num_seconds());
            let r = g.r(1001.0, 565.0, 1221.0, 612.0);
            ui.painter().rect(
                r,
                g.cr(14.0),
                p.card.gamma_multiply(0.92),
                Stroke::new(1.0, p.border),
                StrokeKind::Inside,
            );
            art::snowflake(
                ui,
                pos2(r.left() + g.l(26.0), r.center().y),
                g.l(9.0),
                p.ice,
            );
            let x = kit::text(
                ui,
                pos2(r.left() + g.l(50.0), r.center().y),
                Align2::LEFT_CENTER,
                "Held in ice for ",
                kit::font(g.l(16.0)),
                p.dim,
            )
            .right();
            kit::text(
                ui,
                pos2(x + g.l(6.0), r.center().y),
                Align2::LEFT_CENTER,
                &clock(held),
                kit::semibold(g.l(17.0)),
                p.text,
            );
        }

        // The headline and what happened.
        let ct = view::catch_text(a, frozen, cut);
        if frozen {
            // "Frozen." in frost: white at the top, ice blue at the bottom,
            // painted in thin slices (egui text has one colour).
            let top = if p.dark { Color32::WHITE } else { p.text };
            let gal =
                ui.painter()
                    .layout_no_wrap(ct.headline.to_string(), kit::bold(g.l(118.0)), top);
            let r = Align2::LEFT_CENTER.anchor_size(g.p(148.0, 142.0), gal.size());
            const N: usize = 24;
            for i in 0..N {
                let y0 = r.top() + r.height() * i as f32 / N as f32;
                let y1 = r.top() + r.height() * (i + 1) as f32 / N as f32;
                let slice = Rect::from_min_max(pos2(r.left() - 4.0, y0), pos2(r.right() + 4.0, y1));
                let c = top.lerp_to_gamma(
                    p.ice,
                    (((i as f32 + 0.5) / N as f32 - 0.2) / 0.6).clamp(0.0, 1.0),
                );
                ui.painter()
                    .with_clip_rect(slice.intersect(ui.clip_rect()))
                    .galley_with_override_text_color(r.min, gal.clone(), c);
            }
        } else {
            kit::text(
                ui,
                g.p(148.0, 142.0),
                Align2::LEFT_CENTER,
                ct.headline,
                kit::bold(g.l(118.0)),
                p.text,
            );
        }
        let f = kit::font(g.l(22.0));
        let fb = kit::semibold(g.l(22.0));
        let lh = g.l(32.0);
        kit::rich(
            ui,
            g.p(152.0, 214.0),
            &[
                (&ct.exe, fb.clone(), p.text),
                (&ct.opened, f.clone(), p.dim),
                ("\n", f.clone(), p.dim),
                (&ct.how[0], f.clone(), p.dim),
                (&ct.how[1], fb.clone(), p.ice),
                (&ct.how[2], f.clone(), p.dim),
            ],
            g.l(680.0),
            lh,
        );

        // The program.
        let ir = g.r(152.0, 308.0, 210.0, 366.0);
        ui.painter().rect_filled(ir, g.cr(14.0), p.raised);
        art::threat(ui, ir.center(), g.l(15.0));
        kit::text(
            ui,
            g.p(229.0, 322.0),
            Align2::LEFT_CENTER,
            &ct.exe,
            kit::semibold(g.l(23.0)),
            p.text,
        );
        let line = a
            .process
            .as_ref()
            .map(view::program_line)
            .unwrap_or_default();
        kit::text(
            ui,
            g.p(229.0, 349.0),
            Align2::LEFT_CENTER,
            &line,
            kit::font(g.l(16.0)),
            p.dim,
        );

        // What ABA found (the autopsy's answer), in an amber box.
        let mut y = 388.0;
        if let Some(ap) = a.autopsy.as_ref().filter(|x| !x.headline.is_empty()) {
            let w = g.l(560.0);
            let body = ap.summary.join(" ");
            let runs = [
                (ap.headline.as_str(), kit::semibold(g.l(18.0)), p.text),
                (" ", kit::font(g.l(18.0)), p.text),
                (body.as_str(), kit::font(g.l(18.0)), p.text),
            ];
            // Measure first, then draw the box and the text on it.
            let job_h = {
                let mut job = egui::text::LayoutJob::default();
                for (s, f, c) in &runs {
                    job.append(
                        s,
                        0.0,
                        egui::TextFormat {
                            font_id: f.clone(),
                            color: *c,
                            line_height: Some(g.l(26.0)),
                            ..Default::default()
                        },
                    );
                }
                job.wrap.max_width = w;
                ui.painter().layout_job(job).size().y
            };
            let r = Rect::from_min_size(g.p(152.0, y), vec2(g.l(628.0), job_h + g.l(36.0)));
            ui.painter().rect(
                r,
                g.cr(22.0),
                if p.dark {
                    Color32::from_rgb(0x26, 0x21, 0x12)
                } else {
                    Color32::from_rgb(0xff, 0xf4, 0xd6)
                },
                Stroke::new(1.5, p.amber_fill.gamma_multiply(0.7)),
                StrokeKind::Inside,
            );
            let qc = pos2(r.left() + g.l(33.0), r.top() + g.l(31.0));
            ui.painter()
                .circle_stroke(qc, g.l(11.0), Stroke::new(1.8, p.amber));
            kit::text(
                ui,
                qc,
                Align2::CENTER_CENTER,
                "?",
                kit::semibold(g.l(15.0)),
                p.amber,
            );
            kit::rich(
                ui,
                pos2(r.left() + g.l(61.0), r.top() + g.l(17.0)),
                &runs,
                w,
                g.l(26.0),
            );
            y += (r.height() / g.s) + 26.0;
        }

        // The answers.
        // trust::rule may fingerprint the file: once per alert, not per frame.
        let mine = match &self.mine {
            Some((id, m)) if *id == a.id => *m,
            _ => {
                let m = aba::trust::rule(a).1.is_empty();
                self.mine = Some((a.id.clone(), m));
                m
            }
        };
        let answers = view::answers(a, mine);
        let mut x = 152.0;
        for (i, ans) in answers.iter().enumerate() {
            let kind = if ans.primary {
                Kind::Danger
            } else {
                Kind::Plain
            };
            let (sub, ico) = if ans.primary {
                ("Recommended", kit::I_CROSS)
            } else {
                ("", "")
            };
            let width = |t: &str, f| {
                ui.painter()
                    .layout_no_wrap(t.to_string(), f, p.text)
                    .size()
                    .x
                    / g.s
            };
            let lw =
                width(ans.label, kit::semibold(g.l(20.0))).max(width(sub, kit::font(g.l(13.0))));
            let w = lw + if ans.primary { 100.0 } else { 48.0 };
            let r = Rect::from_min_size(g.p(x, y), vec2(g.l(w), g.l(76.0)));
            let resp = kit::button(
                ui,
                g,
                r,
                &format!("answer-{i}"),
                ico,
                ans.label,
                sub,
                kind,
                20.0,
            )
            .on_hover_text(&ans.hint);
            if resp.clicked() {
                let args: Vec<&str> = ans.args.iter().map(String::as_str).collect();
                self.run(&args, true);
            }
            x += w + 14.0;
        }
        if !answers.is_empty() {
            y += 99.0;
        }
        let hint = view::answers_hint(&answers);
        if !hint.is_empty() {
            kit::text(
                ui,
                g.p(152.0, y),
                Align2::LEFT_CENTER,
                hint,
                kit::font(g.l(14.5)),
                p.dim,
            );
            y += 42.0;
        }
        if kit::link(
            ui,
            g,
            g.p(152.0, y),
            Align2::LEFT_CENTER,
            "full-report",
            "See the full report",
            18.0,
        )
        .clicked()
        {
            self.open_report(a, Screen::Home);
        }

        // The seconds that mattered.
        let tl = view::timeline(a, false);
        timeline_bar(ui, g, &tl, cut);
    }

    pub(super) fn report_view(&mut self, ui: &mut Ui, g: &G, d: &StatusData, a: &Alert, t: f32) {
        let p = Pal::of(ui);
        let (frozen, cut) = view::held_now(a, d.state.as_ref());
        let area = Rect::from_min_max(pos2(g.xl(100.0), g.area.top()), g.area.max);
        let mut back = false;
        let mut kill = false;
        let mut look = false;
        let mut save = false;
        ui.scope_builder(UiBuilder::new().max_rect(area), |ui| {
            ScrollArea::vertical()
                .auto_shrink([false, false])
                .show(ui, |ui| {
                    // The report is taller than the window: lay it out on a
                    // canvas as wide as the window and 1260 tall.
                    let top = ui.max_rect().top();
                    let (rect, _) = ui.allocate_exact_size(
                        vec2(area.width(), g.l(1204.0)),
                        egui::Sense::hover(),
                    );
                    let _ = rect;
                    let rg = G {
                        area: Rect::from_min_max(
                            pos2(g.area.left(), top),
                            pos2(g.area.right(), top + g.l(10_000.0)),
                        ),
                        s: g.s,
                    };
                    // Only the left anchor and top anchor are used below; the
                    // right column ends at the window's right edge.
                    let rx = |x: f32| g.x(x);
                    let ry = |y: f32| rg.yt(y);
                    let rr = |x0: f32, y0: f32, x1: f32, y1: f32| {
                        Rect::from_min_max(pos2(rx(x0), ry(y0)), pos2(rx(x1), ry(y1)))
                    };
                    // The block, small, top right, over the network.
                    let clip = Rect::from_min_max(
                        pos2(rx(700.0), ui.clip_rect().top()),
                        pos2(g.area.right(), ry(376.0)),
                    );
                    art::network(ui, clip, pos2(rx(1330.0), ry(210.0)), g.l(520.0), p.ice, t, p);
                    kit::vgrad(
                        ui,
                        Rect::from_min_max(pos2(rx(150.0), ry(250.0)), pos2(rx(1600.0), ry(380.0))),
                        Color32::TRANSPARENT,
                        p.bg,
                    );
                    if frozen {
                        art::ice(ui, pos2(rx(1360.0), ry(210.0)), g.l(185.0), t, p);
                    }
                    let fb = kit::font(g.l(17.0));
                    let from = if self.report_from == Screen::History {
                        "Back to history"
                    } else if app_waiting(a) {
                        "Back to the catch"
                    } else {
                        "Back"
                    };
                    let lw = ui
                        .painter()
                        .layout_no_wrap(from.into(), fb.clone(), p.text)
                        .size()
                        .x;
                    let br = Rect::from_min_size(
                        pos2(rx(148.0), ry(80.0)),
                        vec2(lw + g.l(34.0), g.l(32.0)),
                    );
                    back = kit::hit(ui, br, Id::unique("report-back"), from, g.cr(8.0)).clicked();
                    kit::glyph(
                        ui,
                        pos2(br.left() + g.l(10.0), br.center().y),
                        kit::I_BACK,
                        g.l(12.0),
                        p.text,
                    );
                    kit::text(
                        ui,
                        pos2(br.left() + g.l(26.0), br.center().y),
                        Align2::LEFT_CENTER,
                        from,
                        fb,
                        p.text,
                    );
                    kit::text(
                        ui,
                        pos2(rx(150.0), ry(165.0)),
                        Align2::LEFT_CENTER,
                        &format!("What {} did", a.exe_name()),
                        kit::semibold(g.l(62.0)),
                        p.text,
                    );
                    let todo = view::todo(a, frozen && app_waiting(a));
                    let (summary, tone) = match &a.autopsy {
                        Some(ap) if !ap.headline.is_empty() => {
                            (ap.headline.clone(), aba::autopsy::tone(Some(ap)))
                        }
                        _ => (a.summary.clone(), ""),
                    };
                    let sc = match tone {
                        "bad" => p.red,
                        "good" => p.green,
                        "warn" => p.amber,
                        _ => p.text,
                    };
                    kit::text(
                        ui,
                        pos2(rx(152.0), ry(237.0)),
                        Align2::LEFT_CENTER,
                        &summary,
                        kit::font(g.l(22.0)),
                        sc,
                    );
                    kit::text(
                        ui,
                        pos2(rx(152.0), ry(270.0)),
                        Align2::LEFT_CENTER,
                        &view::count_line(todo.len()),
                        kit::font(g.l(22.0)),
                        p.dim,
                    );
                    // Its buttons.
                    let has_report = a.autopsy.is_some();
                    let mut bx = 152.0;
                    for (i, (ico, label, kind, w)) in [
                        (kit::I_SAVE, "Save a shareable file", Kind::Plain, 222.0),
                        (kit::I_CODE, "Copy raw", Kind::Ghost, 114.0),
                        (kit::I_REFRESH, "Look again", Kind::Ghost, 124.0),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        let h = if i == 0 { 46.0 } else { 38.0 };
                        let r = Rect::from_min_size(
                            pos2(rx(bx), ry(330.0 - h / 2.0)),
                            vec2(g.l(w), g.l(h)),
                        );
                        bx += w + 12.0;
                        if i != 1 && !has_report {
                            continue;
                        }
                        let size = if i == 0 { 16.0 } else { 14.5 };
                        let resp =
                            kit::button(ui, g, r, &format!("rep-{i}"), ico, label, "", kind, size);
                        if resp.clicked() {
                            match i {
                                0 => save = true,
                                1 => {
                                    let raw = serde_json::to_string_pretty(a).unwrap_or_default();
                                    ui.ctx().copy_text(raw);
                                }
                                _ => look = true,
                            }
                        }
                    }

                    // The seconds that mattered.
                    let tl = view::timeline(a, true);
                    let card = rr(152.0, 376.0, 1568.0, 637.0);
                    report_timeline(ui, g, card, &tl, a, cut);

                    // Do these now.
                    let mid = 925.0;
                    let rows_h: f32 = todo
                        .iter()
                        .map(|t| if t.sub.len() > 70 { 106.0 } else { 84.0 })
                        .sum::<f32>()
                        + 12.0 * todo.len().saturating_sub(1) as f32;
                    let ch = (62.0 + rows_h + 24.0).max(300.0);
                    let c1 = rr(152.0, 661.0, mid, 661.0 + ch);
                    kit::card(ui, c1, g.cr(28.0), p);
                    kit::text(
                        ui,
                        pos2(c1.left() + g.l(26.0), c1.top() + g.l(35.0)),
                        Align2::LEFT_CENTER,
                        "Do these now",
                        kit::font(g.l(17.0)),
                        p.dim,
                    );
                    let mut y = c1.top() + g.l(62.0);
                    if todo.is_empty() {
                        kit::text(
                            ui,
                            pos2(c1.left() + g.l(26.0), y + g.l(20.0)),
                            Align2::LEFT_CENTER,
                            "Nothing: it was answered, and nothing of yours was at risk.",
                            kit::font(g.l(16.0)),
                            p.text,
                        );
                    }
                    for (i, step) in todo.iter().enumerate() {
                        let h = g.l(if step.sub.len() > 70 { 106.0 } else { 84.0 });
                        let row = Rect::from_min_size(
                            pos2(c1.left() + g.l(26.0), y),
                            vec2(c1.width() - g.l(52.0), h),
                        );
                        ui.painter().rect_filled(row, g.cr(18.0), p.raised);
                        let nc = pos2(row.left() + g.l(40.0), row.center().y);
                        ui.painter().circle_filled(nc, g.l(24.0), p.card);
                        ui.painter().circle_stroke(
                            nc,
                            g.l(24.0),
                            Stroke::new(2.0, if i == 0 { p.red } else { p.border }),
                        );
                        kit::text(
                            ui,
                            nc,
                            Align2::CENTER_CENTER,
                            &(i + 1).to_string(),
                            kit::semibold(g.l(18.0)),
                            p.text,
                        );
                        let tx = row.left() + g.l(82.0);
                        let ico = step_icon(&step.title);
                        let tw = row.right()
                            - tx
                            - g.l(if step.kill {
                                140.0
                            } else if ico.is_some() {
                                84.0
                            } else {
                                20.0
                            });
                        if let (Some(ico), false) = (ico, step.kill) {
                            let ir = Rect::from_center_size(
                                pos2(row.right() - g.l(44.0), row.center().y),
                                vec2(g.l(48.0), g.l(48.0)),
                            );
                            kit::tile(ui, ir, ico, p.card, p.text);
                        }
                        let th = kit::wrapped(
                            ui,
                            pos2(tx, row.top() + g.l(16.0)),
                            &step.title,
                            kit::semibold(g.l(19.0)),
                            p.text,
                            tw,
                        );
                        kit::wrapped(
                            ui,
                            pos2(tx, row.top() + g.l(20.0) + th),
                            &step.sub,
                            kit::font(g.l(15.0)),
                            p.dim,
                            tw,
                        );
                        if step.kill {
                            let kr = Rect::from_min_size(
                                pos2(row.right() - g.l(126.0), row.center().y - g.l(24.0)),
                                vec2(g.l(108.0), g.l(48.0)),
                            );
                            kill |= kit::button(
                                ui,
                                g,
                                kr,
                                "rep-kill",
                                kit::I_CROSS,
                                "Kill it",
                                "",
                                Kind::Danger,
                                16.0,
                            )
                            .clicked();
                        }
                        y += h + g.l(12.0);
                    }

                    // Where it was sending.
                    let dests = view::sending(a);
                    let c2 = Rect::from_min_max(
                        pos2(rx(950.0), c1.top()),
                        pos2(rx(1568.0), c1.top() + c1.height().max(g.l(300.0))),
                    );
                    kit::card(ui, c2, g.cr(28.0), p);
                    kit::text(
                        ui,
                        pos2(c2.left() + g.l(26.0), c2.top() + g.l(35.0)),
                        Align2::LEFT_CENTER,
                        "Where it was sending",
                        kit::font(g.l(17.0)),
                        p.dim,
                    );
                    let mut y = c2.top() + g.l(62.0);
                    if dests.is_empty() {
                        kit::wrapped(
                            ui,
                            pos2(c2.left() + g.l(26.0), y),
                            "Nowhere ABA could see: no webhook, bot or address in its file or memory.",
                            kit::font(g.l(16.0)),
                            p.text,
                            c2.width() - g.l(52.0),
                        );
                    }
                    for (i, dst) in dests.iter().take(2).enumerate() {
                        kit::text(
                            ui,
                            pos2(c2.right() - g.l(26.0), c2.top() + g.l(35.0)),
                            Align2::RIGHT_CENTER,
                            &dst.found,
                            kit::font(g.l(15.0)),
                            p.dim,
                        );
                        let ir = Rect::from_min_size(
                            pos2(c2.left() + g.l(26.0), y),
                            vec2(g.l(58.0), g.l(58.0)),
                        );
                        ui.painter().rect_filled(ir, g.cr(14.0), p.raised);
                        kit::glyph(ui, ir.center(), kit::I_GLOBE, g.l(26.0), p.red);
                        kit::text(
                            ui,
                            pos2(ir.right() + g.l(20.0), ir.top() + g.l(17.0)),
                            Align2::LEFT_CENTER,
                            &dst.title,
                            kit::semibold(g.l(21.0)),
                            p.text,
                        );
                        kit::text(
                            ui,
                            pos2(ir.right() + g.l(20.0), ir.top() + g.l(44.0)),
                            Align2::LEFT_CENTER,
                            &dst.sub,
                            kit::font(g.l(16.0)),
                            p.dim,
                        );
                        y += g.l(80.0);
                        let cw = c2.width() - g.l(52.0);
                        let gal = ui.painter().layout(
                            dst.value.clone(),
                            kit::mono(g.l(15.0)),
                            p.red,
                            cw - g.l(36.0),
                        );
                        let box_h = gal.size().y + g.l(36.0);
                        let vr = Rect::from_min_size(pos2(c2.left() + g.l(26.0), y), vec2(cw, box_h));
                        ui.painter().rect_filled(
                            vr,
                            g.cr(16.0),
                            if p.dark {
                                Color32::from_rgb(0x0b, 0x0f, 0x0d)
                            } else {
                                Color32::from_rgb(0xf4, 0xf6, 0xf5)
                            },
                        );
                        ui.painter()
                            .galley(vr.min + vec2(g.l(18.0), g.l(18.0)), gal, p.red);
                        y += box_h + g.l(16.0);
                        let cr = Rect::from_min_size(
                            pos2(c2.left() + g.l(26.0), y),
                            vec2(g.l(100.0), g.l(44.0)),
                        );
                        if kit::button(
                            ui,
                            g,
                            cr,
                            &format!("copy-{i}"),
                            kit::I_COPY,
                            "Copy",
                            "",
                            Kind::Plain,
                            16.0,
                        )
                        .clicked()
                        {
                            ui.ctx().copy_text(dst.value.clone());
                        }
                        y += g.l(64.0);
                    }
                });
        });
        if back {
            self.report = None;
            self.screen = self.report_from;
        }
        let id = a.id.clone();
        if kill {
            self.run(&["kill", &id], true);
        }
        if look {
            self.run(&["autopsy", &id, "--now"], true);
        }
        if save {
            self.run(&["export-ioc", &id], true);
        }
    }
}

fn app_waiting(a: &Alert) -> bool {
    aba::app::is_waiting(a)
}

/// timeline_bar: the catch screen's bottom bar: the moments it ran free
/// (red) up to the freeze, and the part held in ice.
fn timeline_bar(ui: &Ui, g: &G, tl: &[Moment], cut: bool) {
    let p = Pal::of(ui);
    let r = g.r(152.0, 783.0, 1568.0, 970.0);
    let split = g.x(1116.0);
    let frozen_at = tl.iter().position(|m| m.mark == Mark::Frozen);
    let rad = g.cr(28.0);
    ui.painter().rect(
        r,
        rad,
        p.card,
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
    // A red tint over the time it ran free: from the first event, fading
    // in, up to the freeze.
    // A short fade, then flat: a long faint ramp shows as bands once the
    // picture is compressed.
    let tint = p.red_fill.gamma_multiply(if p.dark { 0.13 } else { 0.07 });
    let (x0, ramp) = (g.x(245.0) - g.l(30.0), g.l(150.0));
    kit::hgrad(
        ui,
        Rect::from_min_max(pos2(x0, r.top() + 1.0), pos2(x0 + ramp, r.bottom() - 1.0)),
        Color32::TRANSPARENT,
        tint,
    );
    ui.painter().rect_filled(
        Rect::from_min_max(
            pos2(x0 + ramp, r.top() + 1.0),
            pos2(split, r.bottom() - 1.0),
        ),
        0.0,
        tint,
    );
    if frozen_at.is_some() {
        let right = Rect::from_min_max(pos2(split, r.min.y), r.max);
        ui.painter().rect_filled(
            right,
            egui::CornerRadius {
                nw: 0,
                sw: 0,
                ne: rad.ne,
                se: rad.se,
            },
            if p.dark {
                Color32::from_rgb(0x24, 0x31, 0x3a)
            } else {
                Color32::from_rgb(0xe3, 0xee, 0xf6)
            },
        );
        // Frost: lighter at the top, and a glint along its left edge.
        kit::vgrad(
            ui,
            Rect::from_min_max(
                pos2(split, r.top() + 1.0),
                pos2(r.right() - rad.ne as f32, r.bottom() - 1.0),
            ),
            Color32::WHITE.gamma_multiply(if p.dark { 0.07 } else { 0.25 }),
            Color32::TRANSPARENT,
        );
        kit::hgrad(
            ui,
            Rect::from_min_max(
                pos2(split, r.top() + 1.0),
                pos2(split + g.l(46.0), r.bottom() - 1.0),
            ),
            p.ice.gamma_multiply(0.16),
            Color32::TRANSPARENT,
        );
        ui.painter().line_segment(
            [pos2(split, r.top()), pos2(split, r.bottom())],
            Stroke::new(2.0, p.ice.gamma_multiply(0.7)),
        );
        kit::text(
            ui,
            pos2(r.right() - g.l(20.0), g.y(807.0)),
            Align2::RIGHT_CENTER,
            if cut {
                "Held in ice. Internet cut."
            } else {
                "Held in ice."
            },
            kit::font(g.l(15.0)),
            p.text,
        );
    }
    if let Some(s) = view::ran_free(tl) {
        kit::text(
            ui,
            pos2(split - g.l(20.0), g.y(807.0)),
            Align2::RIGHT_CENTER,
            &format!("Ran free for {s} s"),
            kit::font(g.l(15.0)),
            p.red,
        );
    }
    let ly = g.y(870.0);
    // The line: red while it ran free, ice after.
    ui.painter().line_segment(
        [pos2(r.left(), ly), pos2(split, ly)],
        Stroke::new(2.5, p.red_fill.gamma_multiply(0.85)),
    );
    if frozen_at.is_some() {
        ui.painter().line_segment(
            [pos2(split, ly), pos2(r.right(), ly)],
            Stroke::new(1.5, p.ice.gamma_multiply(0.35)),
        );
    }
    // Evenly spaced from the left, the last a step before the freeze.
    let free: Vec<&Moment> = tl.iter().filter(|m| m.mark != Mark::Frozen).collect();
    let step = (split - g.x(245.0)) / free.len().max(1) as f32;
    for (i, m) in free.iter().enumerate() {
        let x = g.x(245.0) + step * i as f32;
        moment(ui, g, pos2(x, ly), m, p, false, step - g.l(40.0));
    }
    if let Some(i) = frozen_at {
        moment(ui, g, pos2(split, ly), &tl[i], p, true, g.l(400.0));
    }
}

/// moment: one mark on the catch screen's bar, its time above and what
/// happened below.
fn moment(ui: &Ui, g: &G, at: Pos2, m: &Moment, p: Pal, frozen: bool, w: f32) {
    let c = mark_colour(p, m.mark);
    if frozen {
        let d = g.l(11.0);
        let pts = vec![
            at + vec2(0.0, -d),
            at + vec2(d, 0.0),
            at + vec2(0.0, d),
            at + vec2(-d, 0.0),
        ];
        kit::glow(ui.painter(), at, g.l(26.0), p.ice, 0.6);
        ui.painter().add(egui::Shape::convex_polygon(
            pts,
            Color32::WHITE,
            Stroke::new(2.0, p.ice),
        ));
    } else {
        kit::glow(ui.painter(), at, g.l(22.0), c, 0.5);
        ui.painter().circle_filled(at, g.l(10.0), c);
        ui.painter().circle_stroke(
            at,
            g.l(10.0),
            Stroke::new(2.0, Color32::WHITE.gamma_multiply(0.5)),
        );
    }
    let tx = if frozen {
        at.x + g.l(15.0)
    } else {
        at.x - g.l(9.0)
    };
    kit::text(
        ui,
        pos2(tx, at.y - g.l(30.0)),
        Align2::LEFT_CENTER,
        &view::offset(m.offset),
        kit::semibold(g.l(21.0)),
        c,
    );
    kit::wrapped(
        ui,
        pos2(tx, at.y + g.l(22.0)),
        &m.title,
        kit::font(g.l(17.0)),
        p.text,
        w.min(g.l(230.0)),
    );
}

/// report_timeline: the report's card of the seconds that mattered, a
/// column per moment, the freeze in its own icy end.
fn report_timeline(ui: &Ui, g: &G, card: Rect, tl: &[Moment], a: &Alert, cut: bool) {
    let p = Pal::of(ui);
    kit::card(ui, card, g.cr(28.0), p);
    kit::text(
        ui,
        pos2(card.left() + g.l(26.0), card.top() + g.l(34.0)),
        Align2::LEFT_CENTER,
        &view::span_title(tl),
        kit::font(g.l(17.0)),
        p.dim,
    );
    if let Some(t) = tl.last().and_then(|m| m.at).or(a.time) {
        let today = t.date_naive() == Local::now().date_naive();
        let day = if today {
            "Today".to_string()
        } else {
            t.format("%-d %b").to_string()
        };
        kit::text(
            ui,
            pos2(card.right() - g.l(26.0), card.top() + g.l(34.0)),
            Align2::RIGHT_CENTER,
            &format!("{day}, {}", t.format("%H:%M:%S")),
            kit::font(g.l(15.0)),
            p.dim,
        );
    }
    let ice_w = g.l(338.0);
    let frozen = tl.iter().find(|m| m.mark == Mark::Frozen);
    let split = if frozen.is_some() {
        card.right() - ice_w
    } else {
        card.right()
    };
    let ly = card.top() + g.l(104.0);
    if frozen.is_some() {
        let ir = Rect::from_min_max(pos2(split, card.top() + g.l(60.0)), card.max);
        ui.painter().rect_filled(
            ir,
            egui::CornerRadius {
                nw: 0,
                ne: 0,
                sw: 0,
                se: g.cr(28.0).se,
            },
            if p.dark {
                Color32::from_rgb(0x24, 0x31, 0x3a)
            } else {
                Color32::from_rgb(0xe3, 0xee, 0xf6)
            },
        );
        ui.painter().line_segment(
            [pos2(split, ir.top()), pos2(split, ir.bottom())],
            Stroke::new(2.0, p.ice.gamma_multiply(0.7)),
        );
        art::snowflake(
            ui,
            pos2(card.right() - g.l(74.0), card.top() + g.l(130.0)),
            g.l(34.0),
            p.ice.gamma_multiply(0.35),
        );
    }
    ui.painter().line_segment(
        [pos2(card.left(), ly), pos2(split, ly)],
        Stroke::new(2.5, p.red_fill.gamma_multiply(0.85)),
    );
    let free: Vec<&Moment> = tl.iter().filter(|m| m.mark != Mark::Frozen).collect();
    let col_w = (split - card.left() - g.l(28.0)) / free.len().max(1) as f32;
    let col = |ui: &Ui, x: f32, m: &Moment| {
        // In the full report a send stands out (amber, like its arrow).
        let c = match m.mark {
            Mark::Sent => p.amber,
            k => mark_colour(p, k),
        };
        let tr = Rect::from_min_size(pos2(x, ly - g.l(28.0)), vec2(g.l(56.0), g.l(56.0)));
        ui.painter().rect_filled(tr, g.cr(14.0), p.raised);
        ui.painter().rect_stroke(
            tr,
            g.cr(14.0),
            Stroke::new(1.0, p.border),
            StrokeKind::Inside,
        );
        match m.mark {
            Mark::Frozen => art::snowflake(ui, tr.center(), g.l(14.0), p.ice),
            Mark::Bait => art::hook(ui, tr.center(), g.l(13.0), p.amber),
            Mark::Sent => kit::glyph(ui, tr.center(), kit::I_UP, g.l(24.0), p.amber),
            Mark::Read => {
                kit::glow(ui.painter(), tr.center(), g.l(16.0), p.red_fill, 0.6);
                ui.painter()
                    .circle_filled(tr.center(), g.l(11.0), p.red_fill);
            }
            Mark::Start => art::threat(ui, tr.center(), g.l(13.0)),
        }
        let head = if m.mark == Mark::Start {
            m.at.map(|t| {
                let cs = t.timestamp_subsec_millis() / 100;
                format!("{}.{cs}", t.format("%H:%M:%S"))
            })
            .unwrap_or_default()
        } else {
            view::offset(m.offset)
        };
        let hc = if m.mark == Mark::Start { p.text } else { c };
        kit::text(
            ui,
            pos2(x, ly + g.l(63.0)),
            Align2::LEFT_CENTER,
            &head,
            kit::semibold(g.l(20.0)),
            hc,
        );
        let w = col_w - g.l(30.0);
        let h = kit::wrapped(
            ui,
            pos2(x, ly + g.l(80.0)),
            &m.title,
            kit::semibold(g.l(18.0)),
            p.text,
            w.max(g.l(200.0)),
        );
        let sub = if m.mark == Mark::Frozen && !cut {
            String::new()
        } else {
            m.sub.clone()
        };
        kit::wrapped(
            ui,
            pos2(x, ly + g.l(82.0) + h),
            &sub,
            kit::font(g.l(15.0)),
            p.dim,
            w.max(g.l(200.0)),
        );
    };
    for (i, m) in free.iter().enumerate() {
        col(ui, card.left() + g.l(28.0) + col_w * i as f32, m);
    }
    if let Some(m) = frozen {
        col(ui, split + g.l(28.0), m);
    }
}
