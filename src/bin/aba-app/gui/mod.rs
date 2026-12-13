//! The window: a sidebar (Home, History, Baits, Trusted, Settings, and the
//! version with a status dot), a top bar ("ABA · Protected"), and the screen.
//! Home is the status, or, while a catch waits for an answer, the catch
//! itself ("Frozen.") and its full report.
//!
//! Dark or light follows Windows. Text is Segoe UI and the icons are Segoe
//! Fluent Icons, from the system's own fonts folder; every picture is drawn
//! here (see `art`).

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aba::alerts::Alert;
use aba::app::{self, Badge};
use aba::ui::StatusData;
use chrono::Local;
use eframe::egui::{self, Align2, Color32, Frame, Key, Pos2, Rect, Stroke, Ui, pos2, vec2};

use crate::{CHECK_AS_ADMIN, Shared};

mod art;
mod catch;
mod home;
mod kit;
mod pages;

use kit::{G, Pal};

/// The screens the sidebar opens.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Screen {
    Home,
    History,
    Baits,
    Trusted,
    Settings,
}

const NAV: [(Screen, &str, &str); 5] = [
    (Screen::Home, kit::I_HOME, "Home"),
    (Screen::History, kit::I_HISTORY, "History"),
    (Screen::Baits, "", "Baits"),
    (Screen::Trusted, kit::I_SHIELD, "Trusted"),
    (Screen::Settings, kit::I_SETTINGS, "Settings"),
];

/// A line at the bottom after an action, and the administrator retry it
/// may offer.
struct Msg {
    text: String,
    ok: bool,
    admin: Option<&'static [&'static str]>,
}

pub struct App {
    shared: Arc<Shared>,
    screen: Screen,
    /// The alert whose full report is open, and where its back link goes.
    report: Option<String>,
    report_from: Screen,
    msg: Option<Msg>,
    frames: u32,
    /// For which alert `trust::rule` found a safe permanent rule.
    mine: Option<(String, bool)>,
    /// The trusted rule (index in the file) whose Remove waits for a yes.
    untrust: Option<usize>,
    /// The app starts at sign-in (None: unknown).
    autostart: Option<bool>,
}

impl App {
    pub fn new(ctx: &egui::Context, shared: Arc<Shared>, autostart: Option<bool>) -> App {
        kit::install_fonts(ctx);
        kit::style(ctx);
        App {
            shared,
            screen: Screen::Home,
            report: None,
            report_from: Screen::Home,
            msg: None,
            frames: 0,
            mine: None,
            untrust: None,
            autostart,
        }
    }

    /// show opens a screen by name (`--snapshot --screen=…`): home, frozen,
    /// report, history, baits, trusted or settings.
    pub fn show(&mut self, name: &str) {
        let d = self.shared.data.lock().unwrap().clone();
        self.screen = match name {
            "history" => Screen::History,
            "baits" => Screen::Baits,
            "trusted" => Screen::Trusted,
            "settings" => Screen::Settings,
            _ => Screen::Home,
        };
        if name == "report" {
            self.report = app::waiting(&d)
                .1
                .or_else(|| d.alerts.iter().find(|a| a.autopsy.is_some()))
                .map(|a| a.id.clone());
        }
    }

    fn act(&mut self, r: Result<String, String>, admin: Option<&'static [&'static str]>) {
        self.msg = Some(match r {
            Ok(text) => Msg {
                text,
                ok: true,
                admin: None,
            },
            Err(text) => Msg {
                text,
                ok: false,
                admin,
            },
        });
    }

    /// run: `aba <args>`, elevated or not, the answer in the message line.
    fn run(&mut self, args: &[&str], elevated: bool) {
        let r = self.shared.run_aba(args, elevated);
        self.act(r, None);
    }

    fn check_now(&mut self) {
        let r = self.shared.check_now(false);
        self.act(r, Some(CHECK_AS_ADMIN));
    }

    fn restart_admin(&mut self) {
        let r = crate::restart_elevated(&self.shared);
        self.act(r, None);
    }

    fn open_report(&mut self, a: &Alert, from: Screen) {
        self.report = Some(a.id.clone());
        self.report_from = from;
        self.screen = Screen::Home;
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    /// draw is one frame of the whole window.
    pub fn draw(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        // Closing the window keeps ABA's icon in the tray; Quit is in its menu.
        if ctx.input(|i| i.viewport().close_requested()) {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
            self.shared.hidden.store(true, Ordering::SeqCst);
        }
        // `--tray`: eframe shows the window after its first frame; hide it again.
        if self.frames < 3 && self.shared.hidden.load(Ordering::SeqCst) {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        self.frames += 1;
        if ctx.input(|i| i.key_pressed(Key::Escape)) {
            self.report = None;
        }
        let d = self.shared.data.lock().unwrap().clone();
        let now = Local::now();
        let (b, why) = app::badge(&d, now);
        let frozen = d.state.as_ref().is_some_and(|s| !s.frozen.is_empty());
        if !self.shared.hidden.load(Ordering::SeqCst) {
            // Redraw with each 2 s refresh; only a frozen program's ice
            // (and its clock) moves, and only while the window is open.
            ctx.request_repaint_after(if frozen {
                Duration::from_millis(50)
            } else {
                Duration::from_secs(2)
            });
        }
        egui::CentralPanel::default()
            .frame(Frame::new().fill(Pal::of(ui).bg))
            .show(ui, |ui| {
                let full = ui.max_rect();
                let g = G::new(full);
                let p = Pal::of(ui);
                // A faint wash of colour from the top, like light on the scene
                // (not behind a catch: its own dark wash would cut it in an arc).
                let catch = self.screen == Screen::Home
                    && self.report.is_none()
                    && app::waiting(&d).1.is_some();
                if !catch {
                    kit::vgrad(
                        ui,
                        Rect::from_min_max(full.min, pos2(full.max.x, full.top() + g.l(300.0))),
                        if p.dark {
                            Color32::from_rgb(0x0d, 0x14, 0x11)
                        } else {
                            Color32::from_rgb(0xe6, 0xee, 0xe9)
                        },
                        p.bg,
                    );
                }
                self.content(ui, &g, &d, b, &why, frozen);
                self.sidebar(ui, &g, &d, b, frozen);
                self.top_bar(ui, &g, &d, b, frozen);
                self.message(ui, &g);
            });
    }

    fn content(&mut self, ui: &mut Ui, g: &G, d: &StatusData, b: Badge, why: &str, frozen: bool) {
        let t = ui.ctx().input(|i| i.time) as f32;
        match self.screen {
            Screen::Home => {
                let open = self
                    .report
                    .as_ref()
                    .and_then(|id| d.alerts.iter().find(|a| &a.id == id))
                    .cloned();
                if let Some(a) = open {
                    self.report_view(ui, g, d, &a, t);
                } else if let Some(a) = app::waiting(d).1.cloned() {
                    self.catch_view(ui, g, d, &a, t);
                } else {
                    self.home(ui, g, d, b, why, frozen, t);
                }
            }
            Screen::History => self.history(ui, g, d),
            Screen::Baits => self.baits(ui, g, d),
            Screen::Trusted => self.trusted(ui, g, d),
            Screen::Settings => self.settings(ui, g, d),
        }
    }

    fn sidebar(&mut self, ui: &mut Ui, g: &G, d: &StatusData, b: Badge, frozen: bool) {
        let p = Pal::of(ui);
        let bar = Rect::from_min_max(
            pos2(g.xl(16.0), g.yt(63.0)),
            pos2(g.xl(90.0), g.area.bottom() - g.l(18.0)),
        );
        ui.painter().rect(
            bar,
            g.cr(26.0),
            p.side,
            Stroke::new(1.0, p.border),
            egui::StrokeKind::Inside,
        );
        for (i, (screen, ico, label)) in NAV.iter().enumerate() {
            let cy = g.yt(112.0 + 73.5 * i as f32);
            let r = Rect::from_center_size(pos2(bar.center().x, cy), vec2(g.l(60.0), g.l(64.0)));
            let resp = kit::hit(ui, r, egui::Id::unique(("nav", i)), label, g.cr(16.0));
            let on = self.screen == *screen;
            if on {
                ui.painter().rect_filled(r, g.cr(16.0), p.raised);
            } else if resp.hovered() {
                ui.painter()
                    .rect_filled(r, g.cr(16.0), p.raised.gamma_multiply(0.6));
            }
            let c = if on { p.text } else { p.dim };
            let ic = pos2(r.center().x, cy - g.l(8.0));
            if *screen == Screen::Settings {
                let fill = if on { p.raised } else { p.side };
                art::sliders(ui, ic, g.l(11.0), c, fill);
            } else if ico.is_empty() {
                art::hook(ui, ic, g.l(11.0), c);
            } else {
                kit::glyph(ui, ic, ico, g.l(22.0), c);
            }
            // Something frozen waits at Home: a pulsing blue dot says so.
            if frozen && *screen == Screen::Home {
                let t = ui.ctx().input(|i| i.time) as f32;
                let at = ic + vec2(g.l(13.0), -g.l(10.0));
                let pulse = 0.5 + 0.5 * (t * 3.0).sin();
                kit::glow(ui.painter(), at, g.l(9.0 + 5.0 * pulse), p.ice, 0.6);
                ui.painter().circle_filled(at, g.l(4.5), p.ice);
            }
            kit::text(
                ui,
                pos2(r.center().x, cy + g.l(21.0)),
                Align2::CENTER_CENTER,
                label,
                kit::font(g.l(12.0)),
                c,
            );
            if resp.clicked() {
                self.screen = *screen;
                self.report = None;
            }
        }
        // The status dot and the version, at the bottom.
        let col = badge_colour(p, b, d);
        let dot = pos2(bar.center().x, bar.bottom() - g.l(48.0));
        kit::glow(ui.painter(), dot, g.l(12.0), col, 0.5);
        ui.painter().circle_filled(dot, g.l(5.0), col);
        let ver = d
            .state
            .as_ref()
            .map(|s| s.service_version.clone())
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| format!("v{}", env!("CARGO_PKG_VERSION")));
        kit::text(
            ui,
            pos2(bar.center().x, bar.bottom() - g.l(26.0)),
            Align2::CENTER_CENTER,
            &ver,
            kit::font(g.l(12.0)),
            p.dim,
        );
    }

    fn top_bar(&mut self, ui: &mut Ui, g: &G, d: &StatusData, b: Badge, frozen: bool) {
        let p = Pal::of(ui);
        let y = g.yt(24.0);
        // Our own mark: the shield the tray icon uses, small.
        shield(ui, pos2(g.xl(45.0), y), g.l(11.0), p.green);
        kit::text(
            ui,
            pos2(g.xl(66.0), y),
            Align2::LEFT_CENTER,
            "ABA",
            kit::bold(g.l(16.0)),
            p.text,
        );
        let (word, c) = if d.at.is_none() {
            ("Checking…".to_string(), p.dim)
        } else if frozen {
            ("Something is frozen".to_string(), p.ice)
        } else if b == Badge::Protected {
            ("Protected".to_string(), p.dim)
        } else {
            (b.label().to_string(), badge_colour(p, b, d))
        };
        let wr = kit::text(
            ui,
            pos2(g.xl(118.0), y),
            Align2::LEFT_CENTER,
            &word,
            kit::font(g.l(15.5)),
            c,
        );
        // The frozen program is one click away, from any screen.
        if frozen
            && kit::hit(
                ui,
                wr.expand(g.l(6.0)),
                egui::Id::unique("top-frozen"),
                "Something is frozen: open it",
                g.cr(8.0),
            )
            .clicked()
        {
            self.screen = Screen::Home;
            self.report = None;
        }
        if self.shared.demo {
            kit::text(
                ui,
                pos2(g.area.right() - g.l(32.0), y),
                Align2::RIGHT_CENTER,
                "Demo: made-up data",
                kit::font(g.l(13.0)),
                p.dim,
            );
        }
    }

    /// message: the last action's answer, at the bottom in the middle.
    fn message(&mut self, ui: &mut Ui, g: &G) {
        let Some(m) = &self.msg else { return };
        let p = Pal::of(ui);
        let f = kit::font(g.l(14.0));
        let gal = ui.painter().layout(m.text.clone(), f, p.text, g.l(640.0));
        let extra = if m.admin.is_some() { g.l(190.0) } else { 0.0 };
        let w = gal.size().x + g.l(80.0) + extra;
        let h = gal.size().y + g.l(26.0);
        let r = Rect::from_center_size(
            pos2(
                g.area.center().x + g.l(40.0),
                g.area.bottom() - g.l(36.0) - h / 2.0,
            ),
            vec2(w, h),
        );
        ui.painter().rect(
            r,
            g.cr(14.0),
            p.raised,
            Stroke::new(1.0, if m.ok { p.border } else { p.red }),
            egui::StrokeKind::Inside,
        );
        let ico = if m.ok { kit::I_CHECK } else { kit::I_WARN };
        kit::glyph(
            ui,
            pos2(r.left() + g.l(22.0), r.center().y),
            ico,
            g.l(15.0),
            if m.ok { p.green } else { p.red },
        );
        ui.painter()
            .galley(pos2(r.left() + g.l(42.0), r.top() + g.l(13.0)), gal, p.text);
        let close = Rect::from_center_size(
            pos2(r.right() - g.l(22.0), r.center().y),
            vec2(g.l(28.0), g.l(28.0)),
        );
        let mut clear = kit::hit(
            ui,
            close,
            egui::Id::unique("msg-close"),
            "Dismiss",
            g.cr(8.0),
        )
        .clicked();
        kit::glyph(ui, close.center(), kit::I_CROSS, g.l(11.0), p.dim);
        if let Some(args) = m.admin {
            let br = Rect::from_min_size(
                pos2(close.left() - g.l(186.0), r.center().y - g.l(16.0)),
                vec2(g.l(176.0), g.l(32.0)),
            );
            if kit::button(
                ui,
                g,
                br,
                "msg-admin",
                kit::I_ADMIN,
                "Try as administrator",
                "",
                kit::Kind::Plain,
                13.0,
            )
            .clicked()
            {
                self.run(args, true);
                return;
            }
        }
        clear |= ui.ctx().input(|i| i.key_pressed(Key::Escape));
        if clear {
            self.msg = None;
        }
    }
}

/// The status colour: green when protected, ice while something is frozen,
/// amber or red otherwise.
fn badge_colour(p: Pal, b: Badge, d: &StatusData) -> Color32 {
    if d.state.as_ref().is_some_and(|s| !s.frozen.is_empty()) {
        return p.ice;
    }
    match b {
        Badge::Protected => p.green,
        Badge::Review { critical: true } | Badge::NotRunning => p.red,
        Badge::Review { critical: false } | Badge::Attention => p.amber,
        Badge::NotInstalled => p.dim,
    }
}

/// shield: ABA's own mark, a shield with a tick, centred on c.
pub fn shield(ui: &Ui, c: Pos2, r: f32, col: Color32) {
    let pts = vec![
        c + vec2(0.0, -r),
        c + vec2(r * 0.85, -r * 0.62),
        c + vec2(r * 0.78, r * 0.2),
        c + vec2(0.0, r),
        c + vec2(-r * 0.78, r * 0.2),
        c + vec2(-r * 0.85, -r * 0.62),
    ];
    // Convex enough for a fan.
    ui.painter()
        .add(egui::Shape::convex_polygon(pts, col, Stroke::NONE));
    ui.painter().add(egui::Shape::line(
        vec![
            c + vec2(-r * 0.38, 0.0),
            c + vec2(-r * 0.08, r * 0.3),
            c + vec2(r * 0.42, -r * 0.3),
        ],
        Stroke::new((r * 0.2).max(1.4), Color32::WHITE),
    ));
}
