//! The window: status at the top, the two cards, the alerts, the actions.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aba::alerts::{self, Alert};
use aba::app::{self, Badge};
use aba::ui::StatusData;
use aba::{notify, svcctl};
use chrono::{DateTime, Local};
use eframe::egui::{
    self, Color32, CornerRadius, Frame, Margin, RichText, Sense, TextureHandle, Ui, Vec2,
};

use crate::{CHECK_AS_ADMIN, Shared};

const BG: Color32 = Color32::from_rgb(24, 26, 30);
const CARD_BG: Color32 = Color32::from_rgb(34, 37, 43);
const ROW_HOVER: Color32 = Color32::from_rgb(44, 48, 56);
const ROW_SELECTED: Color32 = Color32::from_rgb(52, 60, 74);
const DIM: Color32 = Color32::from_rgb(150, 156, 166);
const TEXT: Color32 = Color32::from_rgb(226, 229, 234);

fn rgb(c: [u8; 3]) -> Color32 {
    Color32::from_rgb(c[0], c[1], c[2])
}

/// A line under the buttons, and the administrator retry it may offer.
struct Msg {
    text: String,
    ok: bool,
    admin: Option<&'static [&'static str]>,
}

pub struct App {
    shared: Arc<Shared>,
    selected: Option<String>,
    msg: Option<Msg>,
    shields: HashMap<Badge, TextureHandle>,
    frames: u32,
}

impl App {
    pub fn new(cc: &eframe::CreationContext<'_>, shared: Arc<Shared>) -> App {
        let ctx = &cc.egui_ctx;
        let mut v = egui::Visuals::dark();
        v.panel_fill = BG;
        v.window_fill = BG;
        v.override_text_color = Some(TEXT);
        ctx.set_theme(egui::Theme::Dark);
        ctx.set_visuals_of(egui::Theme::Dark, v);
        ctx.global_style_mut(|s| {
            for (ts, size) in [
                (egui::TextStyle::Body, 15.0),
                (egui::TextStyle::Button, 15.0),
                (egui::TextStyle::Heading, 20.0),
                (egui::TextStyle::Small, 12.5),
            ] {
                if let Some(f) = s.text_styles.get_mut(&ts) {
                    f.size = size;
                }
            }
            s.spacing.button_padding = Vec2::new(12.0, 6.0);
            s.spacing.item_spacing = Vec2::new(8.0, 6.0);
        });
        App {
            shared,
            selected: None,
            msg: None,
            shields: HashMap::new(),
            frames: 0,
        }
    }

    fn shield(&mut self, ctx: &egui::Context, b: Badge) -> TextureHandle {
        self.shields
            .entry(b)
            .or_insert_with(|| {
                let px = app::shield_rgba(96, b.rgb(), b == Badge::Protected);
                ctx.load_texture(
                    format!("shield-{b:?}"),
                    egui::ColorImage::from_rgba_unmultiplied([96, 96], &px),
                    egui::TextureOptions::LINEAR,
                )
            })
            .clone()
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
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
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
        if !self.shared.hidden.load(Ordering::SeqCst) {
            // The tray thread refreshes every 2 s; redraw at that pace, never continuously.
            ctx.request_repaint_after(Duration::from_secs(2));
        }

        let d = self.shared.data.lock().unwrap().clone();
        let now = Local::now();
        let (b, why) = app::badge(&d, now);
        let shield = self.shield(&ctx, b);

        egui::Panel::top("header")
            .frame(Frame::new().fill(CARD_BG).inner_margin(Margin::same(18)))
            .show(ui, |ui| header(ui, &d, b, &why, &shield, now));

        egui::Panel::bottom("actions")
            .frame(
                Frame::new()
                    .fill(BG)
                    .inner_margin(Margin::symmetric(18, 12)),
            )
            .show(ui, |ui| self.actions(ui, &d, b));

        let selected = self
            .selected
            .as_ref()
            .and_then(|id| d.alerts.iter().find(|a| &a.id == id));
        if let Some(a) = selected {
            let a = a.clone();
            egui::Panel::right("detail")
                .resizable(true)
                .default_size(380.0)
                .min_size(300.0)
                .frame(Frame::new().fill(CARD_BG).inner_margin(Margin::same(16)))
                .show(ui, |ui| self.detail(ui, &a));
        }

        egui::CentralPanel::default()
            .frame(Frame::new().fill(BG).inner_margin(Margin::same(18)))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| self.body(ui, &d, b));
            });
    }
}

fn header(
    ui: &mut Ui,
    d: &StatusData,
    b: Badge,
    why: &str,
    shield: &TextureHandle,
    now: DateTime<Local>,
) {
    let st = d.state.as_ref();
    ui.horizontal(|ui| {
        ui.image((shield.id(), Vec2::splat(64.0)));
        ui.add_space(8.0);
        ui.vertical(|ui| {
            ui.label(RichText::new("A Better Antivirus").color(DIM));
            ui.label(
                RichText::new(if d.at.is_none() {
                    "Checking…"
                } else {
                    b.label()
                })
                .size(30.0)
                .strong()
                .color(rgb(b.rgb())),
            );
            if d.at.is_none() {
                return;
            }
            ui.label(why);
            let ver = st
                .map(|s| s.service_version.as_str())
                .filter(|v| !v.is_empty())
                .unwrap_or("version unknown");
            let hb = st
                .and_then(|s| s.heartbeat)
                .map_or("never".into(), |t| app::ago(t, now));
            ui.label(
                RichText::new(format!(
                    "Service {}  ·  {ver}  ·  last check {hb}",
                    d.service.as_str()
                ))
                .color(DIM)
                .small(),
            );
        });
    });
}

/// card draws a titled box filling its column.
fn card(ui: &mut Ui, title: &str, add: impl FnOnce(&mut Ui)) {
    Frame::new()
        .fill(CARD_BG)
        .corner_radius(CornerRadius::same(10))
        .inner_margin(Margin::same(14))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.set_min_height(170.0);
            ui.label(RichText::new(title).heading().strong());
            ui.add_space(4.0);
            add(ui);
        });
}

/// dot: a small filled circle (the default fonts have no check marks).
fn dot(ui: &mut Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(14.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 5.0, c);
}

fn check(ui: &mut Ui, ok: bool, text: &str) {
    ui.horizontal_wrapped(|ui| {
        dot(
            ui,
            rgb(if ok {
                Badge::Protected
            } else {
                Badge::NotRunning
            }
            .rgb()),
        );
        ui.label(text);
    });
}

fn kv(ui: &mut Ui, k: &str, v: RichText) {
    ui.label(RichText::new(k).color(DIM));
    ui.label(v);
    ui.end_row();
}

fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

impl App {
    fn body(&mut self, ui: &mut Ui, d: &StatusData, b: Badge) {
        if d.at.is_none() {
            ui.label(RichText::new("Reading ABA's status…").color(DIM));
            return;
        }
        if b == Badge::NotInstalled && d.state.is_none() {
            card(ui, "ABA isn't installed", |ui| {
                ui.label("A Better Antivirus plants baits that only a stealer would open, and stops whatever opens them.");
                ui.add_space(8.0);
                if ui.button("Install A Better Antivirus…").clicked() {
                    let r = self.shared.run_aba(&["install"], true);
                    self.act(r, None);
                }
            });
            return;
        }
        let st = d.state.as_ref();
        let (healthy, total) = app::bait_counts(st);
        ui.columns(2, |cols| {
            card(&mut cols[0], "Protection", |ui| {
                check(
                    ui,
                    d.service == svcctl::State::Running,
                    &format!("Service {}", d.service.as_str()),
                );
                check(
                    ui,
                    total > 0 && healthy == total,
                    &format!("{healthy} of {total} baits healthy"),
                );
                for h in st.map(|s| s.health.as_slice()).unwrap_or_default() {
                    if h.name == "Baits" {
                        continue;
                    }
                    let t = if h.detail.is_empty() {
                        h.name.clone()
                    } else {
                        format!("{}: {}", h.name, h.detail)
                    };
                    check(ui, h.ok, &t);
                }
            });
            card(&mut cols[1], "Response", |ui| {
                let warn = rgb(Badge::Attention.rgb());
                let bad = rgb(Badge::NotRunning.rgb());
                let good = rgb(Badge::Protected.rgb());
                let frozen = st.map_or(0, |s| s.frozen.len());
                let blocked = st.map_or(0, |s| s.blocked.len());
                egui::Grid::new("response")
                    .num_columns(2)
                    .spacing([24.0, 6.0])
                    .show(ui, |ui| {
                        kv(
                            ui,
                            "Frozen",
                            if frozen > 0 {
                                RichText::new(plural(frozen, "process", "processes")).color(warn)
                            } else {
                                RichText::new("nothing").color(DIM)
                            },
                        );
                        kv(
                            ui,
                            "Blocked",
                            if blocked > 0 {
                                RichText::new(plural(blocked, "program", "programs")).color(warn)
                            } else {
                                RichText::new("nothing").color(DIM)
                            },
                        );
                        match st.and_then(|s| s.isolation.as_ref()) {
                            Some(iso) => kv(
                                ui,
                                "Network",
                                RichText::new(format!(
                                    "isolated since {}",
                                    iso.since.map_or("?".into(), |t| t
                                        .format("%b %-d %H:%M")
                                        .to_string())
                                ))
                                .color(bad)
                                .strong(),
                            ),
                            None => kv(ui, "Network", RichText::new("online").color(good)),
                        }
                        let cfg_auto = d.cfg.as_ref().is_some_and(|c| c.auto_update);
                        let updated = st
                            .and_then(|s| s.update.as_ref())
                            .and_then(|u| u.updated_at)
                            .filter(|t| Local::now() - *t < chrono::Duration::days(7));
                        kv(
                            ui,
                            "Auto-update",
                            match (cfg_auto, updated) {
                                (true, Some(t)) => RichText::new(format!(
                                    "on · updated {}",
                                    app::ago(t, Local::now())
                                )),
                                (true, None) => RichText::new("on").color(good),
                                _ => RichText::new("off").color(DIM),
                            },
                        );
                    });
                if frozen + blocked > 0 || st.is_some_and(|s| s.isolation.is_some()) {
                    ui.add_space(6.0);
                    ui.label(
                        RichText::new(
                            "Undo everything when it's safe: aba release (as administrator).",
                        )
                        .color(DIM)
                        .small(),
                    );
                }
            });
        });

        ui.add_space(16.0);
        ui.label(RichText::new("Recent alerts").heading().strong());
        ui.add_space(4.0);
        if d.limited {
            self.limited_alerts(ui, d);
            return;
        }
        if d.alerts.is_empty() {
            ui.label(RichText::new("Nothing has touched your baits yet.").color(DIM));
            return;
        }
        for a in &d.alerts {
            self.alert_row(ui, a);
        }
    }

    fn limited_alerts(&mut self, ui: &mut Ui, d: &StatusData) {
        card(ui, "Shown to administrators only", |ui| {
            ui.set_min_height(0.0);
            let warn = rgb(Badge::Attention.rgb());
            if d.alert_count == 0 {
                ui.label(RichText::new("Nothing has touched your baits yet.").color(DIM));
            } else if d.open_count > 0 {
                ui.label(
                    RichText::new(format!(
                        "{} waiting for your answer ({} in total).",
                        plural(d.open_count, "alert is", "alerts are"),
                        d.alert_count
                    ))
                    .color(warn)
                    .strong(),
                );
            } else {
                ui.label(format!(
                    "{} in the history, all answered.",
                    plural(d.alert_count, "alert", "alerts")
                ));
            }
            ui.label(
                RichText::new(
                    "What touched which bait is only shown to administrators: a stealer running as you could read it too.",
                )
                .color(DIM)
                .small(),
            );
            ui.add_space(6.0);
            if ui.button("See details (administrator)").clicked() {
                let r = self.shared.run_aba(&["alerts"], true);
                self.act(r, None);
            }
        });
    }

    fn alert_row(&mut self, ui: &mut Ui, a: &Alert) {
        let selected = self.selected.as_deref() == Some(a.id.as_str());
        let id = ui.make_persistent_id(&a.id);
        let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered());
        let fill = if selected {
            ROW_SELECTED
        } else if hovered {
            ROW_HOVER
        } else {
            CARD_BG
        };
        let inner = Frame::new()
            .fill(fill)
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin::symmetric(12, 8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    let c = rgb(app::tier_rgb(&a.tier));
                    dot(ui, c);
                    ui.add_sized(
                        [86.0, 18.0],
                        egui::Label::new(RichText::new(app::tier_word(&a.tier)).color(c).strong()),
                    );
                    ui.vertical(|ui| {
                        ui.label(RichText::new(&a.title).strong());
                        let what = a.baits.first().map_or(String::new(), |h| {
                            if a.baits.len() > 1 {
                                format!("{} +{} more", h.name, a.baits.len() - 1)
                            } else {
                                h.name.clone()
                            }
                        });
                        ui.label(
                            RichText::new(format!("{} · {what}", a.exe_name()))
                                .color(DIM)
                                .small(),
                        );
                    });
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        let when = a
                            .time
                            .map_or(String::new(), |t| t.format("%b %-d %H:%M").to_string());
                        ui.label(RichText::new(when).color(DIM));
                        let (s, c) = match a.status.as_str() {
                            "resolved" => ("resolved", rgb(Badge::Protected.rgb())),
                            alerts::STATUS_NOTED => ("noted", DIM),
                            _ => ("open", rgb(Badge::Attention.rgb())),
                        };
                        ui.label(RichText::new(s).color(c).small());
                    });
                });
            });
        let r = ui.interact(inner.response.rect, id, Sense::click());
        if r.hovered() {
            ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
        }
        if r.clicked() {
            self.selected = if selected { None } else { Some(a.id.clone()) };
            // The detail panel is laid out before the list: draw again now.
            ui.ctx().request_repaint();
        }
        ui.add_space(4.0);
    }

    fn detail(&mut self, ui: &mut Ui, a: &Alert) {
        let c = rgb(app::tier_rgb(&a.tier));
        ui.horizontal(|ui| {
            ui.label(RichText::new(app::tier_word(&a.tier)).color(c).strong());
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Close").clicked() {
                    self.selected = None;
                }
            });
        });
        ui.label(RichText::new(&a.title).heading().strong());
        let when = a.time.map_or(String::new(), |t| {
            t.format("%a %b %-d %Y, %H:%M:%S").to_string()
        });
        ui.label(RichText::new(format!("{when}  ·  alert {}", alerts::short_id(&a.id))).color(DIM));
        ui.add_space(6.0);
        if ui.button("Open the full report").clicked() {
            let r = self
                .shared
                .run_aba(&["report", alerts::short_id(&a.id)], false);
            self.act(r, None);
        }
        ui.add_space(6.0);
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.label(notify::details(a).trim_end());
                if !a.verdict.reasons.is_empty() {
                    ui.add_space(8.0);
                    ui.label(RichText::new("Why this severity").strong());
                    for r in &a.verdict.reasons {
                        ui.label(format!("• {r}"));
                    }
                }
            });
    }

    fn actions(&mut self, ui: &mut Ui, d: &StatusData, b: Badge) {
        ui.horizontal(|ui| {
            let running = d.service == svcctl::State::Running;
            if ui
                .add_enabled(running, egui::Button::new("Check now"))
                .on_hover_text("Ask ABA to check its baits right away")
                .clicked()
            {
                let r = self.shared.check_now(false);
                self.act(r, Some(CHECK_AS_ADMIN));
            }
            if ui
                .button("Open reports")
                .on_hover_text("Every program ABA caught, in your web browser")
                .clicked()
            {
                let r = self.shared.run_aba(&["reports"], false);
                self.act(r, None);
            }
            match b {
                Badge::NotInstalled => {
                    if ui.button("Install…").clicked() {
                        let r = self.shared.run_aba(&["install"], true);
                        self.act(r, None);
                    }
                }
                Badge::NotRunning => {
                    if ui
                        .button("Repair…")
                        .on_hover_text("Runs ABA's setup again, as administrator")
                        .clicked()
                    {
                        let r = self.shared.run_aba(&["install"], true);
                        self.act(r, None);
                    }
                }
                _ => {}
            }
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if b != Badge::NotInstalled
                    && ui
                        .button(RichText::new("Uninstall…").color(DIM))
                        .on_hover_text("Asks before removing anything")
                        .clicked()
                {
                    let r = self.shared.run_aba(&["uninstall"], true);
                    self.act(r, None);
                }
            });
        });
        if let Some(m) = &self.msg {
            let mut retry = None;
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                let c = if m.ok {
                    DIM
                } else {
                    rgb(Badge::Attention.rgb())
                };
                ui.label(RichText::new(&m.text).color(c));
                if let Some(args) = m.admin
                    && ui
                        .button(format!("Run `aba {}` as administrator", args.join(" ")))
                        .clicked()
                {
                    retry = Some(args);
                }
            });
            if let Some(args) = retry {
                let r = self.shared.run_aba(args, true);
                self.act(r, None);
            }
        }
    }
}
