//! The window: a status hero, four figures, health and alerts side by side,
//! an alert's details on the right, and a status line at the bottom.
//!
//! Dark or light follows Windows. Text is Segoe UI (Variable on Windows 11)
//! and the icons are Segoe Fluent Icons (MDL2 Assets on Windows 10), loaded
//! from the system's own fonts folder: nothing is bundled.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use aba::alerts::{self, Alert};
use aba::app::{self, Badge};
use aba::svcctl;
use aba::ui::StatusData;
use chrono::{DateTime, Local};
use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Frame, Key, Layout, Margin, Pos2, Rect,
    Response, RichText, Sense, Shape, Stroke, StrokeKind, Ui, Vec2, vec2,
};

use crate::{CHECK_AS_ADMIN, Shared};

// ---- look ----

/// The colours of one theme. Text colours keep WCAG AA (4.5:1) on `surface`.
#[derive(Clone, Copy)]
struct Pal {
    bg: Color32,
    surface: Color32,
    hover: Color32,
    selected: Color32,
    border: Color32,
    text: Color32,
    dim: Color32,
    accent: Color32,
    /// Primary buttons: their fill and label.
    fill: Color32,
    on_accent: Color32,
    good: Color32,
    warn: Color32,
    bad: Color32,
    info: Color32,
}

const DARK: Pal = Pal {
    bg: Color32::from_rgb(0x15, 0x17, 0x1c),
    surface: Color32::from_rgb(0x1f, 0x23, 0x2a),
    hover: Color32::from_rgb(0x27, 0x2c, 0x35),
    selected: Color32::from_rgb(0x23, 0x30, 0x44),
    border: Color32::from_rgb(0x2e, 0x34, 0x3e),
    text: Color32::from_rgb(0xe8, 0xea, 0xed),
    dim: Color32::from_rgb(0xb4, 0xba, 0xc5),
    accent: Color32::from_rgb(0x4c, 0x9a, 0xff),
    fill: Color32::from_rgb(0x2f, 0x6f, 0xd0),
    on_accent: Color32::WHITE,
    good: Color32::from_rgb(0x5f, 0xd4, 0x7f),
    warn: Color32::from_rgb(0xe8, 0xb3, 0x39),
    bad: Color32::from_rgb(0xff, 0x8a, 0x80),
    // Teal, apart from the selection's blue.
    info: Color32::from_rgb(0x4f, 0xd1, 0xd9),
};

const LIGHT: Pal = Pal {
    bg: Color32::from_rgb(0xf3, 0xf4, 0xf6),
    surface: Color32::from_rgb(0xff, 0xff, 0xff),
    hover: Color32::from_rgb(0xf0, 0xf3, 0xf7),
    selected: Color32::from_rgb(0xe6, 0xef, 0xfc),
    border: Color32::from_rgb(0xdd, 0xe1, 0xe7),
    text: Color32::from_rgb(0x1b, 0x1f, 0x24),
    dim: Color32::from_rgb(0x4d, 0x55, 0x60),
    accent: Color32::from_rgb(0x0a, 0x64, 0xd6),
    fill: Color32::from_rgb(0x0a, 0x64, 0xd6),
    on_accent: Color32::WHITE,
    good: Color32::from_rgb(0x11, 0x63, 0x29),
    warn: Color32::from_rgb(0x92, 0x50, 0x00),
    bad: Color32::from_rgb(0xa4, 0x0e, 0x26),
    info: Color32::from_rgb(0x00, 0x67, 0x6e),
};

impl Pal {
    fn of(ui: &Ui) -> Pal {
        if ui.visuals().dark_mode { DARK } else { LIGHT }
    }
    fn badge(&self, b: Badge) -> Color32 {
        match b {
            Badge::Protected => self.good,
            Badge::Review { critical: true } => self.bad,
            Badge::Review { critical: false } | Badge::Attention => self.warn,
            Badge::NotRunning => self.bad,
            Badge::NotInstalled => self.dim,
        }
    }
    fn tier(&self, t: &aba::config::Tier) -> Color32 {
        match t.as_str() {
            "critical" => self.bad,
            "warn" => self.warn,
            _ => self.info,
        }
    }
}

// Segoe Fluent Icons / Segoe MDL2 Assets code points.
const I_CHECK: &str = "\u{E73E}";
const I_CROSS: &str = "\u{E711}";
const I_WARN: &str = "\u{E7BA}";
const I_INFO: &str = "\u{E946}";
const I_LOCK: &str = "\u{E72E}";
const I_GLOBE: &str = "\u{E774}";
const I_BLOCK: &str = "\u{E733}";
const I_REFRESH: &str = "\u{E72C}";
const I_DOC: &str = "\u{E8A5}";
const I_CLOCK: &str = "\u{E823}";
const I_ADMIN: &str = "\u{E7EF}";
const I_BAIT: &str = "\u{E8D7}"; // a key: baits are fake secrets
const I_UPDATE: &str = "\u{E895}";
const I_SHIELD: &str = "\u{EA18}";
const I_PLAY: &str = "\u{E768}";
const I_BELL: &str = "\u{EA8F}";
const I_CHEVRON_DOWN: &str = "\u{E70D}";
const I_CHEVRON_UP: &str = "\u{E70E}";
const I_CHEVRON_RIGHT: &str = "\u{E76C}";
const I_MORE: &str = "\u{E712}";

fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}
fn icon_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}
fn icon(s: &str, size: f32, c: Color32) -> RichText {
    RichText::new(s).font(icon_font(size)).color(c)
}

/// Loads Segoe UI and the icon font from Windows' fonts folder (egui's own
/// fonts stay as the fallback, so a missing file only looks plainer).
fn install_fonts(ctx: &egui::Context) {
    let dir = std::env::var("WINDIR").unwrap_or_else(|_| r"C:\Windows".into()) + r"\Fonts\";
    let read = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| std::fs::read(dir.clone() + n).ok())
    };
    let mut defs = egui::FontDefinitions::default();
    let base = defs
        .families
        .get(&FontFamily::Proportional)
        .cloned()
        .unwrap_or_default();
    defs.families
        .insert(FontFamily::Name("semibold".into()), base.clone());
    defs.families
        .insert(FontFamily::Name("icons".into()), base.clone());
    for (key, files, family) in [
        ("icons", &["SegoeIcons.ttf", "segmdl2.ttf"][..], "icons"),
        ("segoe", &["SegUIVar.ttf", "segoeui.ttf"][..], ""),
        ("segoe-sb", &["seguisb.ttf"][..], "semibold"),
    ] {
        let Some(b) = read(files) else { continue };
        defs.font_data
            .insert(key.into(), Arc::new(egui::FontData::from_owned(b)));
        let fam = if family.is_empty() {
            FontFamily::Proportional
        } else {
            FontFamily::Name(family.into())
        };
        defs.families.entry(fam).or_default().insert(0, key.into());
    }
    ctx.set_fonts(defs);
}

fn visuals(p: Pal, dark: bool) -> egui::Visuals {
    let mut v = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = p.surface;
    v.extreme_bg_color = p.bg;
    v.faint_bg_color = p.hover;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.selection.bg_fill = p.accent.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(2.0, p.accent);
    v.hyperlink_color = p.accent;
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v.widgets.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    for (w, fill) in [
        (&mut v.widgets.inactive, p.hover),
        (&mut v.widgets.hovered, p.selected),
        (&mut v.widgets.active, p.selected),
        (&mut v.widgets.open, p.selected),
    ] {
        w.corner_radius = CornerRadius::same(6);
        w.bg_fill = fill;
        w.weak_bg_fill = fill;
        w.fg_stroke = Stroke::new(1.0, p.text);
        w.bg_stroke = Stroke::new(1.0, p.border);
        w.expansion = 0.0;
    }
    v.widgets.hovered.bg_stroke = Stroke::new(1.0, p.accent.gamma_multiply(0.6));
    v
}

// ---- state ----

/// A line in the status bar, and the administrator retry it may offer.
struct Msg {
    text: String,
    ok: bool,
    admin: Option<&'static [&'static str]>,
}

pub struct App {
    shared: Arc<Shared>,
    selected: Option<String>,
    msg: Option<Msg>,
    frames: u32,
    /// How wide the hero's buttons were last frame (the text wraps before them).
    hero_buttons_w: f32,
    /// Last frame's heights of the two card columns, unpadded, to even them.
    col_h: [f32; 2],
    /// Last frame's detail content height and its section tops.
    /// An alert's panel was opened this session (the hint is no longer needed).
    picked: bool,
    /// Scroll the panel to its last answer (the "More options" link).
    jump: bool,
}

impl App {
    pub fn new(ctx: &egui::Context, shared: Arc<Shared>) -> App {
        install_fonts(ctx);
        ctx.set_visuals_of(egui::Theme::Dark, visuals(DARK, true));
        ctx.set_visuals_of(egui::Theme::Light, visuals(LIGHT, false));
        ctx.all_styles_mut(|s| {
            let mut ts = BTreeMap::new();
            ts.insert(egui::TextStyle::Body, FontId::proportional(14.5));
            ts.insert(egui::TextStyle::Button, FontId::proportional(14.5));
            ts.insert(egui::TextStyle::Small, FontId::proportional(12.5));
            ts.insert(egui::TextStyle::Heading, semibold(18.0));
            ts.insert(egui::TextStyle::Monospace, FontId::monospace(13.0));
            s.text_styles = ts;
            s.spacing.item_spacing = vec2(8.0, 8.0);
            s.spacing.button_padding = vec2(14.0, 7.0);
        });
        App {
            shared,
            selected: None,
            msg: None,
            frames: 0,
            hero_buttons_w: 360.0,
            col_h: [0.0; 2],
            picked: false,
            jump: false,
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
}

// ---- small pieces ----

/// focus_ring draws the keyboard focus around a widget.
fn focus_ring(ui: &Ui, r: &Response, radius: u8) {
    if r.has_focus() {
        let p = Pal::of(ui);
        ui.painter().rect_stroke(
            r.rect.expand(2.0),
            CornerRadius::same(radius + 2),
            Stroke::new(2.0, p.accent),
            StrokeKind::Outside,
        );
    }
}

/// button with an icon; primary is filled with the accent colour.
fn button(ui: &mut Ui, ico: &str, text: &str, primary: bool, tip: &str) -> Response {
    button_w(ui, ico, text, primary, tip, 0.0)
}

fn button_w(ui: &mut Ui, ico: &str, text: &str, primary: bool, tip: &str, w: f32) -> Response {
    let p = Pal::of(ui);
    let (fg, fill) = if primary {
        (p.on_accent, p.fill)
    } else {
        (p.text, p.hover)
    };
    let mut job = egui::text::LayoutJob::default();
    let mut icon_fmt = egui::TextFormat::simple(icon_font(14.0), fg);
    icon_fmt.valign = egui::Align::Center;
    job.append(ico, 0.0, icon_fmt);
    let mut text_fmt = egui::TextFormat::simple(semibold(14.5), fg);
    text_fmt.valign = egui::Align::Center;
    job.append(text, 8.0, text_fmt);
    let r = ui
        .add(
            egui::Button::new(job)
                .fill(fill)
                .stroke(if primary {
                    Stroke::NONE
                } else {
                    Stroke::new(1.0, p.border)
                })
                .corner_radius(CornerRadius::same(6))
                .min_size(vec2(w, 34.0)),
        )
        .on_hover_text(tip);
    focus_ring(ui, &r, 6);
    r
}

/// How strongly chips and round icons are tinted: light, dark.
const TINT: [f32; 2] = [0.12, 0.14];

/// chip: a small rounded label tinted with its colour.
fn chip(ui: &mut Ui, text: &str, c: Color32) -> Response {
    let dark = ui.visuals().dark_mode;
    Frame::new()
        .fill(c.gamma_multiply(TINT[usize::from(dark)]))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(7, 1))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(RichText::new(text).font(semibold(11.5)).color(c))
                    .wrap_mode(egui::TextWrapMode::Extend)
                    .selectable(false),
            );
        })
        .response
}

/// tier_chip: an alert's severity, outlined in its colour (no fill: the
/// filled chip is kept for what needs you).
fn tier_chip(ui: &mut Ui, a: &Alert) -> Response {
    let c = Pal::of(ui).tier(&a.tier);
    Frame::new()
        .stroke(Stroke::new(1.0, c))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(7, 1))
        .show(ui, |ui| {
            ui.add(
                egui::Label::new(
                    RichText::new(app::tier_word(&a.tier))
                        .font(semibold(11.5))
                        .color(c),
                )
                .wrap_mode(egui::TextWrapMode::Extend)
                .selectable(false),
            );
        })
        .response
}

/// state_chip: an alert's status with an icon, so it doesn't rely on colour
/// at all. Neutral and outlined, except a waiting one: in its severity's
/// colour, so the row that needs you stands out.
fn state_chip(ui: &mut Ui, a: &Alert) {
    let p = Pal::of(ui);
    let open = a.status == "open";
    let ico = match a.status.as_str() {
        "open" => I_CLOCK,
        alerts::STATUS_NOTED => I_INFO,
        _ => I_CHECK,
    };
    let dark = ui.visuals().dark_mode;
    let tc = p.tier(&a.tier);
    let (fg, mark, fill, stroke) = if open {
        (tc, tc, tc.gamma_multiply(TINT[usize::from(dark)]), tc)
    } else {
        (p.text, p.dim, Color32::TRANSPARENT, p.border)
    };
    let mut job = egui::text::LayoutJob::default();
    let mut f = egui::TextFormat::simple(icon_font(10.5), mark);
    f.valign = egui::Align::Center;
    job.append(ico, 0.0, f);
    let mut f = egui::TextFormat::simple(semibold(11.5), fg);
    f.valign = egui::Align::Center;
    job.append(app::outcome(a), 5.0, f);
    Frame::new()
        .fill(fill)
        .stroke(Stroke::new(1.0, stroke))
        .corner_radius(CornerRadius::same(9))
        .inner_margin(Margin::symmetric(7, 1))
        .show(ui, |ui| {
            ui.add(egui::Label::new(job).selectable(false));
        });
}

/// The detail panel's fade, over the last lines in view.
const FADE: f32 = 32.0;

thread_local! {
    /// While the detail panel's scroll content is laid out: its top (screen y)
    /// and the height in view, for section() to keep headings off the fold.
    static FOLD: std::cell::Cell<Option<(f32, f32)>> = const { std::cell::Cell::new(None) };
}

thread_local! {
    /// A short window (900x600 and the like): tighter spacing so the page fits
    /// without scrolling. Set once per frame from the space the page gets.
    static COMPACT: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn compact() -> bool {
    COMPACT.with(|c| c.get())
}

/// The decoys card's one body size: its description and its names.
const DECOY_TEXT: f32 = 13.0;

/// gap is the space between cards side by side: 16, or 12 in a short window.
fn gap() -> f32 {
    if compact() { 12.0 } else { 16.0 }
}

/// card: a rounded surface filling the width it's given.
fn card<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    card_m(ui, if compact() { 14 } else { 20 }, add)
}

fn card_m<R>(ui: &mut Ui, m: i8, add: impl FnOnce(&mut Ui) -> R) -> egui::InnerResponse<R> {
    let p = Pal::of(ui);
    Frame::new()
        .fill(p.surface)
        .stroke(Stroke::new(1.0, p.border))
        .corner_radius(CornerRadius::same(12))
        .inner_margin(Margin::same(m))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            add(ui)
        })
}

/// The space between a card header's icon and its title, everywhere.
const HEAD_GAP: f32 = 10.0;
/// The width every leading icon gets (card titles, health lines).
const ICON_W: f32 = 16.0;
/// Where every card's body text starts: at its title's text.
const INDENT: f32 = ICON_W + HEAD_GAP;

/// lead_icon: an icon in the ICON_W column, HEAD_GAP before what follows.
fn lead_icon(ui: &mut Ui, ico: RichText) {
    ui.spacing_mut().item_spacing.x = HEAD_GAP;
    ui.add_sized([ICON_W, 18.0], egui::Label::new(ico).selectable(false));
}

/// indented: a card's body, starting at its title's text (INDENT).
fn indented<R>(ui: &mut Ui, add: impl FnOnce(&mut Ui) -> R) -> R {
    ui.horizontal_top(|ui| {
        ui.add_space(INDENT);
        ui.vertical(add).inner
    })
    .inner
}

/// card_head: a card's icon and title, the same in every layout.
fn card_head(ui: &mut Ui, ico: &str, text: &str) {
    let sp = ui.spacing().item_spacing.x;
    lead_icon(ui, icon(ico, 15.0, Pal::of(ui).dim));
    // No spacing after the title: what follows sets its own (BADGE_GAP).
    ui.spacing_mut().item_spacing.x = 0.0;
    ui.label(RichText::new(text).font(semibold(16.0)));
    ui.spacing_mut().item_spacing.x = sp;
}

/// The space between a card's title and its count badge, in every layout.
const BADGE_GAP: f32 = 10.0;

/// count_badge: a card title's grey count, BADGE_GAP after the title.
fn count_badge(ui: &mut Ui, n: usize) {
    ui.add_space(BADGE_GAP);
    chip(ui, &n.to_string(), Pal::of(ui).dim);
}

/// round_icon: an icon in a tinted circle.
fn round_icon(ui: &mut Ui, ico: &str, c: Color32, d: f32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(d), Sense::hover());
    let dark = ui.visuals().dark_mode;
    ui.painter().circle_filled(
        r.center(),
        d / 2.0,
        c.gamma_multiply(TINT[usize::from(dark)]),
    );
    ui.painter().text(
        r.center(),
        egui::Align2::CENTER_CENTER,
        ico,
        icon_font(d * 0.45),
        c,
    );
}

/// The shield, drawn: a filled body, a lighter face, and the mark for the
/// status. pulse (0..1) rings it while something needs attention.
fn paint_shield(ui: &mut Ui, size: f32, c: Color32, b: Badge, pulse: Option<f32>) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let painter = ui.painter().clone();
    let at = |u: f32, v: f32| Pos2::new(rect.left() + u * size, rect.top() + v * size);
    let outline = |inset: f32| -> Vec<Pos2> {
        let (top, bottom, half) = (0.06 + inset, 0.95 - inset * 1.4, 0.40 - inset);
        let mid = 0.47;
        let mut pts = vec![at(0.5 - half, top), at(0.5 + half, top)];
        let n = 16;
        let side = |i: usize| {
            let v = mid + (bottom - mid) * i as f32 / n as f32;
            let t = (v - mid) / (bottom - mid);
            (v, half * (1.0 - t * t).max(0.0).sqrt())
        };
        for i in 0..=n {
            let (v, hw) = side(i);
            pts.push(at(0.5 + hw, v));
        }
        for i in (0..n).rev() {
            let (v, hw) = side(i);
            pts.push(at(0.5 - hw, v));
        }
        pts
    };
    painter.add(Shape::convex_polygon(outline(0.0), c, Stroke::NONE));
    // The pulse: the shield's own edge, growing and fading (no halo).
    if let Some(t) = pulse {
        painter.add(Shape::closed_line(
            outline(-0.05 * t),
            Stroke::new(2.0, c.gamma_multiply(0.6 * (1.0 - t))),
        ));
    }
    let face = c.lerp_to_gamma(Color32::WHITE, 0.14);
    painter.add(Shape::convex_polygon(outline(0.05), face, Stroke::NONE));
    let w = Stroke::new(size * 0.08, Color32::WHITE);
    match b {
        Badge::Protected => {
            painter.add(Shape::line(
                vec![at(0.32, 0.47), at(0.45, 0.60), at(0.68, 0.35)],
                w,
            ));
        }
        Badge::Attention | Badge::Review { .. } => {
            painter.line_segment([at(0.5, 0.27), at(0.5, 0.52)], w);
            painter.circle_filled(at(0.5, 0.66), size * 0.05, Color32::WHITE);
        }
        Badge::NotRunning => {
            painter.line_segment([at(0.37, 0.33), at(0.63, 0.59)], w);
            painter.line_segment([at(0.63, 0.33), at(0.37, 0.59)], w);
        }
        Badge::NotInstalled => {
            painter.line_segment([at(0.35, 0.46), at(0.65, 0.46)], w);
        }
    }
}

// ---- the window ----

impl eframe::App for App {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.draw(ui);
    }
}

impl App {
    /// select opens an alert's details (`--snapshot --select=N`).
    pub fn select(&mut self, id: Option<String>) {
        self.selected = id;
    }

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
            self.selected = None;
        }

        let d = self.shared.data.lock().unwrap().clone();
        let now = Local::now();
        let (b, why) = app::badge(&d, now);
        let hidden = self.shared.hidden.load(Ordering::SeqCst);
        let pulsing = d.at.is_some()
            && matches!(
                b,
                Badge::Attention | Badge::NotRunning | Badge::Review { .. }
            );
        if !hidden {
            // Redraw with each 2 s refresh, never continuously; only the
            // attention pulse animates, and only while the window is open.
            ctx.request_repaint_after(if pulsing {
                Duration::from_millis(50)
            } else {
                Duration::from_secs(2)
            });
        }
        let p = Pal::of(ui);

        // The footer's sides line up with the page's (see `side` below).
        // The same with an alert's panel open or not: nothing in it moves.
        let foot = ((ui.available_width() - 1200.0) / 2.0).clamp(24.0, 127.0) as i8;
        egui::Panel::bottom("statusbar")
            .frame(
                Frame::new()
                    .fill(p.surface)
                    .inner_margin(Margin::symmetric(foot, 8)),
            )
            .show(ui, |ui| {
                // A line along the top only.
                let r = ui.clip_rect();
                ui.painter()
                    .hline(r.x_range(), r.top() + 0.5, Stroke::new(1.0, p.border));
                self.status_bar(ui, &d, b)
            });

        let selected = self
            .selected
            .as_ref()
            .and_then(|id| d.alerts.iter().find(|a| &a.id == id))
            .cloned();
        // A short window: less margin above and below, so it all still fits.
        let short = ui.available_height() < 640.0 + 48.0;
        let top: i8 = if short { 16 } else { 24 };
        if let Some(a) = selected {
            egui::Panel::right("detail")
                .resizable(true)
                .default_size(400.0)
                .min_size(340.0)
                .max_size(560.0)
                .frame(Frame::new().fill(p.surface).inner_margin(Margin {
                    left: 24,
                    right: 24,
                    // Its first line level with the page's first card.
                    top,
                    bottom: 24,
                }))
                .show(ui, |ui| {
                    // A line along the left only.
                    let r = ui.clip_rect();
                    ui.painter()
                        .vline(r.left() + 0.5, r.y_range(), Stroke::new(1.0, p.border));
                    self.detail(ui, &a, now)
                });
        }

        // A wide window: the content stays 1200 wide, centred.
        // shortcut: margins are i8, so past ~1450 wide it widens again; centre an inner ui if that matters.
        let side = ((ui.available_width() - 1200.0) / 2.0).clamp(24.0, 127.0) as i8;
        let m = Margin::symmetric(side, top);
        egui::CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(m))
            .show(ui, |ui| {
                COMPACT.with(|c| c.set(short));
                // A bar over the page, not beside it: both sides stay even.
                ui.spacing_mut().scroll = egui::style::ScrollStyle::floating();
                egui::ScrollArea::vertical()
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        let t = ctx.input(|i| i.time) as f32;
                        let pulse = pulsing.then(|| (t % 1.6) / 1.6);
                        self.hero(ui, &d, b, &why, pulse);
                        ui.add_space(gap());
                        if d.at.is_none() {
                            return;
                        }
                        if b == Badge::NotInstalled && d.state.is_none() {
                            not_installed(ui);
                            return;
                        }
                        if let Some(open) = figures(ui, &d, now) {
                            if open {
                                self.selected = app::waiting(&d).1.map(|a| a.id.clone());
                            }
                            ui.add_space(gap());
                        }
                        let w = ui.available_width();
                        // With an alert's panel open the decoys are one line,
                        // too short to stand beside anything: one column.
                        if w >= 760.0 && self.selected.is_none() {
                            // Two columns that end level (heights are last
                            // frame's, unpadded): the shorter one's last card
                            // takes the difference. Which cards go where keeps
                            // that difference small, so no card is left empty:
                            // alerts | health + decoys.
                            let tallest = self.col_h[0].max(self.col_h[1]);
                            let extra = [
                                (tallest - self.col_h[0]).max(0.0),
                                (tallest - self.col_h[1]).max(0.0),
                            ];
                            let left = (w - gap()) * 0.6;
                            let mut h = [0.0; 2];
                            ui.horizontal_top(|ui| {
                                ui.spacing_mut().item_spacing.x = gap();
                                let r = ui.allocate_ui_with_layout(
                                    vec2(left, 0.0),
                                    Layout::top_down(egui::Align::Min),
                                    |ui| self.alerts(ui, &d, now, extra[0]),
                                );
                                h[0] = r.response.rect.height() - r.inner;
                                let r = ui.allocate_ui_with_layout(
                                    vec2(ui.available_width(), 0.0),
                                    Layout::top_down(egui::Align::Min),
                                    |ui| {
                                        let _ = health(ui, &d, 0.0, false);
                                        ui.add_space(gap() - 8.0);
                                        decoys(ui, &d, extra[1], false)
                                    },
                                );
                                h[1] = r.response.rect.height() - r.inner;
                            });
                            if (h[0] - self.col_h[0]).abs() + (h[1] - self.col_h[1]).abs() > 0.5 {
                                self.col_h = h;
                                ui.ctx().request_repaint();
                            }
                        } else {
                            let _ = self.alerts(ui, &d, now, 0.0);
                            ui.add_space(gap() - 8.0);
                            let _ = health(ui, &d, 0.0, self.selected.is_some());
                            ui.add_space(gap() - 8.0);
                            let _ = decoys(ui, &d, 0.0, self.selected.is_some());
                        }
                    });
            });
    }
}

impl App {
    fn hero(&mut self, ui: &mut Ui, d: &StatusData, b: Badge, why: &str, pulse: Option<f32>) {
        let p = Pal::of(ui);
        let c = p.badge(b);
        let loading = d.at.is_none();
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 20.0;
                let small = compact();
                paint_shield(
                    ui,
                    if small { 60.0 } else { 72.0 },
                    if loading { p.dim } else { c },
                    b,
                    pulse,
                );
                // The text gets what the buttons (as wide as last frame) leave;
                // a short window puts the buttons under the text instead.
                let below = small && !loading;
                let side = if below {
                    0.0
                } else {
                    self.hero_buttons_w + 24.0
                };
                let text_w = (ui.available_width() - side).max(200.0);
                ui.vertical(|ui| {
                    ui.set_max_width(text_w);
                    ui.spacing_mut().item_spacing.y = 2.0;
                    {
                        ui.label(
                            RichText::new("A BETTER ANTIVIRUS")
                                .font(semibold(11.5))
                                .color(p.dim)
                                .extra_letter_spacing(1.2),
                        );
                    }
                    let title = if loading {
                        "Checking…".to_string()
                    } else if b == Badge::Protected {
                        "You're protected".to_string()
                    } else if let Badge::Review { .. } = b {
                        app::review_title(app::waiting(d).0)
                    } else {
                        b.label().to_string()
                    };
                    let size = if small { 24.0 } else { 28.0 };
                    ui.label(RichText::new(title).font(semibold(size)).color(if loading {
                        p.text
                    } else {
                        c
                    }));
                    if loading {
                        ui.label(RichText::new("Reading ABA's status…").color(p.dim));
                        return;
                    }
                    ui.add(
                        egui::Label::new(RichText::new(why).size(if compact() {
                            14.0
                        } else {
                            15.0
                        }))
                        .wrap(),
                    );
                    if below {
                        ui.add_space(10.0);
                        // Left to right: the primary one first, under the text.
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 10.0;
                            self.hero_buttons(ui, d, b);
                        });
                    }
                });
                let r = ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                    if loading || below {
                        return 0.0;
                    }
                    let right = ui.max_rect().right();
                    self.hero_buttons(ui, d, b);
                    right - ui.min_rect().left()
                });
                self.hero_buttons_w = r.inner;
            });
        });
    }

    fn hero_buttons(&mut self, ui: &mut Ui, d: &StatusData, b: Badge) {
        match b {
            Badge::Review { .. } => {
                // Right to left: the primary one first is the rightmost.
                if d.limited {
                    if button(
                        ui,
                        I_ADMIN,
                        "Restart as administrator to decide",
                        true,
                        "Opens this window again with administrator rights (Windows asks first)",
                    )
                    .clicked()
                    {
                        let r = crate::restart_elevated(&self.shared);
                        self.act(r, None);
                    }
                    return;
                }
                let (n, newest) = app::waiting(d);
                let Some(a) = newest else { return };
                // Its panel is open: the answers are there, not twice on screen.
                if self.selected.as_deref() == Some(a.id.as_str()) {
                    return;
                }
                // One alert with a recommended answer: offer it right here.
                // Trusting a program is never one click away: that's only in
                // the alert's own panel.
                let rec = app::choices(a).into_iter().find(|c| c.primary);
                let mut review = false;
                match rec {
                    Some(c) if n == 1 => {
                        // On screen always "End it", then "Review": a right-to-left
                        // row draws them the other way round.
                        let rtl = ui.layout().main_dir() == egui::Direction::RightToLeft;
                        let label = format!("{} (recommended)", c.label);
                        let mut clicked = false;
                        for review_first in [rtl, !rtl] {
                            if review_first {
                                review |= button(
                                    ui,
                                    I_DOC,
                                    "Review this alert",
                                    false,
                                    "What happened, and every answer you can give",
                                )
                                .clicked();
                            } else {
                                clicked = button(ui, I_BLOCK, &label, true, &c.hint).clicked();
                            }
                        }
                        if clicked {
                            let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
                            let r = self.shared.run_aba(&args, true);
                            self.act(r, None);
                        }
                    }
                    _ => {
                        review |= button(
                            ui,
                            I_WARN,
                            "Review now",
                            true,
                            "Open the newest alert and decide",
                        )
                        .clicked();
                    }
                }
                if review {
                    self.selected = Some(a.id.clone());
                    ui.ctx().request_repaint();
                }
                return;
            }
            Badge::NotInstalled | Badge::NotRunning => {
                let (label, tip) = if b == Badge::NotInstalled {
                    (
                        "Install",
                        "Set up ABA on this PC (asks for administrator rights)",
                    )
                } else {
                    (
                        "Repair",
                        "Run ABA's setup again (asks for administrator rights)",
                    )
                };
                if button(ui, I_ADMIN, label, true, tip).clicked() {
                    let r = self.shared.run_aba(&["install"], true);
                    self.act(r, None);
                }
            }
            _ => {
                if button(
                    ui,
                    I_REFRESH,
                    "Check decoys now",
                    true,
                    "Ask ABA to check every decoy file right away",
                )
                .clicked()
                {
                    let r = self.shared.check_now(false);
                    self.act(r, Some(CHECK_AS_ADMIN));
                }
            }
        }
        if button(
            ui,
            I_DOC,
            "Reports",
            false,
            "Every program ABA caught, in your web browser",
        )
        .clicked()
        {
            let r = self.shared.run_aba(&["reports"], false);
            self.act(r, None);
        }
    }

    /// alerts draws the alerts card, `extra` taller than its content.
    fn alerts(&mut self, ui: &mut Ui, d: &StatusData, now: DateTime<Local>, extra: f32) -> f32 {
        let p = Pal::of(ui);
        card(ui, |ui| {
            ui.horizontal(|ui| {
                card_head(ui, I_BELL, "Recent alerts");
                let n = if d.limited {
                    d.alert_count
                } else {
                    d.alerts.len()
                };
                if n > 0 {
                    count_badge(ui, n);
                }
            });
            ui.add_space(4.0);
            // An empty state sits in the middle of any room it's given.
            let lead = if d.limited || d.alerts.is_empty() {
                extra / 2.0
            } else {
                0.0
            };
            ui.add_space(lead);
            if d.limited {
                self.limited_alerts(ui, d);
            } else if d.alerts.is_empty() {
                empty(
                    ui,
                    I_CHECK,
                    p.good,
                    "No alerts — all quiet",
                    "Nothing has opened your decoys.",
                );
            } else {
                // One layout for the whole list, from the last frame's rows:
                // the program and decoy beside the chips at one x in every
                // row, or under them in every row.
                let key = ui.make_persistent_id("rows-layout");
                let was = ui
                    .data(|m| m.get_temp::<(bool, f32)>(key))
                    .unwrap_or((false, 0.0));
                let mut now_is = (false, 0.0_f32);
                for a in &d.alerts {
                    let (fits, chips) = self.alert_row(ui, a, now, was);
                    now_is = (now_is.0 || !fits, now_is.1.max(chips));
                }
                if now_is != was {
                    ui.data_mut(|m| m.insert_temp(key, now_is));
                    ui.ctx().request_repaint();
                }
                // Until the first time one is opened.
                self.picked |= self.selected.is_some();
                if !self.picked {
                    indented(ui, |ui| {
                        ui.label(
                            RichText::new("Select an alert to see what happened and what we did.")
                                .small()
                                .color(p.dim),
                        )
                    });
                }
            }
            lead + pad_to(ui, extra - lead)
        })
        .inner
    }

    fn limited_alerts(&mut self, ui: &mut Ui, d: &StatusData) {
        let p = Pal::of(ui);
        if d.alert_count == 0 {
            empty(
                ui,
                I_CHECK,
                p.good,
                "No alerts — all quiet",
                "Nothing has opened your decoys.",
            );
        } else {
            // From the public summary, like the badge's count.
            let (title, sub) = app::limited_lines(d.alert_count, d.open_count);
            empty(ui, I_LOCK, p.dim, &title, &sub);
        }
        // While one waits, the hero has the button (and says why) already.
        if d.open_count == 0
            && button(
                ui,
                I_ADMIN,
                "See details (administrator)",
                false,
                "Opens `aba alerts` in an administrator window",
            )
            .clicked()
        {
            let r = self.shared.run_aba(&["alerts"], true);
            self.act(r, None);
        }
    }

    /// alert_row: one alert; `layout` is the list's (meta under the chips,
    /// chips' column width). Returns whether its meta fits beside the chips
    /// at that column, and its chips' width.
    fn alert_row(
        &mut self,
        ui: &mut Ui,
        a: &Alert,
        now: DateTime<Local>,
        layout: (bool, f32),
    ) -> (bool, f32) {
        let p = Pal::of(ui);
        let is_sel = self.selected.as_deref() == Some(a.id.as_str());
        let id = ui.make_persistent_id(&a.id);
        let hovered = ui.ctx().read_response(id).is_some_and(|r| r.hovered());
        let fill = if is_sel {
            p.selected
        } else if hovered {
            p.hover
        } else {
            p.surface
        };
        let tc = p.tier(&a.tier);
        let time = a.time.map(|t| app::ago(t, now)).unwrap_or_default();
        let inner = Frame::new()
            .fill(fill)
            .stroke(Stroke::new(1.0, if is_sel { p.accent } else { p.border }))
            .corner_radius(CornerRadius::same(8))
            .inner_margin(Margin {
                left: INDENT as i8 - 1,
                right: 34,
                top: if compact() { 6 } else { 9 },
                bottom: if compact() { 6 } else { 9 },
            })
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.spacing_mut().item_spacing.y = if compact() { 2.0 } else { 4.0 };
                let tw = ui
                    .painter()
                    .layout_no_wrap(time.clone(), FontId::proportional(12.5), p.dim)
                    .size()
                    .x;
                ui.horizontal_top(|ui| {
                    let title_w = (ui.available_width() - tw - 16.0).max(40.0);
                    // A narrow row wraps the title (two lines at most).
                    ui.allocate_ui_with_layout(
                        vec2(title_w, 0.0),
                        Layout::top_down(egui::Align::Min),
                        |ui| {
                            ui.set_max_width(title_w);
                            let mut job = egui::text::LayoutJob::single_section(
                                a.title.clone(),
                                egui::TextFormat::simple(semibold(15.0), p.text),
                            );
                            job.wrap.max_width = title_w;
                            job.wrap.max_rows = 2;
                            job.wrap.break_anywhere = false;
                            ui.add(egui::Label::new(job).selectable(false));
                        },
                    );
                    ui.with_layout(Layout::right_to_left(egui::Align::Min), |ui| {
                        // On the title's baseline: down by the difference in
                        // the two fonts' ascents.
                        let ascent = |f: FontId| {
                            ui.painter()
                                .layout_no_wrap("A".into(), f, Color32::WHITE)
                                .rows
                                .first()
                                .map_or(0.0, |r| r.row.glyphs.first().map_or(0.0, |g| g.pos.y))
                        };
                        let dy = ascent(semibold(15.0)) - ascent(FontId::proportional(12.5));
                        ui.with_layout(Layout::top_down(egui::Align::Max), |ui| {
                            ui.add_space(dy.max(0.0));
                            ui.add(
                                egui::Label::new(RichText::new(&time).size(12.5).color(p.dim))
                                    .selectable(false),
                            );
                        });
                    });
                });
                let what = a.baits.first().map_or(String::new(), |h| {
                    if a.baits.len() > 1 {
                        format!("{} +{} more", h.name, a.baits.len() - 1)
                    } else {
                        h.name.clone()
                    }
                });
                let font = FontId::proportional(13.5);
                let head = format!("{}  ·  ", a.exe_name());
                let width = |t: &str| {
                    ui.painter()
                        .layout_no_wrap(t.to_string(), font.clone(), Color32::WHITE)
                        .size()
                        .x
                };
                let (head_w, full_w) = (width(&head), width(&format!("{head}{what}")));
                // The program and decoy beside the chips if they fit whole,
                // else on their own line under them (the row's tooltip has
                // it all, should even that line be short).
                let meta = |ui: &mut Ui| {
                    let room = (ui.available_size_before_wrap().x - head_w).max(40.0);
                    let meta = if what.is_empty() {
                        a.exe_name()
                    } else {
                        format!("{head}{}", fit_w(ui, &what, &font, room))
                    };
                    ui.add(
                        egui::Label::new(RichText::new(meta).font(font.clone()).color(p.dim))
                            .selectable(false),
                    );
                };
                let (below, col) = layout;
                let (fits, chips) = ui
                    .horizontal(|ui| {
                        let (x0, room) = (ui.cursor().left(), ui.available_size_before_wrap().x);
                        tier_chip(ui, a);
                        state_chip(ui, a);
                        ui.add_space(4.0);
                        let chips = ui.cursor().left() - x0;
                        let fits = room - col.max(chips) >= full_w;
                        if fits && !below {
                            ui.add_space((col - chips).max(0.0));
                            meta(ui);
                        }
                        (fits, chips)
                    })
                    .inner;
                if below || !fits {
                    ui.horizontal(meta);
                }
                (fits, chips)
            });
        let rect = inner.response.rect;
        ui.painter().text(
            egui::pos2(rect.right() - 18.0, rect.center().y),
            egui::Align2::CENTER_CENTER,
            I_CHEVRON_RIGHT,
            icon_font(12.0),
            p.dim,
        );
        // The tier's colour along the left edge.
        ui.painter().rect_filled(
            Rect::from_min_size(rect.min + vec2(6.0, 10.0), vec2(3.0, rect.height() - 20.0)),
            CornerRadius::same(2),
            tc,
        );
        let r = ui
            .interact(rect, id, Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand);
        let names: Vec<&str> = a.baits.iter().map(|b| b.name.as_str()).collect();
        let mut tip = format!("{}\n{} opened {}", a.title, a.exe_name(), names.join(", "));
        if let Some(t) = a.time {
            tip += &format!("\n{}", t.format("%A %-d %B %Y, %H:%M:%S"));
        }
        let r = r.on_hover_text(tip);
        focus_ring(ui, &r, 8);
        if r.clicked() {
            self.selected = if is_sel { None } else { Some(a.id.clone()) };
            // The detail panel is laid out before the list: draw again now.
            ui.ctx().request_repaint();
        }
        inner.inner
    }

    fn detail(&mut self, ui: &mut Ui, a: &Alert, now: DateTime<Local>) {
        let p = Pal::of(ui);
        let tc = p.tier(&a.tier);
        // The pill, then the 32 px close button put on the pill's centre line.
        let pill = ui.horizontal(|ui| tier_chip(ui, a)).inner.rect;
        let at = egui::Rect::from_center_size(
            egui::pos2(ui.max_rect().right() - 16.0, pill.center().y),
            vec2(32.0, 32.0),
        );
        let r = ui
            .put(
                at,
                egui::Button::new(icon(I_CROSS, 14.0, p.text)).frame(false),
            )
            .on_hover_text("Close (Esc)");
        focus_ring(ui, &r, 4);
        if r.clicked() {
            self.selected = None;
        }
        ui.add_space(4.0);
        // The title, as wide as the panel (it's under the close button), but
        // never one word alone on its last line: then it wraps a word sooner.
        let font = semibold(20.0);
        let max = ui.available_width();
        let mut w = max;
        let lone = |w: f32| {
            let g = ui
                .painter()
                .layout(a.title.clone(), font.clone(), p.text, w);
            g.rows.len() > 1
                && !g
                    .rows
                    .last()
                    .is_some_and(|r| r.glyphs.iter().any(|g| g.chr == ' '))
        };
        while lone(w) && w > max * 0.5 {
            w -= 4.0;
        }
        if lone(w) {
            w = max;
        }
        ui.allocate_ui_with_layout(vec2(w, 0.0), Layout::top_down(egui::Align::Min), |ui| {
            ui.set_max_width(w);
            ui.add(egui::Label::new(RichText::new(&a.title).font(font)).wrap());
        });
        let when = a.time.map_or(String::new(), |t| {
            format!("{} ({})", t.format("%a %-d %b %Y, %H:%M"), app::ago(t, now))
        });
        ui.label(RichText::new(when).color(p.dim));
        // Who it was: the program's file (its name kept when cut) and signer.
        if let Some(pr) = a.process.as_ref().filter(|pr| !pr.image.is_empty()) {
            let sig = &pr.signature;
            let signer = if sig.valid {
                format!("Signed by {}", sig.signer)
            } else if sig.signed {
                "Invalid signature".to_string()
            } else {
                "No verified publisher".to_string()
            };
            let font = FontId::proportional(13.0);
            let tail = format!("  ·  {signer}");
            let tail_w = ui
                .painter()
                .layout_no_wrap(tail.clone(), font.clone(), p.dim)
                .size()
                .x;
            // The body's right edge: short of the scroll bar when there is one.
            let bar = ui
                .data(|m| m.get_temp::<bool>(ui.make_persistent_id("detail-bar")))
                .unwrap_or(false);
            let gutter = if bar { 6.0 + 12.0 } else { 0.0 };
            let max = ui.available_width() - gutter;
            let path = fit_end(ui, &pr.image, &font, max - tail_w);
            ui.allocate_ui_with_layout(vec2(max, 0.0), Layout::top_down(egui::Align::Min), |ui| {
                ui.set_max_width(max);
                ui.add(
                    egui::Label::new(
                        RichText::new(format!("{path}{tail}"))
                            .font(font)
                            .color(p.dim),
                    )
                    .truncate(),
                )
                .on_hover_text(format!("{}\n{signer}", pr.image));
            });
        }
        ui.add_space(8.0);
        // A bar only when there's more than fits (the fade says so too).
        // Room between the text and the bar, so a long path never touches it.
        ui.spacing_mut().scroll = egui::style::ScrollStyle {
            dormant_handle_opacity: 1.0,
            bar_inner_margin: 12.0,
            bar_width: 6.0,
            ..egui::style::ScrollStyle::solid()
        };
        let view_h = ui.available_height();
        let out = egui::ScrollArea::vertical()
            .auto_shrink([false, false])
            .scroll_bar_visibility(egui::scroll_area::ScrollBarVisibility::VisibleWhenNeeded)
            .show(ui, |ui| {
                // Content y, not screen y: the same at every scroll offset.
                FOLD.with(|f| f.set(Some((ui.min_rect().top(), view_h))));
                // Where the last answer (trusting it, or letting it run) sits.
                let mut last_choice: Option<egui::Rect> = None;
                // What happened, in one sentence, then what it means.
                // Said already by the title and the program's line, unless
                // it adds something ("run by Windows Script Host").
                let exe = a.exe_name();
                if !a.summary.is_empty() && (exe.is_empty() || !a.summary.starts_with(&exe)) {
                    ui.label(&a.summary);
                    ui.add_space(4.0);
                }
                for (ok, line) in app::reassurance(a) {
                    let (ico, c) = if ok {
                        (I_CHECK, p.good)
                    } else {
                        (I_WARN, p.warn)
                    };
                    let text = RichText::new(line);
                    hang(
                        ui,
                        icon(ico, 13.0, c),
                        if ok { text } else { text.color(c) },
                    );
                }
                did(ui, a, p);
                let choices = app::choices(a);
                // Every answer as wide as the panel: none looks lesser by size.
                let w = ui.available_width();
                if !choices.is_empty() {
                    section(ui, "What to do");
                    for c in &choices {
                        let ico = if c.primary { I_BLOCK } else { I_PLAY };
                        // Worded as in the hero.
                        let label = if c.primary {
                            format!("{} (recommended)", c.label)
                        } else {
                            c.label.to_string()
                        };
                        let b = button_w(ui, ico, &label, c.primary, &c.hint, w);
                        if b.clicked() {
                            let args: Vec<&str> = c.args.iter().map(String::as_str).collect();
                            let r = self.shared.run_aba(&args, true);
                            self.act(r, None);
                        }
                        let hint = ui.label(RichText::new(&c.hint).small().color(p.dim));
                        if !c.primary {
                            last_choice = Some(b.rect.union(hint.rect));
                        }
                        ui.add_space(2.0);
                    }
                }
                ui.add_space(4.0);
                if button_w(
                    ui,
                    I_DOC,
                    "Open the full report",
                    choices.is_empty(),
                    "What it took, where it sent it and what to do, in your browser",
                    w,
                )
                .clicked()
                {
                    let r = self
                        .shared
                        .run_aba(&["report", alerts::short_id(&a.id)], false);
                    self.act(r, None);
                }
                if let (true, Some(r)) = (std::mem::take(&mut self.jump), last_choice) {
                    ui.scroll_to_rect(r, Some(egui::Align::Center));
                }
                detail_body(ui, a, p, tc);
                // Room past the end, so the last line clears the fade.
                ui.add_space(48.0);
                FOLD.with(|f| f.set(None));
                last_choice
            });
        let r = out.inner_rect;
        let over = out.content_size.y > r.height() + 1.0;
        ui.data_mut(|m| m.insert_temp(ui.make_persistent_id("detail-bar"), over));
        // More below: the last lines fade out instead of being cut.
        if out.state.clamped_offset().y + r.height() < out.content_size.y - 1.0 {
            let fade =
                egui::Rect::from_min_max(egui::pos2(r.left(), r.bottom() - FADE), r.right_bottom());
            // Clear at the top, nearly opaque halfway, opaque at the bottom.
            let mut mesh = egui::Mesh::default();
            let mid = fade.top() + fade.height() * 0.5;
            for (y, a) in [(fade.top(), 0.0), (mid, 0.9), (fade.bottom(), 1.0)] {
                let c = p.surface.gamma_multiply(a);
                mesh.colored_vertex(egui::pos2(fade.left(), y), c);
                mesh.colored_vertex(egui::pos2(fade.right(), y), c);
            }
            for k in [0, 2] {
                mesh.add_triangle(k, k + 1, k + 2);
                mesh.add_triangle(k + 1, k + 3, k + 2);
            }
            ui.painter().add(Shape::mesh(mesh));
            // An answer out of sight: say so, and take the reader there.
            let options = out.inner.is_some_and(|c| c.bottom() > r.bottom());
            if !options {
                ui.painter().text(
                    egui::pos2(r.right() - 14.0, r.bottom() - 4.0),
                    egui::Align2::RIGHT_BOTTOM,
                    "More below ↓",
                    FontId::proportional(12.0),
                    p.dim,
                );
            }
            if options {
                let at = egui::Rect::from_min_max(
                    egui::pos2(r.left(), r.bottom() - 26.0),
                    egui::pos2(r.right() - 14.0, r.bottom()),
                );
                let link = ui
                    .put(
                        at,
                        egui::Link::new(RichText::new("More options ↓").font(semibold(13.5))),
                    )
                    .on_hover_text("Scroll to the other answers");
                focus_ring(ui, &link, 4);
                if link.clicked() {
                    self.jump = true;
                    ui.ctx().request_repaint();
                }
            }
        }
    }

    fn status_bar(&mut self, ui: &mut Ui, d: &StatusData, b: Badge) {
        let p = Pal::of(ui);
        let mut retry = None;
        // One line, everything on its centre: text, version and the ⋯ button.
        let line = vec2(ui.available_width(), 30.0);
        ui.allocate_ui_with_layout(line, Layout::left_to_right(egui::Align::Center), |ui| {
            ui.set_min_height(line.y);
            match &self.msg {
                Some(m) => {
                    let (ico, c) = if m.ok {
                        (I_INFO, p.dim)
                    } else {
                        (I_WARN, p.warn)
                    };
                    ui.label(icon(ico, 13.0, c));
                    ui.label(RichText::new(&m.text).color(if m.ok { p.text } else { c }));
                    if let Some(args) = m.admin {
                        let r = ui.link(format!("Run `aba {}` as administrator", args.join(" ")));
                        focus_ring(ui, &r, 4);
                        if r.clicked() {
                            retry = Some(args);
                        }
                    }
                }
                None => {
                    let text = if self.shared.demo {
                        "Demo mode: made-up data. Buttons only say what they would do."
                    } else if d.limited {
                        "Showing what any user may see. Details need administrator rights."
                    } else {
                        "Updates every 2 seconds."
                    };
                    let ico = if self.shared.demo { I_INFO } else { I_UPDATE };
                    ui.label(icon(ico, 12.0, p.dim));
                    ui.label(RichText::new(text).small().color(p.dim));
                }
            }
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                // The overflow menu: about, and uninstall (rare, so out of the way).
                let ver = d
                    .state
                    .as_ref()
                    .map(|s| s.service_version.as_str())
                    .filter(|v| !v.is_empty())
                    .unwrap_or("version unknown")
                    .to_string();
                let r = ui
                    .menu_button(icon(I_MORE, 14.0, p.dim), |ui| {
                        ui.label(RichText::new("A Better Antivirus").font(semibold(14.0)));
                        ui.label(RichText::new(&ver).small().color(p.dim));
                        ui.separator();
                        if b != Badge::NotInstalled
                            && ui
                                .button("Uninstall…")
                                .on_hover_text(
                                    "Removes ABA from this PC. It asks before removing anything.",
                                )
                                .clicked()
                        {
                            let r = self.shared.run_aba(&["uninstall"], true);
                            self.act(r, None);
                            ui.close();
                        }
                    })
                    .response
                    .on_hover_text("Settings and more");
                // Screen readers hear its name, not the "⋯" glyph.
                r.widget_info(|| {
                    egui::WidgetInfo::labeled(egui::Role::Button, true, "Settings and more")
                });
                focus_ring(ui, &r, 4);
                ui.label(RichText::new(&ver).small().color(p.dim));
            });
        });
        if let Some(args) = retry {
            let r = self.shared.run_aba(args, true);
            self.act(r, None);
        }
    }
}

/// did: what ABA did about it, near the top (never under the fade).
fn did(ui: &mut Ui, a: &Alert, p: Pal) {
    if !a.actions.is_empty() {
        section(ui, "What we did");
        // Done on one line ("Froze it  Killed it"); failures each on their own.
        ui.horizontal_wrapped(|ui| {
            for r in a.actions.iter().filter(|r| r.ok) {
                ui.label(icon(I_CHECK, 13.0, p.good));
                ui.label(r.action.done(&r.detail));
                ui.add_space(10.0);
            }
        });
        for r in a.actions.iter().filter(|r| !r.ok) {
            hang(
                ui,
                icon(I_CROSS, 13.0, p.bad),
                RichText::new(format!("Couldn't {}: {}", r.action.verb(), r.detail)),
            );
        }
        if a.latency_ms > 0 {
            let when = if a.latency_ms < 1000 {
                format!("Within a split second ({} ms)", a.latency_ms)
            } else {
                format!("{} ms after it opened the decoy", a.latency_ms)
            };
            ui.label(RichText::new(when).small().color(p.dim));
        }
    }
}

fn detail_body(ui: &mut Ui, a: &Alert, p: Pal, tc: Color32) {
    if a.test {
        note(ui, I_INFO, p.info, "This was a test run by `aba test`.");
    }
    if a.learning {
        note(ui, I_INFO, p.warn, "Learning mode: nothing was blocked.");
    }
    if a.status == alerts::STATUS_NOTED {
        note(
            ui,
            I_INFO,
            p.dim,
            "Noted quietly: it looks legitimate, so ABA didn't interrupt you.",
        );
    }
    if !a.baits.is_empty() {
        section(ui, "Decoys opened");
        for h in &a.baits {
            ui.horizontal(|ui| {
                ui.label(icon(I_BAIT, 13.0, tc));
                ui.label(RichText::new(&h.name).font(semibold(14.5)));
            });
            let how = if h.access.is_empty() {
                "opened"
            } else {
                h.access.as_str()
            };
            ui.label(
                RichText::new(format!(
                    "{} by {}",
                    aba::platform::capital(how),
                    a.exe_name()
                ))
                .color(p.dim),
            );
            path_label(ui, &h.path, true);
        }
    }
    if !a.verdict.reasons.is_empty() {
        section(ui, "Why this severity");
        for r in &a.verdict.reasons {
            hang(ui, RichText::new("•").color(tc), RichText::new(r));
        }
    }
    if let Some(pr) = &a.process {
        ui.add_space(8.0);
        egui::CollapsingHeader::new(
            RichText::new("Technical details")
                .font(semibold(13.0))
                .color(p.dim),
        )
        .id_salt(("tech", &a.id))
        .default_open(false)
        .show(ui, |ui| {
            let row = |ui: &mut Ui, k: &str, v: &str, path: bool| {
                ui.horizontal_top(|ui| {
                    ui.allocate_ui(vec2(76.0, 0.0), |ui| {
                        ui.set_min_width(76.0);
                        ui.label(RichText::new(k).color(p.dim));
                    });
                    if path {
                        path_label(ui, v, false);
                    } else {
                        ui.add(egui::Label::new(v).wrap());
                    }
                });
            };
            row(ui, "Alert ID", alerts::short_id(&a.id), false);
            row(ui, "Program", &a.exe_name(), false);
            row(ui, "Process ID", &pr.pid.to_string(), false);
            if !pr.image.is_empty() {
                row(ui, "Path", &pr.image, true);
            }
            row(ui, "Signature", &pr.signature.to_string(), false);
            if let Some(par) = pr.parents.first()
                && !par.exited
            {
                row(ui, "Started by", &par.image, true);
            }
        });
    }
}

/// path_label shows a path that wraps only after a `\`, never inside a name;
/// small paths are dimmed.
fn path_label(ui: &mut Ui, path: &str, small: bool) {
    let dim = Pal::of(ui).dim;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for part in path.split_inclusive('\\') {
            let t = if small {
                RichText::new(part).small().color(dim)
            } else {
                RichText::new(part)
            };
            ui.add(egui::Label::new(t).extend());
        }
    });
}

/// hang: a mark and text that wraps beside it, not under it.
fn hang(ui: &mut Ui, mark: RichText, text: RichText) {
    ui.horizontal_top(|ui| {
        // The mark sits centred on the first line, however small it is.
        let h = ui.text_style_height(&egui::TextStyle::Body);
        ui.add_sized([16.0, h], egui::Label::new(mark));
        ui.add(egui::Label::new(text).wrap());
    });
}

/// fit_end: a path cut from its start ("…\\Downloads\\x.exe") to `max` wide,
/// so the file's name always shows.
fn fit_end(ui: &Ui, path: &str, font: &FontId, max: f32) -> String {
    let width = |t: &str| {
        ui.painter()
            .layout_no_wrap(t.to_string(), font.clone(), Color32::WHITE)
            .size()
            .x
    };
    let parts: Vec<&str> = path.split('\\').collect();
    (0..parts.len())
        .map(|k| match k {
            0 => path.to_string(),
            _ => format!("…\\{}", parts[k..].join("\\")),
        })
        .find(|t| width(t) <= max)
        .unwrap_or_else(|| parts.last().copied().unwrap_or(path).to_string())
}

/// fit_w: text cut to `max` wide, with one "…" (never ".…" or "...").
fn fit_w(ui: &Ui, text: &str, font: &FontId, max: f32) -> String {
    let width = |t: &str| {
        ui.painter()
            .layout_no_wrap(t.to_string(), font.clone(), Color32::WHITE)
            .size()
            .x
    };
    if width(text) <= max {
        return text.to_string();
    }
    // Whole words when there are any; one long name is cut where it must.
    let words = text.contains(' ');
    let mut cut: Vec<char> = text.chars().collect();
    while !cut.is_empty() {
        cut.pop();
        if words && cut.last().is_some_and(|c| *c != ' ') {
            continue;
        }
        let head: String = cut.iter().collect();
        let head = head.trim_end_matches(['.', ' ', '·', ',']);
        let t = format!("{head}…");
        if width(&t) <= max {
            return t;
        }
    }
    "…".into()
}

fn section(ui: &mut Ui, title: &str) {
    let p = Pal::of(ui);
    ui.add_space(12.0);
    // A heading never sits half-faded at the panel's first fold: one that
    // would reach into the fade starts below the fold instead.
    if let Some((top, view_h)) = FOLD.with(|f| f.get()) {
        let y = ui.cursor().top() - top;
        if y + 18.0 > view_h - FADE && y < view_h {
            ui.add_space(view_h - y + 8.0);
        }
    }
    ui.label(
        RichText::new(title.to_uppercase())
            .font(semibold(11.5))
            .color(p.dim)
            .extra_letter_spacing(1.0),
    );
    ui.add_space(2.0);
}

fn note(ui: &mut Ui, ico: &str, c: Color32, text: &str) {
    ui.add_space(6.0);
    Frame::new()
        .fill(c.gamma_multiply(0.12))
        .corner_radius(CornerRadius::same(6))
        .inner_margin(Margin::symmetric(10, 6))
        .show(ui, |ui| {
            hang(ui, icon(ico, 13.0, c), RichText::new(text));
        });
}

fn empty(ui: &mut Ui, ico: &str, c: Color32, title: &str, sub: &str) {
    let p = Pal::of(ui);
    ui.vertical_centered(|ui| {
        ui.add_space(16.0);
        round_icon(ui, ico, c, 48.0);
        ui.label(RichText::new(title).font(semibold(16.0)));
        ui.label(RichText::new(sub).color(p.dim));
        ui.add_space(16.0);
    });
}

fn not_installed(ui: &mut Ui) {
    let p = Pal::of(ui);
    card(ui, |ui| {
        ui.vertical_centered(|ui| {
            ui.add_space(12.0);
            round_icon(ui, I_BAIT, p.accent, 56.0);
            ui.add_space(4.0);
            ui.label(RichText::new("Set up A Better Antivirus").font(semibold(18.0)));
            ui.label(
                RichText::new(
                    "ABA plants fake passwords and wallets that only a stealer would open, and stops whatever opens them.",
                )
                .color(p.dim),
            );
            ui.add_space(12.0);
        });
    });
}

/// figures: one line of chips under the hero, only for what nothing else on
/// the page says; None when there's none, else whether the "on hold" one
/// was clicked (it opens the alert).
fn figures(ui: &mut Ui, d: &StatusData, now: DateTime<Local>) -> Option<bool> {
    let p = Pal::of(ui);
    let st = d.state.as_ref();
    let (healthy, total) = app::bait_counts(st);
    let frozen = st.map_or(0, |s| s.frozen.len());
    let cut = st.map_or(0, |s| s.blocked.len());
    // Programs, not holds: one program is often both frozen and cut off.
    let stopped = match st {
        // shortcut: the public summary has only the two counts, so the overlap
        // is a guess (the larger one); exact with administrator rights.
        Some(_) if d.limited => frozen.max(cut),
        Some(s) => {
            let mut who: Vec<&str> = s.frozen.iter().map(|f| f.image.as_str()).collect();
            who.extend(s.blocked.iter().map(|b| b.path.as_str()));
            who.sort_by_key(|w| w.to_lowercase());
            who.dedup_by(|a, b| a.eq_ignore_ascii_case(b));
            who.len()
        }
        None => 0,
    };
    let iso = st.and_then(|s| s.isolation.as_ref());
    let baits_ok = total > 0 && healthy == total;
    let waiting = app::waiting(d).0 > 0;
    let held: Vec<&str> = [(frozen > 0, "frozen"), (cut > 0, "offline")]
        .into_iter()
        .filter_map(|(on, w)| on.then_some(w))
        .collect();
    let hold = match stopped {
        0 => "None stopped".to_string(),
        n if waiting => format!("{n} on hold"),
        n => format!("{n} stopped"),
    };
    let hold = if held.is_empty() || stopped == 0 {
        hold
    } else {
        format!("{hold} · {}", held.join(", "))
    };
    let items = [
        (
            if baits_ok { I_CHECK } else { I_WARN },
            if baits_ok { p.good } else { p.warn },
            if healthy == total {
                format!("{total} decoys in place")
            } else {
                format!("{healthy} of {total} decoys in place")
            },
            "Fake secrets placed where stealers look. Nothing you use needs them.",
        ),
        (
            I_BLOCK,
            if stopped > 0 { p.info } else { p.dim },
            hold,
            "Programs ABA is holding right now: frozen, or with their internet cut.",
        ),
        match iso {
            Some(i) => (
                I_GLOBE,
                p.bad,
                match i.since {
                    Some(t) => format!("Isolated: network cut since {}", t.format("%H:%M")),
                    None => "Isolated: network cut".into(),
                },
                "ABA cut this PC off the network during an attack.",
            ),
            None => (
                I_CLOCK,
                p.dim,
                st.and_then(|s| s.heartbeat)
                    .map_or("No report yet".into(), |t| {
                        format!("Checked in: {}", app::ago(t, now).to_lowercase())
                    }),
                "When ABA's service last reported in.",
            ),
        },
    ];
    let opens = waiting && !d.limited;
    // Only what the cards and the hero don't say already: decoys not all in
    // place, programs held that the hero isn't about (one waiting alert is),
    // and isolation. (When the service last checked in is in Health.)
    let show = [
        !baits_ok,
        stopped > 0 && app::waiting(d).0 != 1,
        iso.is_some(),
    ];
    if !show.contains(&true) {
        return None;
    }
    let mut open = false;
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
        for (i, (ico, c, text, tip)) in items.iter().enumerate() {
            if !show[i] {
                continue;
            }
            let r = Frame::new()
                .fill(p.surface)
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(14))
                .inner_margin(Margin::symmetric(12, 5))
                .show(ui, |ui| {
                    ui.label(icon(ico, 13.0, *c));
                    ui.label(RichText::new(text).font(semibold(13.5)));
                })
                .response;
            let r = if i == 1 && opens {
                ui.interact(r.rect, ui.make_persistent_id("hold-chip"), Sense::click())
                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                    .on_hover_text("Open the alert waiting for you")
            } else {
                r.on_hover_text(*tip)
            };
            focus_ring(ui, &r, 14);
            open |= r.clicked();
        }
    });
    Some(open)
}

/// The decoys card: every decoy file ABA watches, by name (a count only
/// without administrator rights: the public summary has no names).
/// decoys: the card, `extra` taller than its content (to end level with
/// the card beside it).
/// `short`: one line, the count only (while an alert's panel is open).
fn decoys(ui: &mut Ui, d: &StatusData, extra: f32, short: bool) -> f32 {
    card_m(
        ui,
        if short {
            12
        } else if compact() {
            14
        } else {
            20
        },
        |ui| {
            decoys_body(ui, d, short);
            pad_to(ui, extra)
        },
    )
    .inner
}

fn decoys_body(ui: &mut Ui, d: &StatusData, short: bool) {
    let p = Pal::of(ui);
    let Some(st) = d.state.as_ref() else { return };
    let mut live: Vec<_> = st
        .baits
        .values()
        .filter(|b| b.status != "retired")
        .collect();
    if live.is_empty() {
        return;
    }
    live.sort_by(|a, b| a.name.cmp(&b.name));
    let named = live.iter().all(|b| !b.name.is_empty());
    // Every decoy the listed alerts opened, with what became of it: a waiting
    // one in its severity's colour, the rest neutral. A decoy opened twice
    // shows its waiting alert first, else its newest.
    let mut listed: Vec<&Alert> = d.alerts.iter().collect();
    listed.sort_by_key(|a| a.status != "open");
    let mut hit: Vec<(&str, &'static str, Option<Color32>)> = Vec::new();
    for a in listed {
        let c = (a.status == "open").then(|| p.tier(&a.tier));
        for h in &a.baits {
            if !hit.iter().any(|x| x.0 == h.name) {
                hit.push((h.name.as_str(), app::decoy_outcome(a), c));
            }
        }
    }
    // Opened decoys first, so they're never behind "+N more".
    live.sort_by_key(|b| !hit.iter().any(|h| h.0 == b.name));
    if short {
        let (healthy, total) = app::bait_counts(Some(st));
        let opened = live
            .iter()
            .filter(|b| hit.iter().any(|h| h.0 == b.name))
            .count();
        let line = match (healthy == total, opened) {
            (true, 0) => format!("All {total} in place"),
            (true, _) => format!("{total} in place"),
            (false, _) => format!("{healthy} of {total} in place"),
        };
        // One line, the count said once (no badge beside it).
        ui.horizontal(|ui| {
            card_head(ui, I_BAIT, "Decoys");
            ui.add_space(BADGE_GAP);
            ui.label(RichText::new(line).color(p.dim));
            if opened > 0 {
                ui.label(RichText::new("·").color(p.dim));
                ui.label(RichText::new(format!("{opened} opened")).color(p.dim))
                    .on_hover_text("Decoys opened in the alerts listed");
            }
            // Only what waits for you in its severity's colour.
            let waiting: Vec<Color32> = hit.iter().filter_map(|h| h.2).collect();
            if let Some(&c) = waiting.first() {
                ui.label(RichText::new("·").color(p.dim));
                ui.label(
                    RichText::new(match waiting.len() {
                        1 => "1 needs your decision".to_string(),
                        n => format!("{n} need your decision"),
                    })
                    .color(c),
                );
            }
        });
        return;
    }
    {
        let hidden = |ui: &mut Ui| {
            let mut job = egui::text::LayoutJob::default();
            let mut f = egui::TextFormat::simple(icon_font(10.5), p.dim);
            f.valign = egui::Align::Center;
            job.append(I_LOCK, 0.0, f);
            let mut f = egui::TextFormat::simple(FontId::proportional(DECOY_TEXT), p.text);
            f.valign = egui::Align::Center;
            job.append("Names hidden (needs administrator)", 6.0, f);
            Frame::new()
                .stroke(Stroke::new(1.0, p.border))
                .corner_radius(CornerRadius::same(6))
                .inner_margin(Margin::symmetric(8, 3))
                .show(ui, |ui| {
                    ui.add(egui::Label::new(job).selectable(false));
                })
                .response
                .on_hover_text("Shown after restarting as administrator");
        };
        ui.horizontal(|ui| {
            card_head(ui, I_BAIT, "Decoys");
            count_badge(ui, live.len());
        });
        indented(ui, |ui| {
            ui.add(
                egui::Label::new(
                    // A short window: the first sentence only (both don't fit
                    // at 900x600 without the page scrolling).
                    RichText::new(if compact() {
                        "Fake secrets placed where stealers look."
                    } else {
                        "Fake secrets placed where stealers look. Nothing you use needs them."
                    })
                    .font(FontId::proportional(DECOY_TEXT))
                    .color(p.dim),
                )
                .wrap(),
            );
            if !named {
                ui.add_space(2.0);
                ui.horizontal(hidden);
                return;
            }
            ui.add_space(2.0);
            let key = ui.make_persistent_id("decoys-all");
            let all_rows = ui.data(|m| m.get_temp::<bool>(key)).unwrap_or(false);
            // One row of names in a short window, two otherwise, then "+N more"
            // (which opens the rest).
            let max_rows = match (all_rows, compact()) {
                (true, _) => usize::MAX,
                (false, true) => 1,
                (false, false) => 2,
            };
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing = vec2(6.0, if compact() { 4.0 } else { 6.0 });
                let mut row = 1;
                let mut in_row = 0;
                for (i, b) in live.iter().enumerate() {
                    let ok = b.status == "ok";
                    let opened = hit.iter().find(|h| h.0 == b.name);
                    let c = opened.and_then(|h| h.2);
                    let mut job = egui::text::LayoutJob::default();
                    let mut f = egui::TextFormat::simple(
                        icon_font(10.5),
                        match (ok, c) {
                            (_, Some(c)) => c,
                            (true, None) => p.dim,
                            (false, None) => p.warn,
                        },
                    );
                    f.valign = egui::Align::Center;
                    job.append(if ok { I_BAIT } else { I_WARN }, 0.0, f);
                    let mut f = egui::TextFormat::simple(FontId::proportional(DECOY_TEXT), p.text);
                    f.valign = egui::Align::Center;
                    job.append(&b.name, 6.0, f.clone());
                    if let Some(h) = opened {
                        f.color = c.unwrap_or(p.dim);
                        job.append(&format!(" · {}", h.1), 0.0, f);
                    }
                    let galley = ui.fonts_mut(|f| f.layout_job(job));
                    // A chip never breaks: it moves to the next line whole.
                    let left = live.len() - i - 1;
                    let need = galley.size().x
                        + 18.0
                        + if left > 0 && row >= max_rows {
                            80.0
                        } else {
                            0.0
                        };
                    if in_row > 0 && ui.available_size_before_wrap().x < need {
                        // An opened decoy is never hidden: it takes another row.
                        if row >= max_rows && opened.is_none() {
                            // "+N more" whole: on the next line if not here.
                            ui.style_mut().wrap_mode = Some(egui::TextWrapMode::Extend);
                            if ui.available_size_before_wrap().x < 64.0 {
                                ui.end_row();
                            }
                            let r = ui
                                .link(
                                    RichText::new(format!("+{} more", live.len() - i))
                                        .font(FontId::proportional(DECOY_TEXT)),
                                )
                                .on_hover_text("Show every decoy");
                            focus_ring(ui, &r, 4);
                            if r.clicked() {
                                ui.data_mut(|m| m.insert_temp(key, true));
                            }
                            break;
                        }
                        ui.end_row();
                        row += 1;
                        in_row = 0;
                    }
                    in_row += 1;
                    Frame::new()
                        // The waiting one: bordered like the rest, in its
                        // severity's colour, faintly tinted.
                        .fill(c.map_or(Color32::TRANSPARENT, |c| {
                            c.gamma_multiply(TINT[usize::from(ui.visuals().dark_mode)])
                        }))
                        .stroke(Stroke::new(1.0, c.unwrap_or(p.border)))
                        .corner_radius(CornerRadius::same(6))
                        .inner_margin(Margin::symmetric(8, if compact() { 2 } else { 3 }))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(galley).selectable(false));
                        })
                        .response
                        .on_hover_text(match (ok, opened) {
                            (_, Some(h)) => format!("Opened in a listed alert: {}", h.1),
                            (true, None) => "In place".to_string(),
                            (false, None) => "Missing or changed".to_string(),
                        });
                }
            });
        });
    }
}

/// The health card: each check the service reports, and updates.
/// health: the card, `extra` taller than its content; returns the padding.
/// short: one line, as beside an alert's panel (like the decoys).
fn health(ui: &mut Ui, d: &StatusData, extra: f32, short: bool) -> f32 {
    let p = Pal::of(ui);
    let m = if short {
        12
    } else if compact() {
        14
    } else {
        20
    };
    card_m(ui, m, |ui| {
        let running = d.service == svcctl::State::Running;
        let mut rows: Vec<(bool, String, String, String)> = vec![(
            running,
            "Service".into(),
            d.service.as_str().into(),
            String::new(),
        )];
        let cut = d.state.as_ref().map_or(0, |s| s.blocked.len());
        for h in d
            .state
            .as_ref()
            .map(|s| s.health.as_slice())
            .unwrap_or_default()
        {
            // Plain words in the row; the service's own in its tooltip.
            let (name, detail) = match h.name.as_str() {
                "Baits" => continue,
                "Event log" if h.ok => ("Activity monitor".to_string(), "working".to_string()),
                "Network guard" if h.ok && !h.detail.contains("ISOLATED") => (
                    h.name.clone(),
                    match cut {
                        0 => "ready".into(),
                        1 => "blocking 1 program".into(),
                        n => format!("blocking {n} programs"),
                    },
                ),
                _ => (h.name.clone(), h.detail.clone()),
            };
            rows.push((h.ok, name, detail, h.detail.clone()));
        }
        let bad = rows.iter().filter(|r| !r.0).count();
        let n = rows.len();
        let (ico, c, head) = if bad == 0 {
            (I_CHECK, p.good, format!("All {n} protections working"))
        } else {
            (
                I_WARN,
                p.warn,
                format!("{} of {n} protections working", n - bad),
            )
        };
        let auto = d.cfg.as_ref().is_some_and(|c| c.auto_update);
        if short {
            ui.horizontal(|ui| {
                card_head(ui, I_SHIELD, "Health");
                ui.add_space(BADGE_GAP);
                let c = if bad == 0 { p.dim } else { p.warn };
                ui.label(RichText::new(&head).color(c));
                ui.label(RichText::new("·").color(p.dim));
                ui.label(
                    RichText::new(if auto { "Updates on" } else { "Updates off" }).color(p.dim),
                );
            });
            return 0.0;
        }
        ui.horizontal(|ui| {
            card_head(ui, I_SHIELD, "Health");
        });
        ui.add_space(4.0);
        // The whole line opens the list; it starts open when something's wrong.
        let key = ui.make_persistent_id(("health-open", bad > 0));
        let open = ui.data(|m| m.get_temp::<bool>(key)).unwrap_or(bad > 0);
        let bg = ui.painter().add(Shape::Noop);
        let mut label_x = 0.0;
        let row = ui.horizontal(|ui| {
            lead_icon(ui, icon(ico, 14.0, c));
            label_x = ui
                .label(RichText::new(&head).font(semibold(14.5)))
                .rect
                .left();
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(icon(
                    if open { I_CHEVRON_UP } else { I_CHEVRON_DOWN },
                    12.0,
                    p.dim,
                ));
            });
        });
        let r = ui
            .interact(row.response.rect, key.with("row"), Sense::click())
            .on_hover_cursor(egui::CursorIcon::PointingHand)
            .on_hover_text(if open {
                "Hide the parts"
            } else {
                "Show each part"
            });
        if r.hovered() {
            ui.painter().set(
                bg,
                egui::epaint::RectShape::filled(
                    row.response.rect.expand2(vec2(6.0, 3.0)),
                    CornerRadius::same(6),
                    p.hover,
                ),
            );
        }
        focus_ring(ui, &r, 6);
        if r.clicked() {
            ui.data_mut(|m| m.insert_temp(key, !open));
        }
        // When the service last reported in, under the summary's words.
        let seen = d
            .state
            .as_ref()
            .and_then(|s| s.heartbeat)
            .map_or("Not checked yet".to_string(), |t| {
                format!("Last checked: {}", app::ago(t, Local::now()).to_lowercase())
            });
        ui.horizontal(|ui| {
            ui.add_space((label_x - ui.cursor().left()).max(0.0));
            ui.label(RichText::new(seen).small().color(p.dim))
                .on_hover_text("When ABA's service last reported in.");
        });
        let sp = ui.spacing().item_spacing.y;
        if open {
            ui.spacing_mut().item_spacing.y = 3.0;
            let indent = INDENT;
            for (ok, name, detail, tip) in rows {
                let mut t = egui::text::LayoutJob::default();
                t.append(&name, 0.0, egui::TextFormat::simple(semibold(13.5), p.text));
                if !detail.is_empty() {
                    t.append(
                        &format!("  ·  {detail}"),
                        0.0,
                        egui::TextFormat::simple(FontId::proportional(12.5), p.dim),
                    );
                }
                ui.horizontal(|ui| {
                    ui.add_space(indent);
                    ui.label(icon(
                        if ok { I_CHECK } else { I_CROSS },
                        12.0,
                        if ok { p.good } else { p.bad },
                    ));
                    let r = ui.add(egui::Label::new(t).truncate());
                    if !tip.is_empty() {
                        r.on_hover_text(tip);
                    }
                });
            }
        }
        ui.spacing_mut().item_spacing.y = sp;
        ui.add_space(4.0);
        ui.separator();
        let updated = d
            .state
            .as_ref()
            .and_then(|s| s.update.as_ref())
            .and_then(|u| u.updated_at)
            .filter(|t| Local::now() - *t < chrono::Duration::days(7));
        ui.horizontal(|ui| {
            lead_icon(ui, icon(I_UPDATE, 14.0, if auto { p.good } else { p.dim }));
            ui.label(RichText::new("Automatic updates").font(semibold(14.5)));
            ui.with_layout(Layout::right_to_left(egui::Align::Center), |ui| {
                let text = match (auto, updated) {
                    (true, Some(t)) => {
                        format!("On · updated {}", app::ago(t, Local::now()).to_lowercase())
                    }
                    (true, None) => "On".into(),
                    _ => "Off".into(),
                };
                ui.label(RichText::new(text).color(if auto { p.good } else { p.dim }));
            });
        });

        pad_to(ui, extra)
    })
    .inner
}

/// pad_to: make a card's content about `extra` taller; returns how much
/// taller it really got (spacing included), so the caller can take it off.
fn pad_to(ui: &mut Ui, extra: f32) -> f32 {
    let before = ui.min_rect().bottom();
    // Grow the card itself (plain added space at the very end doesn't).
    if extra > 0.5 {
        ui.expand_to_include_y(before + extra);
    }
    ui.min_rect().bottom() - before
}

#[cfg(test)]
mod tests {
    use super::*;

    /// WCAG relative luminance of an sRGB colour.
    fn lum(c: Color32) -> f64 {
        let ch = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.040_45 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
    }

    fn ratio(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    /// What a tint `c` at `alpha` over `under` looks like (how chips and
    /// round icons are filled).
    fn over(under: Color32, c: Color32, alpha: f32) -> Color32 {
        let m = |u: u8, v: u8| (f32::from(u) * (1.0 - alpha) + f32::from(v) * alpha).round() as u8;
        Color32::from_rgb(
            m(under.r(), c.r()),
            m(under.g(), c.g()),
            m(under.b(), c.b()),
        )
    }

    #[test]
    fn text_and_chips_keep_wcag_aa() {
        for (name, p, tint) in [("dark", DARK, TINT[1]), ("light", LIGHT, TINT[0])] {
            for (what, fg, bg) in [
                ("text on surface", p.text, p.surface),
                ("text on page", p.text, p.bg),
                ("dim on surface", p.dim, p.surface),
                ("dim on page", p.dim, p.bg),
                ("dim on hover", p.dim, p.hover),
                ("text on selected row", p.text, p.selected),
                ("primary button label", p.on_accent, p.fill),
                // Muted body text ("Read by …", hints), on the panel and cards.
                ("secondary body text", p.dim, p.surface),
                ("secondary body text on a row", p.dim, p.selected),
            ] {
                let r = ratio(fg, bg);
                assert!(r >= 4.5, "{name}: {what} is {r:.2}:1");
            }
            for (what, c) in [
                ("good", p.good),
                ("warn", p.warn),
                ("bad", p.bad),
                ("info", p.info),
                ("dim", p.dim),
            ] {
                for under in [p.surface, p.selected] {
                    let r = ratio(c, over(under, c, tint));
                    assert!(r >= 4.5, "{name}: {what} chip is {r:.2}:1");
                }
                let r = ratio(c, p.surface);
                assert!(r >= 4.5, "{name}: {what} text is {r:.2}:1");
            }
        }
    }

    #[test]
    fn dark_tier_chips_read() {
        // The alert rows' "Critical" and "Info" chips, as drawn in dark mode.
        for t in [aba::config::TIER_CRITICAL, aba::config::TIER_INFO] {
            let c = DARK.tier(&t);
            for under in [DARK.surface, DARK.selected, DARK.hover] {
                let r = ratio(c, over(under, c, TINT[1]));
                assert!(r >= 4.5, "dark {} chip is {r:.2}:1", t.as_str());
            }
        }
    }

    #[test]
    fn dark_grey_pills_read() {
        // "Names hidden (needs administrator)" and the count badges, in dark.
        for under in [DARK.surface, DARK.selected, DARK.hover] {
            let r = ratio(DARK.dim, over(under, DARK.dim, TINT[1]));
            assert!(r >= 4.5, "dark grey pill is {r:.2}:1");
        }
    }

    #[test]
    fn light_waiting_chips_read() {
        // A waiting alert's state chip, in its severity's colour, in light.
        for t in [
            aba::config::TIER_CRITICAL,
            aba::config::TIER_WARN,
            aba::config::TIER_INFO,
        ] {
            let c = LIGHT.tier(&t);
            for under in [LIGHT.surface, LIGHT.selected, LIGHT.hover] {
                let r = ratio(c, over(under, c, TINT[0]));
                assert!(r >= 4.5, "light {} chip is {r:.2}:1", t.as_str());
            }
        }
    }

    #[test]
    fn light_grey_badges_read() {
        // The grey count badges ("3", "9") and chips ("Names hidden ..."):
        // dim text on its own light tint, over every card background.
        for under in [LIGHT.surface, LIGHT.selected, LIGHT.hover] {
            let r = ratio(LIGHT.dim, over(under, LIGHT.dim, TINT[0]));
            assert!(r >= 4.5, "light grey badge is {r:.2}:1");
        }
    }
}
