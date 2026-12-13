//! The look: the two palettes, fonts from Windows' own folder, the screen's
//! geometry (laid out on a 1600×1000 canvas and scaled to the window), and
//! the few widgets every screen uses, drawn by hand.

use std::collections::BTreeMap;
use std::sync::Arc;

use eframe::egui::{
    self, Align2, Color32, CornerRadius, CursorIcon, FontFamily, FontId, Id, Pos2, Rect, Response,
    Sense, Shape, Stroke, StrokeKind, Ui, Vec2, pos2, text::LayoutJob, vec2,
};

/// The colours of one theme. Text colours keep WCAG AA (4.5:1) on `card`
/// and `bg` (see the tests).
#[derive(Clone, Copy)]
pub struct Pal {
    pub dark: bool,
    pub bg: Color32,
    pub side: Color32,
    pub card: Color32,
    pub raised: Color32,
    pub border: Color32,
    pub text: Color32,
    pub dim: Color32,
    pub green: Color32,
    pub green_fill: Color32,
    pub on_green: Color32,
    pub ice: Color32,
    pub red: Color32,
    pub red_fill: Color32,
    pub amber: Color32,
    pub amber_fill: Color32,
    pub link: Color32,
    /// The background art's lines and glows.
    pub art: Color32,
}

pub const DARK: Pal = Pal {
    dark: true,
    bg: Color32::from_rgb(0x07, 0x0a, 0x09),
    side: Color32::from_rgb(0x12, 0x18, 0x15),
    card: Color32::from_rgb(0x14, 0x1a, 0x17),
    raised: Color32::from_rgb(0x1d, 0x25, 0x21),
    border: Color32::from_rgb(0x26, 0x30, 0x2b),
    text: Color32::from_rgb(0xee, 0xf2, 0xef),
    dim: Color32::from_rgb(0xa3, 0xae, 0xa8),
    green: Color32::from_rgb(0x4a, 0xde, 0x80),
    green_fill: Color32::from_rgb(0x3b, 0xc9, 0x77),
    on_green: Color32::from_rgb(0x05, 0x1c, 0x0e),
    ice: Color32::from_rgb(0x8c, 0xcf, 0xff),
    red: Color32::from_rgb(0xff, 0x6b, 0x5e),
    red_fill: Color32::from_rgb(0xe2, 0x3b, 0x2e),
    amber: Color32::from_rgb(0xf5, 0xbd, 0x4f),
    amber_fill: Color32::from_rgb(0xf2, 0xb8, 0x3a),
    link: Color32::from_rgb(0x6c, 0xb4, 0xff),
    art: Color32::from_rgb(0x3d, 0xd6, 0x80),
};

pub const LIGHT: Pal = Pal {
    dark: false,
    bg: Color32::from_rgb(0xee, 0xf2, 0xef),
    side: Color32::from_rgb(0xe2, 0xe8, 0xe4),
    card: Color32::from_rgb(0xff, 0xff, 0xff),
    raised: Color32::from_rgb(0xf2, 0xf5, 0xf3),
    border: Color32::from_rgb(0xd5, 0xdd, 0xd8),
    text: Color32::from_rgb(0x12, 0x18, 0x15),
    dim: Color32::from_rgb(0x4b, 0x56, 0x50),
    green: Color32::from_rgb(0x0e, 0x7a, 0x3c),
    green_fill: Color32::from_rgb(0x11, 0x79, 0x3b),
    on_green: Color32::WHITE,
    ice: Color32::from_rgb(0x15, 0x63, 0xa8),
    red: Color32::from_rgb(0xb4, 0x23, 0x1a),
    red_fill: Color32::from_rgb(0xd6, 0x36, 0x2a),
    amber: Color32::from_rgb(0x85, 0x55, 0x00),
    amber_fill: Color32::from_rgb(0xf2, 0xb8, 0x3a),
    link: Color32::from_rgb(0x0a, 0x5c, 0xc8),
    art: Color32::from_rgb(0x1f, 0x9d, 0x58),
};

impl Pal {
    pub fn of(ui: &Ui) -> Pal {
        if ui.visuals().dark_mode { DARK } else { LIGHT }
    }
}

// Segoe Fluent Icons / Segoe MDL2 Assets code points.
pub const I_HOME: &str = "\u{E80F}";
pub const I_HISTORY: &str = "\u{E81C}";
pub const I_KEY: &str = "\u{E8D7}";
pub const I_SHIELD: &str = "\u{EA18}";
pub const I_SETTINGS: &str = "\u{E713}";
pub const I_DOC: &str = "\u{E8A5}";
pub const I_SEND: &str = "\u{E724}";
pub const I_CHAT: &str = "\u{E8BD}";
pub const I_CARD: &str = "\u{E8C7}";
pub const I_GLOBE: &str = "\u{E774}";
pub const I_FOLDER: &str = "\u{E8B7}";
pub const I_EYE: &str = "\u{E7B3}";
pub const I_CROSS: &str = "\u{E711}";
pub const I_CHEVRON: &str = "\u{E76C}";
pub const I_BACK: &str = "\u{E76B}";
pub const I_COPY: &str = "\u{E8C8}";
pub const I_SAVE: &str = "\u{E896}";
pub const I_CODE: &str = "\u{E943}";
pub const I_REFRESH: &str = "\u{E72C}";
pub const I_PASTE: &str = "\u{E77F}";
pub const I_UP: &str = "\u{E74A}";
pub const I_ADMIN: &str = "\u{E7EF}";
pub const I_CHECK: &str = "\u{E73E}";
pub const I_WARN: &str = "\u{E7BA}";
pub const I_PHONE: &str = "\u{E8EA}";
pub const I_DELETE: &str = "\u{E74D}";
pub const I_APP: &str = "\u{E737}";

pub fn font(size: f32) -> FontId {
    FontId::proportional(size)
}
pub fn semibold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("semibold".into()))
}
pub fn bold(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("bold".into()))
}
pub fn icons(size: f32) -> FontId {
    FontId::new(size, FontFamily::Name("icons".into()))
}
pub fn mono(size: f32) -> FontId {
    FontId::monospace(size)
}

/// Loads Segoe UI, its semibold and bold, Consolas and the icon font from
/// Windows' fonts folder (egui's own fonts stay as the fallback, so a
/// missing file only looks plainer). Nothing is bundled.
pub fn install_fonts(ctx: &egui::Context) {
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
    for fam in ["semibold", "bold", "icons"] {
        defs.families
            .insert(FontFamily::Name(fam.into()), base.clone());
    }
    for (key, files, family) in [
        ("icons", &["SegoeIcons.ttf", "segmdl2.ttf"][..], "icons"),
        ("segoe", &["SegUIVar.ttf", "segoeui.ttf"][..], ""),
        ("segoe-sb", &["seguisb.ttf"][..], "semibold"),
        ("segoe-b", &["segoeuib.ttf"][..], "bold"),
        ("consolas", &["consola.ttf"][..], "mono"),
    ] {
        let Some(b) = read(files) else { continue };
        defs.font_data
            .insert(key.into(), Arc::new(egui::FontData::from_owned(b)));
        let fam = match family {
            "" => FontFamily::Proportional,
            "mono" => FontFamily::Monospace,
            f => FontFamily::Name(f.into()),
        };
        defs.families.entry(fam).or_default().insert(0, key.into());
    }
    ctx.set_fonts(defs);
}

pub fn visuals(p: Pal) -> egui::Visuals {
    let mut v = if p.dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    v.panel_fill = p.bg;
    v.window_fill = p.card;
    v.extreme_bg_color = p.bg;
    v.faint_bg_color = p.raised;
    v.selection.bg_fill = p.link.gamma_multiply(0.35);
    v.selection.stroke = Stroke::new(2.0, p.link);
    v.hyperlink_color = p.link;
    v.widgets.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    v
}

pub fn style(ctx: &egui::Context) {
    ctx.set_visuals_of(egui::Theme::Dark, visuals(DARK));
    ctx.set_visuals_of(egui::Theme::Light, visuals(LIGHT));
    ctx.all_styles_mut(|s| {
        let mut ts = BTreeMap::new();
        ts.insert(egui::TextStyle::Body, font(15.0));
        ts.insert(egui::TextStyle::Button, font(15.0));
        ts.insert(egui::TextStyle::Small, font(13.0));
        ts.insert(egui::TextStyle::Heading, semibold(20.0));
        ts.insert(egui::TextStyle::Monospace, mono(13.0));
        s.text_styles = ts;
    });
}

/// G maps the 1600×1000 canvas the screens are laid out on to the window:
/// one scale for everything, the left part anchored left and the right
/// column right, the top part to the top and the bottom bars to the bottom.
#[derive(Clone, Copy)]
pub struct G {
    pub area: Rect,
    pub s: f32,
}

/// Canvas x past which a point belongs to the right column.
const RIGHT_FROM: f32 = 1170.0;
/// Canvas y past which a point belongs to the bottom bars.
const BOTTOM_FROM: f32 = 740.0;

impl G {
    pub fn new(area: Rect) -> G {
        let s = (area.width() / 1600.0).min(area.height() / 1000.0);
        G { area, s }
    }
    pub fn x(&self, x: f32) -> f32 {
        if x >= RIGHT_FROM {
            self.area.right() - (1600.0 - x) * self.s
        } else {
            self.area.left() + x * self.s
        }
    }
    pub fn y(&self, y: f32) -> f32 {
        if y >= BOTTOM_FROM {
            self.area.bottom() - (1000.0 - y) * self.s
        } else {
            self.area.top() + y * self.s
        }
    }
    /// Left-anchored, whatever the x.
    pub fn xl(&self, x: f32) -> f32 {
        self.area.left() + x * self.s
    }
    /// Top-anchored, whatever the y.
    pub fn yt(&self, y: f32) -> f32 {
        self.area.top() + y * self.s
    }
    pub fn p(&self, x: f32, y: f32) -> Pos2 {
        pos2(self.x(x), self.y(y))
    }
    pub fn r(&self, x0: f32, y0: f32, x1: f32, y1: f32) -> Rect {
        Rect::from_min_max(self.p(x0, y0), self.p(x1, y1))
    }
    /// A length (a size, a radius, a font size).
    pub fn l(&self, v: f32) -> f32 {
        v * self.s
    }
    pub fn cr(&self, v: f32) -> CornerRadius {
        CornerRadius::same((v * self.s).round().clamp(0.0, 255.0) as u8)
    }
}

/// text: one line at pos, anchored as `a`; the rect it took.
pub fn text(ui: &Ui, pos: Pos2, a: Align2, s: &str, f: FontId, c: Color32) -> Rect {
    ui.painter().text(pos, a, s, f, c)
}

/// wrapped: text wrapped to `w`, top-left at pos; its height.
pub fn wrapped(ui: &Ui, pos: Pos2, s: &str, f: FontId, c: Color32, w: f32) -> f32 {
    let g = ui.painter().layout(s.to_string(), f, c, w);
    let h = g.size().y;
    ui.painter().galley(pos, g, c);
    h
}

/// rich: runs of (text, font, colour) as one paragraph wrapped to `w`; its
/// size. `line` is the line height (0: the font's own).
pub fn rich(ui: &Ui, pos: Pos2, runs: &[(&str, FontId, Color32)], w: f32, line: f32) -> Vec2 {
    let mut job = LayoutJob::default();
    for (t, f, c) in runs {
        job.append(
            t,
            0.0,
            egui::TextFormat {
                font_id: f.clone(),
                color: *c,
                line_height: (line > 0.0).then_some(line),
                ..Default::default()
            },
        );
    }
    job.wrap.max_width = w;
    let g = ui.painter().layout_job(job);
    let size = g.size();
    ui.painter().galley(pos, g, Color32::WHITE);
    size
}

/// fit: s cut with "…" to fit w.
pub fn fit(ui: &Ui, s: &str, f: &FontId, w: f32) -> String {
    let width = |t: &str| {
        ui.painter()
            .layout_no_wrap(t.to_string(), f.clone(), Color32::WHITE)
            .size()
            .x
    };
    if width(s) <= w {
        return s.to_string();
    }
    let chars: Vec<char> = s.chars().collect();
    let mut n = chars.len();
    while n > 0 {
        n -= 1;
        let t: String = chars[..n].iter().collect::<String>() + "…";
        if width(&t) <= w {
            return t;
        }
    }
    "…".into()
}

/// card: a rounded panel.
pub fn card(ui: &Ui, r: Rect, rad: CornerRadius, p: Pal) {
    ui.painter().rect(
        r,
        rad,
        p.card,
        Stroke::new(1.0, p.border),
        StrokeKind::Inside,
    );
}

/// glyph: an icon centred on c.
pub fn glyph(ui: &Ui, c: Pos2, ico: &str, size: f32, col: Color32) {
    ui.painter()
        .text(c, Align2::CENTER_CENTER, ico, icons(size), col);
}

/// tile: a rounded square with an icon in it.
pub fn tile(ui: &Ui, r: Rect, ico: &str, fill: Color32, fg: Color32) {
    let rad = CornerRadius::same((r.width() * 0.28) as u8);
    ui.painter().rect_filled(r, rad, fill);
    glyph(ui, r.center(), ico, r.width() * 0.46, fg);
}

/// How a button looks.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Red, the recommended answer to a catch.
    Danger,
    /// Filled with the raised colour.
    Plain,
    /// Just an outline.
    Ghost,
    /// The amber round play button.
    Amber,
}

/// hit: a clickable area with the pointer hand, a focus ring and its name
/// for screen readers.
pub fn hit(ui: &Ui, r: Rect, id: Id, label: &str, rad: CornerRadius) -> Response {
    let resp = ui
        .interact(r, id, Sense::click())
        .on_hover_cursor(CursorIcon::PointingHand);
    let l = label.to_string();
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::Role::Button, true, &l));
    if resp.has_focus() {
        let p = Pal::of(ui);
        ui.painter().rect_stroke(
            r.expand(3.0),
            rad,
            Stroke::new(2.0, p.link),
            StrokeKind::Outside,
        );
    }
    resp
}

/// button: label (and an icon before it, and a small line under it) in r.
#[allow(clippy::too_many_arguments)]
pub fn button(
    ui: &Ui,
    g: &G,
    r: Rect,
    id: &str,
    ico: &str,
    label: &str,
    sub: &str,
    kind: Kind,
    size: f32,
) -> Response {
    let p = Pal::of(ui);
    let rad = g.cr(if kind == Kind::Amber { 999.0 } else { 16.0 });
    let resp = hit(ui, r, Id::unique(id), label, rad);
    let hov = resp.hovered();
    let (fill, fg, stroke) = match kind {
        Kind::Danger => (
            if hov {
                p.red_fill.gamma_multiply(1.12)
            } else {
                p.red_fill
            },
            Color32::WHITE,
            Stroke::NONE,
        ),
        Kind::Plain => (
            if hov { p.border } else { p.raised },
            p.text,
            Stroke::new(1.0, p.border),
        ),
        Kind::Ghost => (
            if hov { p.raised } else { Color32::TRANSPARENT },
            p.text,
            Stroke::new(1.0, p.border),
        ),
        Kind::Amber => (
            if hov {
                p.amber_fill.gamma_multiply(1.1)
            } else {
                p.amber_fill
            },
            Color32::from_rgb(0x2a, 0x1c, 0x00),
            Stroke::NONE,
        ),
    };
    if kind == Kind::Danger && p.dark {
        // A soft red glow under it.
        glow(
            ui.painter(),
            r.center() + vec2(0.0, r.height() * 0.25),
            r.height() * 0.9,
            p.red_fill,
            0.3,
        );
    }
    ui.painter().rect(r, rad, fill, stroke, StrokeKind::Inside);
    let f = semibold(g.l(size));
    let lw = ui
        .painter()
        .layout_no_wrap(label.to_string(), f.clone(), fg)
        .size()
        .x;
    let iw = if ico.is_empty() {
        0.0
    } else {
        g.l(size) * 1.0 + g.l(10.0)
    };
    let x0 = r.center().x - (lw + iw) / 2.0;
    if !ico.is_empty() {
        glyph(
            ui,
            pos2(x0 + g.l(size) * 0.5, r.center().y),
            ico,
            g.l(size * 0.95),
            fg,
        );
    }
    if sub.is_empty() {
        text(
            ui,
            pos2(x0 + iw, r.center().y),
            Align2::LEFT_CENTER,
            label,
            f,
            fg,
        );
    } else {
        text(
            ui,
            pos2(x0 + iw, r.center().y + g.l(2.0)),
            Align2::LEFT_BOTTOM,
            label,
            f,
            fg,
        );
        text(
            ui,
            pos2(x0 + iw, r.center().y + g.l(4.0)),
            Align2::LEFT_TOP,
            sub,
            font(g.l(13.0)),
            fg.gamma_multiply(0.9),
        );
    }
    resp
}

/// link: blue text with a chevron after it, anchored as `a` at pos.
pub fn link(ui: &Ui, g: &G, pos: Pos2, a: Align2, id: &str, label: &str, size: f32) -> Response {
    let p = Pal::of(ui);
    let f = font(g.l(size));
    let w = ui
        .painter()
        .layout_no_wrap(label.to_string(), f.clone(), p.link)
        .size()
        .x
        + g.l(size * 1.3);
    let h = g.l(size * 1.6);
    let r = a.anchor_size(pos, vec2(w, h));
    let resp = hit(ui, r, Id::unique(id), label, g.cr(6.0));
    let c = if resp.hovered() {
        p.link.gamma_multiply(1.2)
    } else {
        p.link
    };
    text(ui, r.left_center(), Align2::LEFT_CENTER, label, f, c);
    glyph(
        ui,
        pos2(r.right() - g.l(size * 0.5), r.center().y + g.l(1.0)),
        I_CHEVRON,
        g.l(size * 0.7),
        c,
    );
    resp
}

/// switch: an on/off toggle in r; clicked when it should flip.
pub fn switch(ui: &Ui, r: Rect, id: &str, label: &str, on: Option<bool>) -> Response {
    let p = Pal::of(ui);
    let rad = CornerRadius::same((r.height() / 2.0) as u8);
    let resp = hit(ui, r, Id::unique(id), label, rad);
    let (fill, knob_x) = match on {
        Some(true) => (p.green_fill, r.right() - r.height() / 2.0),
        Some(false) => (p.border, r.left() + r.height() / 2.0),
        None => (p.raised, r.center().x),
    };
    ui.painter().rect_filled(r, rad, fill);
    ui.painter().circle_filled(
        pos2(knob_x, r.center().y),
        r.height() * 0.36,
        if on.is_some() { Color32::WHITE } else { p.dim },
    );
    resp
}

/// glow: a soft radial blob of colour c, `a` opaque at its centre (egui
/// has no blur; a fan of triangles fading out does).
pub fn glow(pt: &egui::Painter, c: Pos2, r: f32, col: Color32, a: f32) {
    let mut m = egui::epaint::Mesh::default();
    let inner = col.gamma_multiply(a);
    m.colored_vertex(c, inner);
    const N: u32 = 28;
    for i in 0..N {
        let t = i as f32 / N as f32 * std::f32::consts::TAU;
        m.colored_vertex(c + vec2(t.cos(), t.sin()) * r, Color32::TRANSPARENT);
    }
    for i in 0..N {
        m.add_triangle(0, 1 + i, 1 + (i + 1) % N);
    }
    pt.add(Shape::mesh(m));
}

/// vgrad: a rectangle fading from `top` to `bottom` colour.
pub fn vgrad(ui: &Ui, r: Rect, top: Color32, bottom: Color32) {
    let mut m = egui::epaint::Mesh::default();
    m.colored_vertex(r.left_top(), top);
    m.colored_vertex(r.right_top(), top);
    m.colored_vertex(r.right_bottom(), bottom);
    m.colored_vertex(r.left_bottom(), bottom);
    m.add_triangle(0, 1, 2);
    m.add_triangle(0, 2, 3);
    ui.painter().add(Shape::mesh(m));
}

/// hgrad: the same from left to right.
pub fn hgrad(ui: &Ui, r: Rect, left: Color32, right: Color32) {
    let mut m = egui::epaint::Mesh::default();
    m.colored_vertex(r.left_top(), left);
    m.colored_vertex(r.right_top(), right);
    m.colored_vertex(r.right_bottom(), right);
    m.colored_vertex(r.left_bottom(), left);
    m.add_triangle(0, 1, 2);
    m.add_triangle(0, 2, 3);
    ui.painter().add(Shape::mesh(m));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lum(c: Color32) -> f64 {
        let f = |v: u8| {
            let v = f64::from(v) / 255.0;
            if v <= 0.03928 {
                v / 12.92
            } else {
                ((v + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
    }

    fn ratio(a: Color32, b: Color32) -> f64 {
        let (x, y) = (lum(a), lum(b));
        (x.max(y) + 0.05) / (x.min(y) + 0.05)
    }

    #[test]
    fn text_colours_keep_wcag_aa() {
        for p in [DARK, LIGHT] {
            for under in [p.bg, p.card, p.raised] {
                for (name, c) in [
                    ("text", p.text),
                    ("dim", p.dim),
                    ("green", p.green),
                    ("ice", p.ice),
                    ("red", p.red),
                    ("amber", p.amber),
                    ("link", p.link),
                ] {
                    let r = ratio(c, under);
                    assert!(r >= 4.5, "{name} on {under:?} (dark={}): {r:.2}", p.dark);
                }
            }
            // Labels on the filled buttons.
            assert!(ratio(Color32::WHITE, p.red_fill) >= 4.0, "kill button");
            assert!(ratio(p.on_green, p.green_fill) >= 4.5, "baits tile");
        }
    }

    #[test]
    fn canvas_anchors_left_and_right() {
        let g = G::new(Rect::from_min_size(Pos2::ZERO, vec2(2000.0, 1000.0)));
        assert_eq!(g.s, 1.0);
        assert_eq!(g.x(100.0), 100.0);
        // The right column keeps to the right edge of a wider window.
        assert_eq!(g.x(1568.0), 1968.0);
        let h = G::new(Rect::from_min_size(Pos2::ZERO, vec2(1280.0, 800.0)));
        assert!((h.s - 0.8).abs() < 1e-6);
        assert!((h.y(970.0) - 776.0).abs() < 1e-3);
    }
}
