//! The pictures, all drawn here from lines, dots and gradients: the bait
//! network behind Home, the block of ice a frozen program is held in, the
//! protection dial and a snowflake. Nothing is an image file.

use std::f32::consts::{PI, TAU};

use eframe::egui::{Color32, CornerRadius, Pos2, Rect, Shape, Stroke, Ui, pos2, vec2};

use super::kit::{Pal, glow, glyph};

/// A number from 0 to 1 that's always the same for the same seed.
pub fn hash(i: u32) -> f32 {
    let mut x = i.wrapping_mul(0x9E37_79B9) ^ 0x85EB_CA6B;
    x ^= x >> 15;
    x = x.wrapping_mul(0x2C1B_3C6D);
    x ^= x >> 12;
    (x % 10_000) as f32 / 10_000.0
}

/// A point on the network's tilted plane: `r` out from its centre at angle
/// `a`, squashed into perspective.
fn plane(c: Pos2, r: f32, a: f32) -> Pos2 {
    pos2(c.x + r * a.cos(), c.y + r * a.sin() * 0.42)
}

/// network: the bait network, a tilted web of rings and spokes around a
/// glowing core, with pins standing up from some of its nodes. `tint`
/// colours it (green when protected, ice blue when something is frozen).
pub fn network(ui: &Ui, clip: Rect, c: Pos2, radius: f32, tint: Color32, t: f32, p: Pal) {
    let pt = &ui.painter().with_clip_rect(clip.intersect(ui.clip_rect()));
    let line_a = if p.dark { 0.22 } else { 0.30 };
    let line = Stroke::new(1.0, tint.gamma_multiply(line_a));
    let faint = Stroke::new(1.0, tint.gamma_multiply(line_a * 0.55));
    const RINGS: usize = 6;
    const SPOKES: usize = 18;
    // Rings.
    for k in 1..=RINGS {
        let r = radius * k as f32 / RINGS as f32;
        let pts: Vec<Pos2> = (0..=64)
            .map(|i| plane(c, r, i as f32 / 64.0 * TAU))
            .collect();
        pt.add(Shape::line(pts, if k % 2 == 0 { line } else { faint }));
    }
    // Spokes, and the nodes where they cross the rings (nudged a little).
    let mut nodes = Vec::new();
    for s in 0..SPOKES {
        let a = s as f32 / SPOKES as f32 * TAU + 0.11;
        pt.line_segment(
            [plane(c, radius * 0.18, a), plane(c, radius * 1.05, a)],
            faint,
        );
        for k in 2..=RINGS {
            let seed = (s * 31 + k * 7) as u32;
            let r = radius * (k as f32 - 0.3 + hash(seed) * 0.6) / RINGS as f32;
            let a2 = a + (hash(seed + 1) - 0.5) * 0.18;
            nodes.push(plane(c, r, a2));
        }
    }
    // A web between near nodes.
    for (i, a) in nodes.iter().enumerate() {
        for b in nodes.iter().skip(i + 1) {
            let d = a.distance(*b);
            if d < radius * 0.2 && hash(i as u32 * 13 + (d as u32)) < 0.45 {
                pt.line_segment([*a, *b], faint);
            }
        }
    }
    for (i, n) in nodes.iter().enumerate() {
        let big = hash(i as u32 * 5 + 3) > 0.8;
        if big && p.dark {
            glow(pt, *n, radius * 0.035, tint, 0.5);
        }
        pt.circle_filled(*n, if big { 2.6 } else { 1.6 }, tint.gamma_multiply(0.85));
    }
    // Pins: a stem up from a node, a ring around its foot, a bright head.
    let tall = radius * 0.16;
    for (i, n) in nodes.iter().enumerate() {
        // Only pins that stand clear of the top of the picture.
        if hash(i as u32 * 17 + 1) < 0.84 || n.y - tall - radius * 0.07 < clip.top() {
            continue;
        }
        let pulse = 0.75 + 0.25 * ((t * 1.3 + i as f32).sin() * 0.5 + 0.5);
        let ring: Vec<Pos2> = (0..=32)
            .map(|j| {
                let a = j as f32 / 32.0 * TAU;
                pos2(
                    n.x + radius * 0.06 * a.cos(),
                    n.y + radius * 0.025 * a.sin(),
                )
            })
            .collect();
        pt.add(Shape::line(ring, line));
        let head = *n - vec2(0.0, tall);
        pt.line_segment([*n, head], Stroke::new(1.2, tint.gamma_multiply(0.6)));
        if p.dark {
            glow(pt, head, radius * 0.07, tint, 0.55 * pulse);
        }
        pt.circle_filled(head, 4.0, tint);
        pt.circle_filled(head, 1.8, Color32::WHITE.gamma_multiply(0.9));
    }
    // The core: a globe of light at the centre.
    let core = radius * 0.13;
    if p.dark {
        glow(pt, c, core * 3.2, tint, 0.45);
    }
    pt.circle_filled(
        c,
        core,
        tint.gamma_multiply(if p.dark { 0.18 } else { 0.12 }),
    );
    let ring = Stroke::new(1.5, tint.gamma_multiply(0.8));
    pt.circle_stroke(c, core, ring);
    for k in [0.45f32, 0.8] {
        let pts: Vec<Pos2> = (0..=48)
            .map(|i| {
                let a = i as f32 / 48.0 * TAU;
                pos2(c.x + core * k * a.cos(), c.y + core * a.sin())
            })
            .collect();
        pt.add(Shape::line(
            pts,
            Stroke::new(1.0, tint.gamma_multiply(0.55)),
        ));
    }
    pt.line_segment(
        [c - vec2(core, 0.0), c + vec2(core, 0.0)],
        Stroke::new(1.0, tint.gamma_multiply(0.55)),
    );
    // Rays out of the core, in the plane.
    for i in 0..24 {
        let a = i as f32 / 24.0 * TAU;
        pt.line_segment(
            [plane(c, core * 1.05, a), plane(c, core * 2.2, a)],
            Stroke::new(1.0, tint.gamma_multiply(0.18)),
        );
    }
}

/// ice: a block of ice (a rounded cube seen from a little above) with a red
/// sliders: the settings mark, two sliders with their knobs. `r` is half
/// the width; `bg` fills the knobs over the line.
pub fn sliders(ui: &Ui, c: Pos2, r: f32, col: Color32, bg: Color32) {
    let pt = ui.painter();
    let s = Stroke::new((r * 0.13).max(1.2), col);
    for (dy, kx) in [(-0.45, 0.35), (0.45, -0.35)] {
        let y = c.y + r * dy;
        pt.line_segment([pos2(c.x - r, y), pos2(c.x + r, y)], s);
        let k = pos2(c.x + r * kx, y);
        pt.circle_filled(k, r * 0.28, bg);
        pt.circle_stroke(k, r * 0.28, s);
    }
}

/// threat: the caught program's mark, small: a red core with spikes, the
/// same thing the ice block holds. `r` is the reach of the spikes.
pub fn threat(ui: &Ui, c: Pos2, r: f32) {
    let pt = ui.painter();
    let red = Color32::from_rgb(0xff, 0x4d, 0x4d);
    glow(pt, c, r * 1.4, red, 0.35);
    for i in 0..10 {
        let a = i as f32 / 10.0 * TAU + 0.2;
        let q = c + vec2(a.cos(), a.sin()) * r;
        pt.line_segment([c, q], Stroke::new((r * 0.12).max(1.0), red));
        pt.circle_filled(q, r * 0.17, Color32::from_rgb(0xff, 0x8a, 0x7a));
    }
    pt.circle_filled(c, r * 0.52, Color32::from_rgb(0xe0, 0x2b, 0x2b));
    pt.circle_filled(
        c - vec2(r * 0.15, r * 0.15),
        r * 0.14,
        red.gamma_multiply(0.6),
    );
}

/// core pulsing inside: what ABA holds frozen. `size` is the front face's
/// width; t animates the core.
pub fn ice(ui: &Ui, c: Pos2, size: f32, t: f32, p: Pal) {
    let pt = ui.painter();
    let h = size;
    let d = size * 0.28; // depth of the top and side faces
    let front = Rect::from_center_size(c + vec2(-d * 0.35, d * 0.35), vec2(h, h));
    let iceblue = if p.dark {
        Color32::from_rgb(0xb8, 0xdc, 0xf5)
    } else {
        Color32::from_rgb(0x7f, 0xb8, 0xe0)
    };
    if p.dark {
        glow(pt, c, size * 1.1, iceblue, 0.18);
    }
    // Top and right faces.
    let tl = front.left_top();
    let tr = front.right_top();
    let br = front.right_bottom();
    let up = vec2(d, -d);
    pt.add(Shape::convex_polygon(
        vec![tl, tl + up, tr + up, tr],
        iceblue.gamma_multiply(0.55),
        Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.5)),
    ));
    pt.add(Shape::convex_polygon(
        vec![tr, tr + up, br + up, br],
        iceblue.gamma_multiply(0.32),
        Stroke::new(1.0, Color32::WHITE.gamma_multiply(0.35)),
    ));
    // The core, behind the frosted front.
    let pulse = 0.8 + 0.2 * (t * 2.4).sin();
    let red = Color32::from_rgb(0xff, 0x4d, 0x4d);
    let core = front.center() + vec2(d * 0.3, -d * 0.3);
    glow(pt, core, size * 0.55 * pulse, red, 0.75);
    pt.circle_filled(core, size * 0.14, Color32::from_rgb(0xe0, 0x2b, 0x2b));
    for i in 0..14 {
        let a = i as f32 / 14.0 * TAU + hash(i) * 0.3;
        let r = size * (0.2 + hash(i + 40) * 0.12);
        let q = core + vec2(a.cos(), a.sin()) * r;
        pt.line_segment(
            [core, q],
            Stroke::new(size * 0.012, red.gamma_multiply(0.8)),
        );
        glow(pt, q, size * 0.05, red, 0.9 * pulse);
        pt.circle_filled(q, size * 0.022, Color32::from_rgb(0xff, 0x9a, 0x8a));
    }
    // The frosted front face over it.
    let rad = CornerRadius::same((size * 0.09) as u8);
    pt.rect_filled(front, rad, iceblue.gamma_multiply(0.30));
    pt.rect_stroke(
        front,
        rad,
        Stroke::new(1.5, Color32::WHITE.gamma_multiply(0.75)),
        eframe::egui::StrokeKind::Inside,
    );
    // Highlights and frost.
    pt.line_segment(
        [
            front.left_top() + vec2(size * 0.08, size * 0.06),
            front.left_top() + vec2(size * 0.45, size * 0.06),
        ],
        Stroke::new(2.0, Color32::WHITE.gamma_multiply(0.7)),
    );
    pt.line_segment(
        [
            front.left_top() + vec2(size * 0.06, size * 0.1),
            front.left_top() + vec2(size * 0.06, size * 0.5),
        ],
        Stroke::new(2.0, Color32::WHITE.gamma_multiply(0.45)),
    );
    for i in 0..40 {
        let q = front.left_top() + vec2(hash(i * 3 + 7) * h, hash(i * 3 + 8) * h);
        pt.circle_filled(q, 1.2, Color32::WHITE.gamma_multiply(0.55));
    }
}

/// dial: the protection level: an arc of ticks from "Alert only" (lower
/// left) over the top to "Strict" (lower right), lit up to `at` (0 to 1;
/// None for no level), and a knob with a shield in the middle.
pub fn dial(ui: &Ui, c: Pos2, r: f32, at: Option<f32>, p: Pal) {
    let pt = ui.painter();
    let start = PI * 0.78; // lower left, going clockwise over the top
    let sweep = PI * 1.44;
    let ang = |f: f32| start + sweep * f;
    let off = if p.dark {
        Color32::from_gray(0x55)
    } else {
        Color32::from_gray(0xb0)
    };
    // Ticks.
    const N: usize = 36;
    for i in 0..=N {
        let f = i as f32 / N as f32;
        let a = ang(f);
        let lit = at.is_some_and(|x| f <= x + 1e-3);
        let (r0, r1) = if i % 6 == 0 {
            (r * 0.80, r * 0.97)
        } else {
            (r * 0.84, r * 0.95)
        };
        let dir = vec2(a.cos(), a.sin());
        pt.line_segment(
            [c + dir * r0, c + dir * r1],
            Stroke::new(
                if i % 6 == 0 { 3.0 } else { 2.0 },
                if lit { p.green } else { off },
            ),
        );
    }
    // The lit arc just inside the ticks.
    if let Some(x) = at {
        let pts: Vec<Pos2> = (0..=48)
            .map(|i| {
                let a = ang(x * i as f32 / 48.0);
                c + vec2(a.cos(), a.sin()) * r * 0.74
            })
            .collect();
        pt.add(Shape::line(
            pts,
            Stroke::new(3.0, p.green.gamma_multiply(0.8)),
        ));
        let a = ang(x);
        let tip = c + vec2(a.cos(), a.sin()) * r * 1.1;
        if p.dark {
            glow(pt, tip, r * 0.14, p.green, 0.7);
        }
        pt.circle_filled(tip, r * 0.045, p.green);
    }
    // Ends of the scale.
    for f in [0.0, 1.0] {
        let a = ang(f);
        pt.circle_filled(c + vec2(a.cos(), a.sin()) * r * 1.1, r * 0.03, off);
    }
    // The knob: rings of grey, a ridge of ticks, a shield.
    let knob = r * 0.6;
    let (k0, k1) = if p.dark {
        (Color32::from_gray(0x2a), Color32::from_gray(0x16))
    } else {
        (Color32::from_gray(0xe8), Color32::from_gray(0xc8))
    };
    pt.circle_filled(c, knob, k1);
    pt.circle_filled(c, knob * 0.92, k0);
    for i in 0..72 {
        let a = i as f32 / 72.0 * TAU;
        let dir = vec2(a.cos(), a.sin());
        pt.line_segment(
            [c + dir * knob * 0.80, c + dir * knob * 0.9],
            Stroke::new(1.0, off.gamma_multiply(0.8)),
        );
    }
    pt.circle_filled(c, knob * 0.62, k1);
    pt.circle_stroke(c, knob * 0.62, Stroke::new(1.0, off));
    if let Some(x) = at {
        let a = ang(x);
        let dir = vec2(a.cos(), a.sin());
        pt.line_segment(
            [c + dir * knob * 0.66, c + dir * knob * 0.88],
            Stroke::new(3.0, p.green),
        );
    }
    glyph(ui, c, super::kit::I_SHIELD, knob * 0.62, p.green);
}

/// snowflake: six arms with two little branches each.
pub fn snowflake(ui: &Ui, c: Pos2, r: f32, col: Color32) {
    let pt = ui.painter();
    let w = Stroke::new((r * 0.12).max(1.2), col);
    for i in 0..6 {
        let a = i as f32 / 6.0 * TAU - PI / 2.0;
        let dir = vec2(a.cos(), a.sin());
        pt.line_segment([c, c + dir * r], w);
        for (k, len) in [(0.5f32, 0.3f32), (0.75, 0.22)] {
            let base = c + dir * r * k;
            for s in [-1.0f32, 1.0] {
                let b = a + s * PI / 4.0;
                pt.line_segment([base, base + vec2(b.cos(), b.sin()) * r * len], w);
            }
        }
    }
}

/// hook: the bait hook (a shank and a curl), for the baits tile.
pub fn hook(ui: &Ui, c: Pos2, r: f32, col: Color32) {
    let pt = ui.painter();
    let w = Stroke::new((r * 0.14).max(1.5), col);
    let top = c + vec2(r * 0.15, -r);
    let bend = c + vec2(r * 0.15, r * 0.35);
    pt.line_segment([top, bend], w);
    let pts: Vec<Pos2> = (0..=20)
        .map(|i| {
            let a = i as f32 / 20.0 * PI;
            c + vec2(-r * 0.25, r * 0.35) + vec2(a.cos() * r * 0.4, a.sin() * r * 0.45)
        })
        .collect();
    pt.add(Shape::line(pts, w));
    pt.line_segment(
        [c + vec2(-r * 0.65, r * 0.35), c + vec2(-r * 0.5, r * 0.05)],
        w,
    );
    pt.circle_stroke(top - vec2(0.0, r * 0.12), r * 0.12, w);
}

/// pick: a miner's pick (a curved head on a handle), for the miner trap tile.
pub fn pick(ui: &Ui, c: Pos2, r: f32, col: Color32) {
    let pt = ui.painter();
    let w = Stroke::new((r * 0.16).max(1.5), col);
    pt.line_segment(
        [c + vec2(-r * 0.7, r * 0.8), c + vec2(r * 0.2, -r * 0.3)],
        w,
    );
    let pts: Vec<Pos2> = (0..=20)
        .map(|i| {
            let a = PI * 1.05 + i as f32 / 20.0 * PI * 0.9;
            c + vec2(r * 0.1, r * 0.25) + vec2(a.cos(), a.sin()) * r * 0.85
        })
        .collect();
    pt.add(Shape::line(pts, w));
}
