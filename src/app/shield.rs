// ABA's shield, drawn in code: the window and tray icons, and (through
// `include!` in build.rs) the icon inside aba-app.exe. Self-contained on
// purpose: build.rs can't reach the crate.

/// shield_rgba draws a size×size shield in rgb (RGBA, rows top-down), with a
/// white tick when tick is set. Edges are smoothed with 4×4 supersampling.
pub fn shield_rgba(size: u32, rgb: [u8; 3], tick: bool) -> Vec<u8> {
    // Half-width of the shield at height v (0 top, 1 bottom), in units of the icon.
    fn half_width(v: f32) -> f32 {
        if !(0.06..=0.96).contains(&v) {
            return -1.0;
        }
        if v < 0.5 {
            // A slight dip in the middle of the top edge.
            return 0.40;
        }
        let t = (v - 0.5) / 0.46;
        0.40 * (1.0 - t * t).max(0.0).sqrt()
    }
    fn inside(u: f32, v: f32, inset: f32) -> bool {
        let dip = 0.04 * (1.0 - ((u - 0.5) / 0.4).abs().min(1.0));
        v >= 0.06 + dip + inset && (u - 0.5).abs() <= half_width(v + inset * 0.5) - inset
    }
    fn near_segment(u: f32, v: f32, a: (f32, f32), b: (f32, f32), r: f32) -> bool {
        let (dx, dy) = (b.0 - a.0, b.1 - a.1);
        let t = (((u - a.0) * dx + (v - a.1) * dy) / (dx * dx + dy * dy)).clamp(0.0, 1.0);
        let (px, py) = (a.0 + t * dx - u, a.1 + t * dy - v);
        px * px + py * py <= r * r
    }
    let dark = rgb.map(|c| (f32::from(c) * 0.62) as u8);
    let mut out = vec![0u8; (size * size * 4) as usize];
    let n = 4;
    for y in 0..size {
        for x in 0..size {
            let (mut acc, mut cover) = ([0f32; 3], 0f32);
            for sy in 0..n {
                for sx in 0..n {
                    let u = (x as f32 + (sx as f32 + 0.5) / n as f32) / size as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) / n as f32) / size as f32;
                    if !inside(u, v, 0.0) {
                        continue;
                    }
                    let c = if tick
                        && (near_segment(u, v, (0.31, 0.50), (0.45, 0.64), 0.055)
                            || near_segment(u, v, (0.45, 0.64), (0.70, 0.36), 0.055))
                    {
                        [255, 255, 255]
                    } else if inside(u, v, 0.07) {
                        rgb
                    } else {
                        dark
                    };
                    for i in 0..3 {
                        acc[i] += f32::from(c[i]);
                    }
                    cover += 1.0;
                }
            }
            if cover == 0.0 {
                continue;
            }
            let i = ((y * size + x) * 4) as usize;
            for k in 0..3 {
                out[i + k] = (acc[k] / cover) as u8;
            }
            out[i + 3] = (255.0 * cover / (n * n) as f32) as u8;
        }
    }
    out
}

/// The app's own colour (the "Protected" green).
pub const SHIELD_GREEN: [u8; 3] = [46, 160, 87];
