//! `--snapshot <out.png>`: draws one frame of the window with the demo data
//! straight to a PNG, in software, without opening any window (for
//! screenshots and design reviews). Nothing is read from the system.

use std::collections::HashMap;
use std::sync::Arc;

use eframe::egui::{self, Color32, TextureId, epaint};

use crate::Shared;
use crate::gui::App;

/// Points to pixels, like a 150% display.
const PPP: f32 = 1.5;

pub fn run(
    shared: Arc<Shared>,
    out: &str,
    size: [f32; 2],
    theme: egui::ThemePreference,
    select: Option<usize>,
) -> anyhow::Result<()> {
    let ctx = egui::Context::default();
    ctx.set_theme(theme);
    let mut app = App::new(&ctx, shared.clone());
    if let Some(i) = select {
        app.select(
            shared
                .data
                .lock()
                .unwrap()
                .alerts
                .get(i)
                .map(|a| a.id.clone()),
        );
    }
    let mut textures: HashMap<TextureId, (usize, usize, Vec<Color32>)> = HashMap::new();
    let mut last = None;
    // A few passes: fonts load after the first, layouts settle after the next.
    for i in 0..8 {
        let mut input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(size[0], size[1]),
            )),
            time: Some(f64::from(i) * 0.1),
            ..Default::default()
        };
        input
            .viewports
            .entry(egui::ViewportId::ROOT)
            .or_default()
            .native_pixels_per_point = Some(PPP);
        let mut o = ctx.run_ui(input, |ui| app.draw(ui));
        for (id, deltas) in std::mem::take(&mut o.textures_delta.set) {
            for d in deltas {
                let egui::ImageData::Color(img) = &d.image;
                let [w, h] = img.resolution();
                match d.pos {
                    None => {
                        textures.insert(id, (w, h, img.pixels().to_vec()));
                    }
                    Some([x0, y0]) => {
                        if let Some((tw, _, px)) = textures.get_mut(&id) {
                            for y in 0..h {
                                for x in 0..w {
                                    px[(y0 + y) * *tw + x0 + x] = img.pixels()[y * w + x];
                                }
                            }
                        }
                    }
                }
            }
        }
        last = Some(ctx.tessellate(o.shapes, o.pixels_per_point));
    }
    let (w, h) = (
        (size[0] * PPP).round() as usize,
        (size[1] * PPP).round() as usize,
    );
    let mut px = vec![[0f32; 4]; w * h];
    for p in last.unwrap_or_default() {
        if let epaint::Primitive::Mesh(m) = &p.primitive {
            let clip = p.clip_rect;
            raster(&mut px, w, h, m, &textures, clip);
        }
    }
    let rgba: Vec<u8> = px
        .iter()
        .flat_map(|c| {
            let a = c[3].clamp(0.0, 1.0);
            let un = |v: f32| {
                if a > 0.0 {
                    (v / a * 255.0).round().clamp(0.0, 255.0) as u8
                } else {
                    0
                }
            };
            [un(c[0]), un(c[1]), un(c[2]), (a * 255.0).round() as u8]
        })
        .collect();
    std::fs::write(out, png(w as u32, h as u32, &rgba))?;
    Ok(())
}

/// raster fills a mesh's triangles: vertex colour × texel, blended over px
/// (premultiplied alpha, as egui paints). egui feathers edges itself, so one
/// sample per pixel is enough.
fn raster(
    px: &mut [[f32; 4]],
    w: usize,
    h: usize,
    m: &epaint::Mesh,
    tex: &HashMap<TextureId, (usize, usize, Vec<Color32>)>,
    clip: egui::Rect,
) {
    let t = tex.get(&m.texture_id);
    let (cx0, cy0) = ((clip.min.x * PPP).max(0.0), (clip.min.y * PPP).max(0.0));
    let (cx1, cy1) = (
        (clip.max.x * PPP).min(w as f32),
        (clip.max.y * PPP).min(h as f32),
    );
    for tri in m.indices.as_chunks::<3>().0 {
        let v = tri.map(|i| &m.vertices[i as usize]);
        let p: Vec<(f32, f32)> = v.iter().map(|v| (v.pos.x * PPP, v.pos.y * PPP)).collect();
        let area = (p[1].0 - p[0].0) * (p[2].1 - p[0].1) - (p[2].0 - p[0].0) * (p[1].1 - p[0].1);
        if area.abs() < 1e-6 {
            continue;
        }
        let minx = p
            .iter()
            .map(|q| q.0)
            .fold(f32::MAX, f32::min)
            .max(cx0)
            .floor() as i64;
        let maxx = p
            .iter()
            .map(|q| q.0)
            .fold(f32::MIN, f32::max)
            .min(cx1)
            .ceil() as i64;
        let miny = p
            .iter()
            .map(|q| q.1)
            .fold(f32::MAX, f32::min)
            .max(cy0)
            .floor() as i64;
        let maxy = p
            .iter()
            .map(|q| q.1)
            .fold(f32::MIN, f32::max)
            .min(cy1)
            .ceil() as i64;
        for y in miny.max(0)..maxy.min(h as i64) {
            for x in minx.max(0)..maxx.min(w as i64) {
                // Nudged off the exact pixel centre so a sample never lands on an
                // edge two triangles share (it'd be blended twice: a visible seam).
                // shortcut: not a real top-left fill rule; fine for snapshots.
                let (sx, sy) = (x as f32 + 0.500_37, y as f32 + 0.500_71);
                if sx < cx0 || sx >= cx1 || sy < cy0 || sy >= cy1 {
                    continue;
                }
                let edge = |a: (f32, f32), b: (f32, f32)| {
                    ((b.0 - a.0) * (sy - a.1) - (sx - a.0) * (b.1 - a.1)) / area
                };
                let (w0, w1, w2) = (edge(p[1], p[2]), edge(p[2], p[0]), edge(p[0], p[1]));
                if w0 < 0.0 || w1 < 0.0 || w2 < 0.0 {
                    continue;
                }
                let mut c = [0f32; 4];
                for (k, wt) in [w0, w1, w2].into_iter().enumerate() {
                    let vc = v[k].color.to_array();
                    for i in 0..4 {
                        c[i] += wt * f32::from(vc[i]) / 255.0;
                    }
                }
                if let Some((tw, th, tp)) = t {
                    let u = w0 * v[0].uv.x + w1 * v[1].uv.x + w2 * v[2].uv.x;
                    let vv = w0 * v[0].uv.y + w1 * v[1].uv.y + w2 * v[2].uv.y;
                    let tx = ((u * *tw as f32) as usize).min(tw - 1);
                    let ty = ((vv * *th as f32) as usize).min(th - 1);
                    let tc = tp[ty * tw + tx].to_array();
                    for i in 0..4 {
                        c[i] *= f32::from(tc[i]) / 255.0;
                    }
                }
                let d = &mut px[y as usize * w + x as usize];
                for i in 0..4 {
                    d[i] = c[i] + d[i] * (1.0 - c[3]);
                }
            }
        }
    }
}

/// png encodes RGBA8 as a PNG with stored (uncompressed) deflate blocks.
fn png(w: u32, h: u32, rgba: &[u8]) -> Vec<u8> {
    fn chunk(out: &mut Vec<u8>, kind: &[u8], data: &[u8]) {
        out.extend((data.len() as u32).to_be_bytes());
        let mut c = crc32fast::Hasher::new();
        c.update(kind);
        c.update(data);
        out.extend(kind);
        out.extend(data);
        out.extend(c.finalize().to_be_bytes());
    }
    let mut raw = Vec::with_capacity((w as usize * 4 + 1) * h as usize);
    for row in rgba.chunks_exact(w as usize * 4) {
        raw.push(0);
        raw.extend(row);
    }
    let mut z = vec![0x78, 0x01];
    let blocks: Vec<&[u8]> = raw.chunks(65535).collect();
    for (i, b) in blocks.iter().enumerate() {
        z.push(u8::from(i + 1 == blocks.len()));
        let n = b.len() as u16;
        z.extend(n.to_le_bytes());
        z.extend((!n).to_le_bytes());
        z.extend(*b);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + u32::from(x)) % 65521;
        b = (b + a) % 65521;
    }
    z.extend(((b << 16) | a).to_be_bytes());
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut ihdr = Vec::new();
    ihdr.extend(w.to_be_bytes());
    ihdr.extend(h.to_be_bytes());
    ihdr.extend([8, 6, 0, 0, 0]);
    chunk(&mut out, b"IHDR", &ihdr);
    chunk(&mut out, b"IDAT", &z);
    chunk(&mut out, b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn png_has_signature_and_chunks() {
        let p = super::png(2, 1, &[255, 0, 0, 255, 0, 255, 0, 255]);
        assert_eq!(&p[..8], b"\x89PNG\r\n\x1a\n");
        assert_eq!(&p[12..16], b"IHDR");
        assert_eq!(&p[p.len() - 8..p.len() - 4], b"IEND");
    }
}
