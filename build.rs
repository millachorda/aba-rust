//! Port-only: gives aba-app.exe its shield icon (drawn by src/app/shield.rs,
//! the same code that draws the window and tray icons). aba.exe gets nothing.

use std::path::Path;

include!("src/app/shield.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/app/shield.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    let ico = Path::new(&out).join("aba-app.ico");
    std::fs::write(&ico, ico_file(&[16, 24, 32, 48, 64])).expect("write icon");
    let rc = Path::new(&out).join("aba-app.rc");
    let ico_path = ico.to_string_lossy().replace('\\', "\\\\");
    std::fs::write(&rc, format!("1 ICON \"{ico_path}\"\n")).expect("write rc");
    embed_resource::compile_for(&rc, ["aba-app"], embed_resource::NONE)
        .manifest_optional()
        .expect("compile aba-app.rc");
}

/// An .ico with one 32-bit image per size (BMP form: header, bottom-up BGRA,
/// then the 1-bit AND mask, all zero since alpha does the work).
fn ico_file(sizes: &[u32]) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes
        .iter()
        .map(|&s| {
            let px = shield_rgba(s, SHIELD_GREEN, true);
            let mask_row = (s.div_ceil(32) * 4) as usize;
            let mut b = Vec::new();
            for v in [40u32, s, s * 2] {
                b.extend(v.to_le_bytes());
            }
            b.extend(1u16.to_le_bytes()); // planes
            b.extend(32u16.to_le_bytes()); // bits per pixel
            b.extend([0u8; 24]); // no compression, sizes and colours left zero
            for y in (0..s).rev() {
                for x in 0..s {
                    let i = ((y * s + x) * 4) as usize;
                    b.extend([px[i + 2], px[i + 1], px[i], px[i + 3]]);
                }
            }
            b.extend(vec![0u8; mask_row * s as usize]);
            b
        })
        .collect();
    let mut f = Vec::new();
    f.extend([0u8, 0, 1, 0]);
    f.extend((sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len() as u32;
    for (s, img) in sizes.iter().zip(&images) {
        let dim = if *s >= 256 { 0 } else { *s as u8 };
        f.extend([dim, dim, 0, 0]);
        f.extend(1u16.to_le_bytes());
        f.extend(32u16.to_le_bytes());
        f.extend((img.len() as u32).to_le_bytes());
        f.extend(offset.to_le_bytes());
        offset += img.len() as u32;
    }
    for img in images {
        f.extend(img);
    }
    f
}
