//! Gives aba-app.exe its shield icon (drawn by src/app/shield.rs, the same
//! code that draws the tray icons) and its page: the window shows upstream's
//! own frontend (HTML, JS, CSS, translations), taken out of an official
//! aba-app.exe at build time and embedded. It isn't kept in this repository.
//!
//! Where the official aba-app.exe is found, first that exists:
//!   1. `frontend/` in the repository (left by an earlier build; delete it to
//!      take the page again from an aba-app.exe),
//!   2. `ABA_UPSTREAM_APP` (path to an official aba-app.exe),
//!   3. C:\Program Files\File Access Monitor\aba-app.exe, if it's upstream's.

use std::path::Path;

include!("src/app/shield.rs");

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    frontend();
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

/// frontend fills `frontend/` (if empty) and writes `$OUT_DIR/frontend.rs`:
/// `FRONTEND: &[(&str, &[u8])]`, path relative to frontend/ and its bytes.
fn frontend() {
    println!("cargo:rerun-if-env-changed=ABA_UPSTREAM_APP");
    println!("cargo:rerun-if-changed=frontend");
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("frontend");
    if !root.join("index.html").exists() {
        let from = std::env::var("ABA_UPSTREAM_APP")
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\Program Files\File Access Monitor\aba-app.exe".into());
        let exe = std::fs::read(&from).unwrap_or_else(|e| {
            panic!("aba-app needs upstream's page: set ABA_UPSTREAM_APP to an official aba-app.exe ({from}: {e})")
        });
        let files = embedded_files(&exe).unwrap_or_else(|| {
            panic!("{from} has no embedded frontend (is it upstream's aba-app.exe?): set ABA_UPSTREAM_APP")
        });
        for (name, data) in files {
            let p = root.join(&name);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir frontend");
            std::fs::write(&p, data).expect("write frontend file");
        }
    }
    let mut list = Vec::new();
    walk(&root, &root, &mut list);
    list.sort();
    let mut code = String::from("pub static FRONTEND: &[(&str, &[u8])] = &[\n");
    for rel in &list {
        let abs = root.join(rel);
        code.push_str(&format!(
            "    ({rel:?}, include_bytes!({:?})),\n",
            abs.to_string_lossy()
        ));
    }
    code.push_str("];\n");
    let out = std::env::var("OUT_DIR").expect("OUT_DIR");
    std::fs::write(Path::new(&out).join("frontend.rs"), code).expect("write frontend.rs");
}

fn walk(root: &Path, dir: &Path, out: &mut Vec<String>) {
    for e in std::fs::read_dir(dir).expect("read frontend") {
        let p = e.expect("entry").path();
        if p.is_dir() {
            walk(root, &p, out);
        } else {
            let rel = p.strip_prefix(root).expect("under root");
            out.push(rel.to_string_lossy().replace('\\', "/"));
        }
    }
}

/// embedded_files reads Go's `embed.FS` table out of a PE: entries of
/// (name string, data string, hash [16]byte), names starting "frontend/".
fn embedded_files(d: &[u8]) -> Option<Vec<(String, Vec<u8>)>> {
    let u16at = |o: usize| u16::from_le_bytes([d[o], d[o + 1]]) as usize;
    let u32at = |o: usize| u32::from_le_bytes(d[o..o + 4].try_into().unwrap()) as usize;
    let u64at = |o: usize| u64::from_le_bytes(d[o..o + 8].try_into().unwrap());
    let pe = u32at(0x3c);
    let nsec = u16at(pe + 6);
    let opt = u16at(pe + 20);
    let base = u64at(pe + 24 + 24);
    let so = pe + 24 + opt;
    let secs: Vec<(u64, u64, usize)> = (0..nsec)
        .map(|i| {
            let o = so + i * 40 + 8;
            let (vs, va, rs, ro) = (u32at(o), u32at(o + 4), u32at(o + 8), u32at(o + 12));
            (va as u64, vs.max(rs) as u64, ro)
        })
        .collect();
    let v2o = |v: u64| {
        let v = v.checked_sub(base)?;
        secs.iter()
            .find(|(va, sz, _)| v >= *va && v - va < *sz)
            .map(|(va, _, ro)| ro + (v - va) as usize)
    };
    let o2v = |o: usize| {
        secs.iter()
            .find(|(_, sz, ro)| o >= *ro && ((o - ro) as u64) < *sz)
            .map(|(va, _, ro)| base + va + (o - ro) as u64)
    };
    let name = b"frontend/app.js";
    let at = d.windows(name.len()).position(|w| w == name)?;
    let v = o2v(at)?;
    let mut key = v.to_le_bytes().to_vec();
    key.extend((name.len() as u64).to_le_bytes());
    let mut t = d.windows(16).position(|w| w == key.as_slice())?;
    let entry_name = |t: usize| -> Option<String> {
        let (np, nl) = (u64at(t), u64at(t + 8) as usize);
        let no = v2o(np)?;
        if nl > 300 || no + nl > d.len() {
            return None;
        }
        let s = std::str::from_utf8(&d[no..no + nl]).ok()?;
        s.starts_with("frontend").then(|| s.to_string())
    };
    while t >= 48 && entry_name(t - 48).is_some() {
        t -= 48;
    }
    let mut files = Vec::new();
    while let Some(n) = entry_name(t) {
        if !n.ends_with('/') {
            let (dp, dl) = (u64at(t + 16), u64at(t + 24) as usize);
            let data = if dl == 0 {
                Vec::new()
            } else {
                let o = v2o(dp)?;
                d.get(o..o + dl)?.to_vec()
            };
            files.push((n.trim_start_matches("frontend/").to_string(), data));
        }
        t += 48;
    }
    (!files.is_empty()).then_some(files)
}
