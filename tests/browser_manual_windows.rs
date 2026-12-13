//! Go: `internal/integration/browser_manual_windows_test.go`.
//!
//! Does a real browser leave ABA's fake profile alone?
//!
//! The profile baits (baits' embedded profile) rest on one assumption: a
//! Chromium browser only opens the profiles listed in its Local State, so a
//! "Profile 23" folder it doesn't know is never touched by the browser
//! itself. If that were wrong, every start of your browser would trip a bait.
//!
//! This runs the browsers installed on this PC against a fake profile and
//! reports every open of its files. No admin rights needed (it watches with
//! oplocks, like instant freeze does). Manual, because it starts browsers and
//! plants into real profiles:
//!
//! `ABA_BROWSER_TEST=1 cargo test --test browser_manual_windows -- --ignored --nocapture`

use aba::baits::{self, Spec};
use aba::config::UserInfo;
use aba::{gofs, install, instant, procinfo};
use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[derive(Default)]
struct Opens(Mutex<Vec<String>>);

impl Opens {
    fn add(&self, what: &str, path: &str, pids: &[u32]) {
        let who = if pids.is_empty() {
            "someone it couldn't pin down".to_string()
        } else {
            pids.iter()
                .map(|&p| {
                    let img = procinfo::image_path(p).unwrap_or_default();
                    format!("{} (pid {p})", gofs::base(&img))
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        self.0
            .lock()
            .unwrap()
            .push(format!("{what}: {path} by {who}"));
    }

    fn list(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// A planted profile bait; stops guarding and removes it on drop (Go's
/// cleanup func).
struct Planted {
    opens: Arc<Opens>,
    w: Arc<instant::Watcher>,
    top: String,
}

impl Drop for Planted {
    fn drop(&mut self) {
        self.w.stop();
        if !self.top.is_empty() {
            let _ = std::fs::remove_dir_all(&self.top);
        }
    }
}

/// Writes a profile bait's files (without audit rules, which need admin) and
/// guards them.
fn plant(spec: &Spec, u: &UserInfo) -> Planted {
    let g = baits::Gen::new();
    let mut guarded = Vec::new();
    let mut top = String::new();
    for f in spec.files_for(u) {
        let d = gofs::dir(&f.path);
        if top.is_empty() {
            top = d.clone();
        }
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(&f.path, (f.generate)(&g)).unwrap();
        if f.audit {
            guarded.push(f.path);
        }
    }
    let opens = Arc::new(Opens::default());
    let mut w = instant::Watcher {
        self_pid: std::process::id(),
        ..Default::default()
    };
    let o = Arc::clone(&opens);
    w.on_open = Some(Box::new(move |p, _, _, pids| o.add("opened", p, pids)));
    let o = Arc::clone(&opens);
    w.on_ghost = Some(Box::new(move |p, _, _, pids, _| {
        o.add("opened without waiting", p, pids)
    }));
    let o = Arc::clone(&opens);
    w.on_other = Some(Box::new(move |p, access| {
        o.add(
            &format!("opened (not for reading, access 0x{access:x})"),
            p,
            &[],
        )
    }));
    let w = Arc::new(w);
    w.sync(&guarded);
    let planted = Planted { opens, w, top };
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(
        planted.w.armed(),
        guarded.len(),
        "only {} of {} files guarded",
        planted.w.armed(),
        guarded.len()
    );
    planted
}

fn browser_specs() -> Vec<Spec> {
    ["chrome-profile", "edge-profile", "brave-profile"]
        .into_iter()
        .filter_map(baits::by_id)
        .collect()
}

fn host_exe(s: &Spec, u: &UserInfo) -> String {
    s.host
        .as_ref()
        .map(|f| f(u))
        .unwrap_or_default()
        .into_iter()
        .find(|p| std::path::Path::new(p).exists())
        .unwrap_or_default()
}

fn inside(s: &Spec, u: &UserInfo) -> String {
    s.inside.as_ref().map(|f| f(u)).unwrap_or_default()
}

/// Ends the browser processes started on a given data folder (and only
/// those: your own browser windows use a different one).
fn kill_using(data_dir: &str) {
    let Ok(snap) = procinfo::snapshot() else {
        return;
    };
    let me = std::process::id();
    let want = data_dir.to_lowercase();
    for &pid in snap.keys() {
        let cl = procinfo::command_line(pid).unwrap_or_default();
        if cl.to_lowercase().contains(&want) && pid != me {
            let _ = procinfo::kill(pid);
        }
    }
}

fn listing(dir: &str) -> String {
    let mut parts = Vec::new();
    gofs::walk(dir, &mut |p, md| {
        if !md.is_dir() {
            let rel = gofs::rel(dir, p).unwrap_or_default();
            parts.push(format!("{rel}:{}", md.len()));
        }
    });
    parts.join(" ")
}

// Part 1: a fresh, separate data folder per browser, so the browser can be
// started and stopped freely without touching your real profile or windows.
#[test]
#[ignore = "manual"]
fn browser_leaves_a_fake_profile_alone_at_startup() {
    if std::env::var("ABA_BROWSER_TEST").as_deref() != Ok("1") {
        eprintln!("set ABA_BROWSER_TEST=1 to run (starts the browsers installed here, without windows)");
        return;
    }
    let real = install::current_user().unwrap();
    let mut failures = Vec::new();
    let mut tested = 0;
    for spec in browser_specs() {
        let exe = host_exe(&spec, &real);
        if exe.is_empty() {
            eprintln!("{}: not installed here", spec.id);
            continue;
        }
        // A stand-in user whose LocalAppData is a temp folder: the spec then
        // puts the browser's data folder (and the bait) in there.
        let tmp = tempfile::tempdir().unwrap();
        let mut u = real.clone();
        u.local_app_data = gofs::j(&[tmp.path().to_str().unwrap(), "Local"]);
        u.embedded.clear();
        let data_dir = inside(&spec, &u);
        let _ = std::fs::create_dir_all(&data_dir);
        let run = |seconds: u64, extra: &[&str]| {
            let mut c = Command::new(&exe)
                .arg(format!("--user-data-dir={data_dir}"))
                .args([
                    "--no-first-run",
                    "--no-default-browser-check",
                    "--headless=new",
                    "--disable-gpu",
                ])
                .args(extra)
                .spawn()
                .unwrap_or_else(|e| panic!("{exe}: {e}"));
            std::thread::sleep(Duration::from_secs(seconds));
            kill_using(&data_dir);
            let _ = c.kill();
            let _ = c.wait();
            std::thread::sleep(Duration::from_secs(1));
        };
        run(8, &["about:blank"]); // first start: creates Local State and the Default profile
        if let Err(e) = std::fs::metadata(gofs::j(&[&data_dir, "Local State"])) {
            failures.push(format!(
                "{}: the browser didn't set up {data_dir}: {e}",
                spec.id
            ));
            continue;
        }
        let name = baits::free_profile(&spec, &u);
        u.embedded.insert(spec.id.clone(), name.clone());
        let folder = gofs::j(&[&data_dir, &name]);
        let p = plant(&spec, &u);
        let before = listing(&folder);
        run(15, &["about:blank"]); // an ordinary start, the fake profile sitting next to Default
        run(10, &["--profile-directory=Default", "https://example.com"]); // and one that names a profile and loads a page
        let after = listing(&folder);
        let adopted = baits::adopted(&spec, &u);
        let got = p.opens.list();
        drop(p);
        tested += 1;
        if !got.is_empty() {
            failures.push(format!(
                "{}: the browser opened the fake profile's files:\n  {}",
                spec.id,
                got.join("\n  ")
            ));
        } else {
            eprintln!(
                "{}: {} started twice with {name} next to Default: none of its files were opened",
                spec.id,
                gofs::base(&exe)
            );
        }
        if before != after {
            failures.push(format!(
                "{}: the browser changed the fake profile folder:\n before: {before}\n after:  {after}",
                spec.id
            ));
        }
        if adopted {
            failures.push(format!(
                "{}: the browser registered the fake folder as one of its profiles",
                spec.id
            ));
        }
    }
    assert!(failures.is_empty(), "{}", failures.join("\n"));
    if tested == 0 {
        eprintln!("no Chromium browser installed here");
    }
}

// Part 2: the real thing. The fake profile goes into the data folder your
// browsers actually use, for a while, with whatever browser is running.
#[test]
#[ignore = "manual"]
fn running_browsers_leave_a_fake_profile_alone() {
    if std::env::var("ABA_BROWSER_TEST").as_deref() != Ok("1") {
        eprintln!("set ABA_BROWSER_TEST=1 to run");
        return;
    }
    let mut u = install::current_user().unwrap();
    let watch = Duration::from_secs(
        std::env::var("ABA_BROWSER_TEST_SECONDS")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(60),
    );
    let snap = procinfo::snapshot().unwrap_or_default();
    let mut running: HashMap<String, usize> = HashMap::new();
    for e in snap.values() {
        *running.entry(e.exe.to_lowercase()).or_default() += 1;
    }
    let mut all: Vec<(Spec, Planted, String, String)> = Vec::new();
    u.embedded.clear();
    for a in baits::plan(&u, &HashSet::new()) {
        if a.spec.inside.is_none() || !a.available {
            continue;
        }
        let name = baits::free_profile(&a.spec, &u);
        u.embedded.insert(a.spec.id.clone(), name.clone());
        let folder = gofs::j(&[&inside(&a.spec, &u), &name]);
        assert!(
            !std::path::Path::new(&folder).exists(),
            "{folder} already exists"
        );
        let p = plant(&a.spec, &u);
        let owner = a.spec.owner_exes.first().cloned().unwrap_or_default();
        eprintln!(
            "{}: planted {folder} ({} {owner} processes running)",
            a.spec.id,
            running.get(&owner.to_lowercase()).copied().unwrap_or(0)
        );
        let before = listing(&folder);
        all.push((a.spec, p, folder, before));
    }
    if all.is_empty() {
        eprintln!("no browser here to plant a profile into");
        return;
    }
    std::thread::sleep(watch);
    let mut failures = Vec::new();
    for (spec, p, folder, before) in &all {
        let got = p.opens.list();
        if !got.is_empty() {
            failures.push(format!(
                "{}: something opened the fake profile within {watch:?}:\n  {}",
                spec.id,
                got.join("\n  ")
            ));
        } else {
            eprintln!("{}: nothing opened it in {watch:?}", spec.id);
        }
        let after = listing(folder);
        if &after != before {
            failures.push(format!(
                "{}: the folder changed: {before} -> {after}",
                spec.id
            ));
        }
        if baits::adopted(spec, &u) {
            failures.push(format!(
                "{}: the browser registered the fake folder as a profile",
                spec.id
            ));
        }
    }
    drop(all); // cleanup before failing
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
