// ABA (A Better Antivirus), Rust port for Windows. Derived work, GPL-3.0. See LICENSE.

//! aba-app.exe: ABA's window and tray icon. Port-only, written from scratch
//! (upstream's aba-app.exe is closed). It only reads what any user may read
//! and leaves everything that needs administrator rights to `aba.exe`.
//!
//!   aba-app               the window (and the tray icon)
//!   aba-app --tray        start in the tray, window closed (at sign-in)
//!   aba-app --demo        made-up data; nothing is read, run or sent
//!   aba-app --demo-limited  the same, as a non-administrator sees it
//!   --theme=light|dark, --size=WxH  override Windows' theme and the window size
//!   --snapshot <out.png> [--screen=home|frozen|report|history|baits|trusted|settings]
//!                         draw the demo to a PNG, no window at all ("home" has
//!                         nothing waiting; the others show a catch)

#![windows_subsystem = "windows"]

use std::os::windows::process::CommandExt;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use aba::ui::StatusData;
use aba::{app, notify, paths, svcctl};
use eframe::egui;

mod gui;
mod snapshot;
mod tray;

/// What reads the status (the real one, or `--demo`'s).
pub type Loader = Box<dyn Fn() -> StatusData + Send>;

/// What the window and the tray thread share.
pub struct Shared {
    /// The last status read (by the tray thread, every 2 s).
    pub data: Mutex<Arc<StatusData>>,
    pub ctx: OnceLock<egui::Context>,
    /// The window is closed to the tray.
    pub hidden: AtomicBool,
    /// `--demo`: every action only says what it would do.
    pub demo: bool,
    /// The aba.exe actions run, if there is one.
    pub aba: Option<String>,
}

const CREATE_NEW_CONSOLE: u32 = 0x10;

impl Shared {
    /// show brings the window back from the tray.
    pub fn show(&self) {
        self.hidden.store(false, Ordering::SeqCst);
        if let Some(c) = self.ctx.get() {
            c.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            c.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            c.send_viewport_cmd(egui::ViewportCommand::Focus);
            c.request_repaint();
        }
    }

    /// run_aba runs `aba <args>` in a console of its own, through the UAC
    /// prompt when elevated (that window then stays open at the end). The
    /// answer is a line for the person.
    pub fn run_aba(&self, args: &[&str], elevated: bool) -> Result<String, String> {
        if self.demo {
            return Ok(format!(
                "Demo: this would run `aba {}`{}.",
                args.join(" "),
                if elevated { " as administrator" } else { "" }
            ));
        }
        let Some(aba) = &self.aba else {
            return Err("aba.exe wasn't found next to this app or in Program Files.".into());
        };
        if elevated {
            let mut a = args.to_vec();
            a.push("--elevated-pause");
            return notify::run_elevated(aba, &a)
                .map(|()| "Approve the Windows prompt: it carries on in its own window.".into())
                .map_err(|e| format!("Couldn't start aba as administrator: {e:#}"));
        }
        std::process::Command::new(aba)
            .args(args)
            .creation_flags(CREATE_NEW_CONSOLE)
            .spawn()
            .map(|_| format!("Started `aba {}`.", args.join(" ")))
            .map_err(|e| format!("Couldn't start aba: {e}"))
    }

    /// check_now asks the service to check its baits now. That takes rights a
    /// normal user may not have; elevate then runs `aba doctor --fix` (which
    /// checks, repairs and asks the same) through the UAC prompt.
    pub fn check_now(&self, elevate: bool) -> Result<String, String> {
        if self.demo {
            return Ok("Demo: nothing was sent to any service.".into());
        }
        match svcctl::control(svcctl::CONTROL_CHECK_NOW) {
            Ok(()) => Ok("Asked ABA to check its decoys now.".into()),
            Err(_) if elevate => self.run_aba(CHECK_AS_ADMIN, true),
            Err(e) => Err(format!("Checking now needs administrator rights ({e:#}).")),
        }
    }
}

/// How many alerts the window's history reads.
const HISTORY: i64 = 200;

/// What "check now" runs when the service won't take it from us.
pub const CHECK_AS_ADMIN: &[&str] = &["doctor", "--fix"];

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |f: &str| args.iter().any(|a| a == f);
    let value = |name: &str| {
        args.iter()
            .find_map(|a| a.strip_prefix(name)?.strip_prefix('='))
            .map(str::to_string)
    };
    let size = value("--size")
        .and_then(|s| {
            let (w, h) = s.split_once('x')?;
            Some([w.parse().ok()?, h.parse().ok()?])
        })
        .unwrap_or([1280.0f32, 800.0]);
    let theme = match value("--theme").as_deref() {
        Some("light") => egui::ThemePreference::Light,
        Some("dark") => egui::ThemePreference::Dark,
        _ => egui::ThemePreference::System,
    };
    let limited_demo = has("--demo-limited");
    if let Some(i) = args.iter().position(|a| a == "--snapshot") {
        // Always the demo data: a snapshot never reads the system.
        let screen = value("--screen").unwrap_or_else(|| "home".into());
        let quiet = screen == "home";
        let shared = Arc::new(Shared {
            data: Mutex::new(Arc::new(app::demo(
                limited_demo,
                quiet,
                chrono::Local::now(),
            ))),
            ctx: OnceLock::new(),
            hidden: AtomicBool::new(false),
            demo: true,
            aba: None,
        });
        let out = args
            .get(i + 1)
            .cloned()
            .unwrap_or_else(|| "aba-app.png".into());
        let code = match snapshot::run(shared, &out, size, theme, &screen) {
            Ok(()) => 0,
            Err(_) => 1,
        };
        std::process::exit(code);
    }
    let demo = limited_demo || has("--demo");
    // `--replace`: the copy that started this one is on its way out.
    let mut tries = if has("--replace") { 50 } else { 1 };
    while !demo && !single_instance() {
        tries -= 1;
        if tries == 0 {
            tray::wake_other();
            return;
        }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let load: Loader = if demo {
        Box::new(move || app::demo(limited_demo, false, chrono::Local::now()))
    } else {
        Box::new(|| {
            let mut d = aba::ui::load_status();
            // The window's history goes further back than the dashboard's 8.
            if !d.limited
                && d.cfg.is_some()
                && let Ok(all) = aba::alerts::list(HISTORY)
            {
                d.alerts = all;
            }
            d
        })
    };
    let app_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let shared = Arc::new(Shared {
        data: Mutex::new(Arc::new(StatusData::default())),
        ctx: OnceLock::new(),
        hidden: AtomicBool::new(has("--tray")),
        demo,
        aba: app::find_aba(&app_dir, &paths::installed_cli()),
    });
    let icon = egui::IconData {
        rgba: app::shield_rgba(64, app::SHIELD_GREEN, true),
        width: 64,
        height: 64,
    };
    let title = if demo {
        "A Better Antivirus (demo)"
    } else {
        "A Better Antivirus"
    };
    let opts = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title(title)
            .with_inner_size(size)
            .with_min_inner_size([1100.0, 690.0])
            .with_icon(icon),
        ..Default::default()
    };
    let _ = eframe::run_native(
        title,
        opts,
        Box::new(move |cc| {
            cc.egui_ctx.set_theme(theme);
            let _ = shared.ctx.set(cc.egui_ctx.clone());
            let s = shared.clone();
            std::thread::Builder::new()
                .name("tray".into())
                .spawn(move || tray::run(s, load))
                .map_err(|e| e.to_string())?;
            let autostart = (!demo).then(aba::install::app_autostart).or(Some(true));
            Ok(Box::new(gui::App::new(&cc.egui_ctx, shared, autostart)))
        }),
    );
}

/// single_instance: true when no other copy of the app runs in this session
/// (the mutex is kept for the life of the process).
fn single_instance() -> bool {
    use windows::Win32::Foundation::{ERROR_ALREADY_EXISTS, GetLastError};
    use windows::Win32::System::Threading::CreateMutexW;
    // SAFETY: plain Win32 call; the handle is deliberately never closed.
    unsafe {
        let Ok(h) = CreateMutexW(None, false, windows::core::w!("Local\\ABA-rust-app")) else {
            return false;
        };
        if GetLastError() == ERROR_ALREADY_EXISTS {
            // Let go, or this handle alone would keep it "already running".
            let _ = windows::Win32::Foundation::CloseHandle(h);
            return false;
        }
        true
    }
}

/// restart_elevated: start this app again as administrator; this copy then
/// quits, and the new one (`--replace`) waits for it to go.
pub fn restart_elevated(shared: &Shared) -> Result<String, String> {
    if shared.demo {
        return Ok("Demo: this would restart A Better Antivirus as administrator.".into());
    }
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    // Returns once the Windows prompt is answered; an error if it was declined.
    notify::run_elevated(&exe.to_string_lossy(), &["--replace"])
        .map_err(|e| format!("Couldn't restart as administrator: {e:#}"))?;
    // shortcut: the tray icon can linger until hovered; remove it first if that bothers.
    std::process::exit(0);
}
