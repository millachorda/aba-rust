//! The page's API (Go: main.API, bound by Wails as window.go.main.API): one
//! method per bridge call in the page's js/bridge.js. Every method runs on a
//! worker thread and answers JSON or an error message.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use serde_json::{Value, json};

use aba::appapi::{self, Source, act::Actor, types};

use crate::{files, guard::Guard, looks::Looks, shims};

pub struct Api {
    pub mode: String,
    pub elevated: bool,
    pub version: String,
    pub alert: String,
    pub selftest: bool,
    pub probe: bool,
    pub looks: Looks,
    pub guard: Arc<Guard>,
    pub actor: Actor,
    pub app_dir: std::path::PathBuf,
    /// Set by SelftestDone / ProbeConfirm: the host closes the window.
    pub done: AtomicBool,
    pub selftest_out: Option<std::path::PathBuf>,
    pub probe_counts: Mutex<types::ProbeCounts>,
    /// Asks the window to do something (copy text, open elevated, quit).
    pub window: Box<dyn Fn(WindowCmd) + Send + Sync>,
}

pub enum WindowCmd {
    Quit,
    Copy(String),
    /// Minimise, maximise, drag or resize, from the page (Wails' runtime).
    Frame(Value),
}

const LOCKED: &str = "ABA's window is open without administrator rights";

type Answer = Result<Value, String>;

fn arg_str(a: &[Value], i: usize) -> String {
    a.get(i).and_then(Value::as_str).unwrap_or("").to_string()
}

fn to_value<T: serde::Serialize>(v: T) -> Answer {
    serde_json::to_value(v).map_err(|e| e.to_string())
}

impl Api {
    fn full(&self) -> Result<(), String> {
        if self.mode == "full" {
            Ok(())
        } else {
            Err(LOCKED.into())
        }
    }

    /// source reads config, state and alerts (Go: API.source).
    fn source(&self) -> Result<Source, String> {
        self.full()?;
        Source::load(&self.version, self.app_dir.clone()).map_err(|e| format!("{e:#}"))
    }

    pub fn call(&self, method: &str, a: &[Value]) -> Answer {
        match method {
            "Info" => to_value(self.info()),
            "Snapshot" => to_value(self.source()?.snapshot_view()),
            "Alert" => {
                let id = arg_str(a, 0);
                self.full()?;
                to_value(
                    self.source()?
                        .alert_view(&id)
                        .map_err(|e| format!("{e:#}"))?,
                )
            }
            "History" => to_value(self.source()?.history_view()),
            "Baits" => to_value(self.source()?.baits_view()),
            "Settings" => to_value(self.source()?.settings_view()),
            "Catalog" => to_value(shims::catalog(&self.source()?)),
            "Trusted" => to_value(self.source()?.trusted_view()),
            "Locked" => to_value(appapi::locked::load_locked(&self.version)),
            "WelcomeDone" => {
                self.full()?;
                shims::whatsnew_seen_all();
                Ok(json!(files::mark_welcomed(chrono::Local::now())))
            }
            "SetupLeft" => {
                self.full()?;
                let left: Vec<String> = a
                    .first()
                    .and_then(Value::as_array)
                    .map(|v| {
                        v.iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                shims::whatsnew_seen_all();
                let ok = files::mark_welcomed(chrono::Local::now());
                Ok(json!(ok && shims::tour_write(&left)))
            }
            "WhatsNewSeen" => {
                self.full()?;
                let ids: Vec<String> = a
                    .first()
                    .and_then(Value::as_array)
                    .map(|v| {
                        v.iter()
                            .filter_map(|s| s.as_str().map(String::from))
                            .collect()
                    })
                    .unwrap_or_default();
                Ok(json!(shims::whatsnew_mark_seen(&ids)))
            }
            "Act" => {
                self.full()?;
                if self.selftest {
                    return Err("not during the self-test".into());
                }
                let r = self
                    .actor
                    .act(&arg_str(a, 0), &arg_str(a, 1), &arg_str(a, 2));
                if let Some(p) = appapi::act::take_private() {
                    std::thread::spawn(move || crate::elevate::show_private(&p.title, &p.text));
                }
                to_value(r)
            }
            "Progress" => {
                self.full()?;
                to_value(self.actor.progress())
            }
            "Copy" => {
                self.full()?;
                let t = arg_str(a, 0);
                // Go: valid UTF-8 without NUL, else nothing is copied.
                if t.contains('\0') {
                    return Ok(json!(false));
                }
                (self.window)(WindowCmd::Copy(t));
                Ok(json!(true))
            }
            "SetPrefs" => {
                let zoom = a.get(2).and_then(Value::as_f64).unwrap_or(100.0) as i64;
                to_value(self.looks.set(&arg_str(a, 0), &arg_str(a, 1), zoom))
            }
            "Pending" => {
                self.full()?;
                Ok(json!(files::take_open_request()))
            }
            "OpenElevated" => {
                if self.mode == "full" {
                    return Ok(json!("already elevated"));
                }
                match crate::elevate::relaunch(&[]) {
                    Ok(()) => {
                        (self.window)(WindowCmd::Quit);
                        Ok(json!(""))
                    }
                    Err(e) => Ok(json!(e)),
                }
            }
            "SelftestDone" => {
                self.selftest_done(&arg_str(a, 0));
                Ok(Value::Null)
            }
            "Probe" => {
                let kind = arg_str(a, 0);
                let mut c = self.probe_counts.lock().map_err(|e| e.to_string())?;
                match kind.as_str() {
                    "click" => c.clicks += 1,
                    "key" => c.keys += 1,
                    _ => {}
                }
                let out = c.clone();
                drop(c);
                self.save_probe(&out);
                to_value(out)
            }
            "ProbeConfirm" => {
                let yes = crate::elevate::confirm("ABA confirm", "Probe: let the program go?");
                let mut c = self.probe_counts.lock().map_err(|e| e.to_string())?;
                c.confirm = if yes { "yes" } else { "no" }.into();
                let out = c.clone();
                drop(c);
                self.save_probe(&out);
                to_value(out)
            }
            other => Err(format!("no method {other}")),
        }
    }

    fn info(&self) -> types::Info {
        let mut info = types::Info {
            mode: self.mode.clone(),
            elevated: self.elevated,
            version: self.version.clone(),
            alert: self.alert.clone(),
            runtime: crate::host::runtime_version(),
            guard: self.guard.status(),
            selftest: self.selftest,
            probe: self.probe,
            prefs: self.looks.prefs(),
            lang: self.looks.lang(),
            system_theme: self.looks.system_theme(),
            ..Default::default()
        };
        if self.mode == "full" {
            info.tour = shims::tour_left();
            info.welcome = !files::welcomed();
            if let Ok(src) = self.source() {
                info.whats_new = shims::whatsnew_card(&src);
            }
        }
        info
    }

    fn save_probe(&self, c: &types::ProbeCounts) {
        if let Ok(b) = serde_json::to_vec(c) {
            let _ = files::write_atomic(&files::probe_file(), &b);
        }
    }

    /// selftest_done writes the page's report (with the guard's counts) and
    /// closes the window (Go: API.SelftestDone).
    fn selftest_done(&self, report: &str) {
        let page: Value = serde_json::from_str(report).unwrap_or(Value::Null);
        let page_error = page
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        let guard = self.guard.status();
        let mut problems: Vec<String> = Vec::new();
        if !page_error.is_empty() {
            problems.push(page_error);
        }
        if !guard.ok {
            problems.push(format!("guard: {}", guard.error));
        }
        let out = json!({
            "ok": problems.is_empty(),
            "problems": problems,
            "guard": guard,
            "page": page,
        });
        let b = serde_json::to_vec_pretty(&out).unwrap_or_default();
        let _ = files::write_atomic(&files::selftest_file(), &b);
        if let Some(p) = &self.selftest_out {
            let _ = std::fs::write(p, &b);
        }
        self.done.store(true, Ordering::SeqCst);
        (self.window)(WindowCmd::Quit);
    }
}
