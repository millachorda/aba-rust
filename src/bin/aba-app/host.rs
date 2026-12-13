//! The window: a frameless WebView2 window showing upstream's page from
//! `wails://` (http://wails.localhost), with the bridge the page expects from
//! Wails (window.go.main.API, window.runtime) and Wails' drag and resize
//! areas (`--wails-draggable`).

use std::borrow::Cow;
use std::sync::Arc;

use serde_json::Value;
use tao::dpi::LogicalSize;
use tao::event::{Event, StartCause, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
use tao::platform::windows::WindowBuilderExtWindows;
use tao::window::{ResizeDirection, WindowBuilder};
use wry::http::{Request, Response, header};
use wry::{WebContext, WebViewBuilder, WebViewBuilderExtWindows};

use crate::api::{Api, WindowCmd};
use crate::guard::{self, Blocked, Guard};

include!(concat!(env!("OUT_DIR"), "/frontend.rs"));

/// What the worker threads ask of the window's thread.
pub enum UserEvent {
    Reply { id: u64, ok: bool, json: String },
    Cmd(WindowCmd),
}

pub struct Options {
    pub dark: bool,
    pub data_dir: std::path::PathBuf,
}

/// Names the page may call on window.go.main.API (js/bridge.js).
const METHODS: &[&str] = &[
    "Info",
    "Snapshot",
    "Alert",
    "History",
    "Baits",
    "Settings",
    "Locked",
    "Catalog",
    "Trusted",
    "WelcomeDone",
    "SetupLeft",
    "WhatsNewSeen",
    "Act",
    "Progress",
    "OpenElevated",
    "Copy",
    "SetPrefs",
    "Pending",
    "SelftestDone",
    "Probe",
    "ProbeConfirm",
];

fn init_script() -> String {
    let names = serde_json::to_string(METHODS).unwrap_or_default();
    format!(
        r#"(() => {{
  const post = m => window.ipc.postMessage(JSON.stringify(m));
  const pending = new Map(); let n = 0;
  Object.defineProperty(window, '__abaReply', {{ value: (id, ok, v) => {{
    const p = pending.get(id); if (!p) return; pending.delete(id);
    if (ok) p[0](v); else p[1](new Error(String(v)));
  }} }});
  const API = {{}};
  for (const name of {names}) API[name] = (...a) => new Promise((res, rej) => {{
    const id = ++n; pending.set(id, [res, rej]); post({{ t: 'call', id, m: name, a }});
  }});
  Object.freeze(API);
  Object.defineProperty(window, 'go', {{ value: Object.freeze({{ main: Object.freeze({{ API }}) }}) }});
  Object.defineProperty(window, 'runtime', {{ value: Object.freeze({{
    WindowMinimise: () => post({{ t: 'min' }}),
    WindowToggleMaximise: () => post({{ t: 'max' }}),
    Quit: () => post({{ t: 'quit' }}),
  }}) }});
  // Wails' frameless window: drag by --wails-draggable areas, resize at the edges.
  const draggable = el => {{
    for (; el && el.nodeType === 1; el = el.parentElement) {{
      const v = getComputedStyle(el).getPropertyValue('--wails-draggable').trim();
      if (v === 'drag') return true; if (v === 'no-drag') return false;
    }}
    return false;
  }};
  const EDGE = 6;
  const edge = e => {{
    const w = window.innerWidth, h = window.innerHeight;
    const l = e.clientX < EDGE, r = e.clientX > w - EDGE, t = e.clientY < EDGE, b = e.clientY > h - EDGE;
    return (t ? 'n' : b ? 's' : '') + (l ? 'w' : r ? 'e' : '');
  }};
  const cursors = {{ n: 'ns-resize', s: 'ns-resize', e: 'ew-resize', w: 'ew-resize', ne: 'nesw-resize', sw: 'nesw-resize', nw: 'nwse-resize', se: 'nwse-resize' }};
  let maxed = false;
  window.addEventListener('mousemove', e => {{
    const d = maxed ? '' : edge(e);
    document.documentElement.style.cursor = d ? cursors[d] : '';
  }}, true);
  window.addEventListener('mousedown', e => {{
    if (e.button !== 0) return;
    const d = maxed ? '' : edge(e);
    if (d) {{ e.preventDefault(); post({{ t: 'resize', d }}); return; }}
    if (draggable(e.target)) {{
      if (e.detail === 2) post({{ t: 'max' }}); else post({{ t: 'drag' }});
    }}
  }}, true);
  Object.defineProperty(window, '__abaMaxed', {{ value: v => {{ maxed = v; }} }});
}})();"#
    )
}

/// The page's Content-Security-Policy (Go: contentSecurityPolicy): only its
/// own scripts and the import map inline in index.html, by hash.
fn content_security_policy(index: &[u8]) -> String {
    use base64::Engine;
    use sha2::Digest;
    let html = String::from_utf8_lossy(index);
    let re = regex::Regex::new(r#"(?s)<script type="importmap">(.*?)</script>"#).expect("regex");
    let hash = re
        .captures(&html)
        .map(|c| {
            base64::engine::general_purpose::STANDARD.encode(sha2::Sha256::digest(c[1].as_bytes()))
        })
        .map(|h| format!(" 'sha256-{h}'"))
        .unwrap_or_default();
    format!(
        "default-src 'none'; script-src 'self'{hash}; style-src 'self'; font-src 'self'; img-src 'self'; \
         connect-src 'none'; media-src 'none'; object-src 'none'; frame-src 'none'; child-src 'none'; \
         worker-src 'none'; manifest-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    )
}

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "woff2" => "font/woff2",
        "json" => "application/json",
        _ => "application/octet-stream",
    }
}

fn serve(csp: &str, req: &Request<Vec<u8>>) -> Response<Cow<'static, [u8]>> {
    let mut path = req.uri().path().trim_start_matches('/').to_string();
    if path.is_empty() {
        path = "index.html".into();
    }
    let file = FRONTEND.iter().find(|(p, _)| *p == path);
    let mut b = Response::builder()
        .header("X-Content-Type-Options", "nosniff")
        .header("Referrer-Policy", "no-referrer")
        .header(header::CACHE_CONTROL, "no-store");
    match file {
        Some((p, data)) => {
            b = b.header(header::CONTENT_TYPE, mime(p));
            if p.ends_with(".html") {
                b = b.header("Content-Security-Policy", csp);
            }
            b.status(200).body(Cow::Borrowed(*data))
        }
        None => b.status(404).body(Cow::Borrowed(&b"not found"[..])),
    }
    .unwrap_or_else(|_| Response::new(Cow::Borrowed(&b""[..])))
}

pub fn runtime_version() -> String {
    wry::webview_version().unwrap_or_default()
}

fn resize_dir(d: &str) -> Option<ResizeDirection> {
    Some(match d {
        "n" => ResizeDirection::North,
        "s" => ResizeDirection::South,
        "e" => ResizeDirection::East,
        "w" => ResizeDirection::West,
        "ne" => ResizeDirection::NorthEast,
        "nw" => ResizeDirection::NorthWest,
        "se" => ResizeDirection::SouthEast,
        "sw" => ResizeDirection::SouthWest,
        _ => return None,
    })
}

/// run opens the window and returns when it's closed. `make_api` gets the
/// proxy the API uses to reach the window.
pub fn run(
    opts: Options,
    guard: Arc<Guard>,
    make_api: impl FnOnce(EventLoopProxy<UserEvent>) -> Api,
    on_proxy: impl FnOnce(EventLoopProxy<UserEvent>),
) -> anyhow::Result<()> {
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();
    on_proxy(proxy.clone());
    let api = Arc::new(make_api(proxy.clone()));

    let bg = if opts.dark {
        (0x0b, 0x0c, 0x0b, 0xff)
    } else {
        (0xee, 0xf2, 0xee, 0xff)
    };
    let window = WindowBuilder::new()
        .with_title("ABA")
        .with_window_classname("ABAAppWindow")
        .with_decorations(false)
        .with_undecorated_shadow(true)
        .with_inner_size(LogicalSize::new(1440.0, 900.0))
        .with_min_inner_size(LogicalSize::new(1100.0, 720.0))
        .with_visible(false)
        .build(&event_loop)?;
    crate::fit::fit_work_area(&window);

    let index = FRONTEND
        .iter()
        .find(|(p, _)| *p == "index.html")
        .map(|(_, d)| *d)
        .unwrap_or(&[]);
    let csp = content_security_policy(index);
    let mut ctx = WebContext::new(Some(opts.data_dir.clone()));

    let ipc_api = api.clone();
    let ipc_proxy = proxy.clone();
    let ipc_guard = guard.clone();
    let nav_guard = guard.clone();
    let win_guard = guard.clone();
    let dl_guard = guard.clone();
    let webview = WebViewBuilder::new_with_web_context(&mut ctx)
        .with_background_color(bg)
        .with_initialization_script_for_main_only(init_script(), true)
        .with_custom_protocol("wails".into(), move |_id, req| serve(&csp, &req))
        .with_url(format!("{}/index.html", guard::ORIGIN))
        .with_devtools(false)
        .with_hotkeys_zoom(false)
        .with_back_forward_navigation_gestures(false)
        .with_general_autofill_enabled(false)
        .with_default_context_menus(false)
        .with_browser_accelerator_keys(false)
        .with_clipboard(false)
        .with_navigation_handler(move |url| {
            let ok = guard::allowed_navigation(&url);
            if !ok {
                nav_guard.blocked(Blocked::Navigation, &url);
            }
            ok
        })
        .with_new_window_req_handler(move |url, _features| {
            win_guard.blocked(Blocked::NewWindow, &url);
            wry::NewWindowResponse::Deny
        })
        .with_download_started_handler(move |url, _path| {
            dl_guard.blocked(Blocked::Download, &url);
            false
        })
        .with_ipc_handler(move |req: Request<String>| {
            let Ok(msg) = serde_json::from_str::<Value>(req.body()) else {
                ipc_guard.blocked(Blocked::Ipc, req.body());
                return;
            };
            match msg.get("t").and_then(Value::as_str).unwrap_or("") {
                "call" => {
                    let id = msg.get("id").and_then(Value::as_u64).unwrap_or(0);
                    let m = msg
                        .get("m")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string();
                    let a = msg
                        .get("a")
                        .and_then(Value::as_array)
                        .cloned()
                        .unwrap_or_default();
                    let api = ipc_api.clone();
                    let proxy = ipc_proxy.clone();
                    std::thread::spawn(move || {
                        let (ok, json) = match api.call(&m, &a) {
                            Ok(v) => (true, aba::gojson::go_escape(v.to_string())),
                            Err(e) => (false, serde_json::to_string(&e).unwrap_or_default()),
                        };
                        let _ = proxy.send_event(UserEvent::Reply { id, ok, json });
                    });
                }
                "min" | "max" | "quit" | "drag" | "resize" => {
                    let _ = ipc_proxy.send_event(UserEvent::Cmd(WindowCmd::Frame(msg)));
                }
                other => ipc_guard.blocked(Blocked::Ipc, other),
            }
        })
        .build(&window)?;

    event_loop.run(move |event, _, flow| {
        *flow = ControlFlow::Wait;
        match event {
            Event::NewEvents(StartCause::Init) => {
                window.set_visible(true);
                window.set_focus();
            }
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => *flow = ControlFlow::Exit,
            Event::WindowEvent {
                event: WindowEvent::Resized(_),
                ..
            } => {
                let _ = webview.evaluate_script(&format!(
                    "window.__abaMaxed && window.__abaMaxed({})",
                    window.is_maximized()
                ));
            }
            Event::UserEvent(UserEvent::Reply { id, ok, json }) => {
                let _ = webview.evaluate_script(&format!("window.__abaReply({id},{ok},{json})"));
            }
            Event::UserEvent(UserEvent::Cmd(cmd)) => match cmd {
                WindowCmd::Quit => *flow = ControlFlow::Exit,
                WindowCmd::Copy(t) => crate::clip::set_text(&t),
                WindowCmd::Frame(m) => match m.get("t").and_then(Value::as_str).unwrap_or("") {
                    "min" => window.set_minimized(true),
                    "max" => window.set_maximized(!window.is_maximized()),
                    "quit" => *flow = ControlFlow::Exit,
                    "drag" => {
                        let _ = window.drag_window();
                    }
                    "resize" => {
                        if let Some(d) = m.get("d").and_then(Value::as_str).and_then(resize_dir) {
                            let _ = window.drag_resize_window(d);
                        }
                    }
                    _ => {}
                },
            },
            _ => {}
        }
    });
}
