//! The page's lock-down (Go: main.guard): it may show only its own files.
//! Navigations elsewhere, new windows, downloads and unknown messages are
//! refused and counted for the self-test.

use std::sync::Mutex;
use std::sync::atomic::{AtomicI64, Ordering};

use aba::appapi::types::GuardStatus;

/// The page's origin (wry serves the "wails" protocol here, as Wails did).
pub const ORIGIN: &str = "http://wails.localhost";

#[derive(Default)]
pub struct Guard {
    navigations: AtomicI64,
    frames: AtomicI64,
    new_windows: AtomicI64,
    downloads: AtomicI64,
    ipc: AtomicI64,
    last: Mutex<String>,
    error: Mutex<String>,
}

/// allowed_navigation: only the app's own pages (Go: allowedNavigation).
pub fn allowed_navigation(url: &str) -> bool {
    url == ORIGIN || url.starts_with(&format!("{ORIGIN}/")) || url == "about:blank"
}

pub enum Blocked {
    Navigation,
    NewWindow,
    Download,
    Ipc,
}

impl Guard {
    pub fn blocked(&self, what: Blocked, detail: &str) {
        let (n, words) = match what {
            Blocked::Navigation => (&self.navigations, "navigation to "),
            Blocked::NewWindow => (&self.new_windows, "new window for "),
            Blocked::Download => (&self.downloads, "download "),
            Blocked::Ipc => (&self.ipc, "message "),
        };
        n.fetch_add(1, Ordering::SeqCst);
        if let Ok(mut l) = self.last.lock() {
            *l = format!("{words}{}", detail.chars().take(120).collect::<String>());
        }
    }

    pub fn failed(&self, e: String) {
        if let Ok(mut l) = self.error.lock() {
            *l = e;
        }
    }

    pub fn status(&self) -> GuardStatus {
        let error = self.error.lock().map(|e| e.clone()).unwrap_or_default();
        GuardStatus {
            ok: error.is_empty(),
            error,
            navigations: self.navigations.load(Ordering::SeqCst),
            frames: self.frames.load(Ordering::SeqCst),
            new_windows: self.new_windows.load(Ordering::SeqCst),
            downloads: self.downloads.load(Ordering::SeqCst),
            ipc: self.ipc.load(Ordering::SeqCst),
            last_blocked: self.last.lock().map(|l| l.clone()).unwrap_or_default(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation() {
        assert!(allowed_navigation("http://wails.localhost/index.html"));
        assert!(allowed_navigation("http://wails.localhost"));
        assert!(!allowed_navigation("http://wails.localhost.evil.com/"));
        assert!(!allowed_navigation("https://example.com/"));
        assert!(!allowed_navigation("file:///C:/x.html"));
    }
}
