//! Shared helpers for the admin integration tests (Go: `requireAdmin` and the
//! audit/subscription setup repeated in each `_test.go`).

use aba::{evtlog, winsec};
use std::sync::Arc;
use std::thread::JoinHandle;

/// Go's `requireAdmin`: false (skip) unless ABA_INTEGRATION=1; then it must
/// be an elevated shell.
pub fn require_admin() -> bool {
    if std::env::var("ABA_INTEGRATION").as_deref() != Ok("1") {
        eprintln!("set ABA_INTEGRATION=1 (admin) to run");
        return false;
    }
    assert!(
        winsec::is_elevated(),
        "integration tests need an elevated shell"
    );
    true
}

/// Turns file-system auditing on; puts the original setting back on drop
/// (Go: `defer winsec.SetFileSystemAudit(orig)`).
pub struct Audit(u32);

impl Drop for Audit {
    fn drop(&mut self) {
        let _ = winsec::set_file_system_audit(self.0);
    }
}

pub fn audit_on() -> Audit {
    let orig = winsec::file_system_audit().expect("file_system_audit");
    let a = Audit(orig);
    winsec::ensure_file_system_audit().expect("ensure_file_system_audit");
    a
}

/// A Security-log subscription delivering each event's XML to a callback on
/// its own thread (Go: `go sub.Run(ctx, f)`); cancelled and joined on drop.
pub struct Stream(Arc<evtlog::Subscription>, Option<JoinHandle<()>>);

impl Drop for Stream {
    fn drop(&mut self) {
        self.0.cancel();
        if let Some(h) = self.1.take() {
            let _ = h.join();
        }
    }
}

pub fn stream(query: &str, f: impl FnMut(&str) + Send + 'static) -> Stream {
    let sub = Arc::new(evtlog::subscribe("Security", query, "").expect("subscribe"));
    let s = Arc::clone(&sub);
    let h = std::thread::spawn(move || {
        let _ = s.run(f);
    });
    Stream(sub, Some(h))
}

/// `strings.EqualFold`.
#[allow(dead_code)] // not every test file compares names
pub fn equal_fold(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}
