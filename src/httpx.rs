//! The HTTP client every module uses (Go: `net/http` default client).
//!
//! Like Go on Windows: certificates are checked against the Windows store
//! (SChannel through `native-tls`), so TLS-inspecting proxies trusted by the
//! machine work, and `HTTPS_PROXY`/`HTTP_PROXY`/`NO_PROXY` are honoured.
//!
//! Also Go's `context.WithTimeout` for the `&AtomicBool` the port passes as
//! ctx: [`with_deadline`], and [`remaining`] so a request doesn't outlive it.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// A client with an overall timeout per request.
pub fn agent(timeout: Duration) -> anyhow::Result<ureq::Agent> {
    let tls = native_tls::TlsConnector::new()?;
    Ok(ureq::AgentBuilder::new()
        .tls_connector(Arc::new(tls))
        .try_proxy_from_env(true)
        .timeout(timeout)
        .build())
}

/// Flags with a deadline, by address, for [`remaining`].
static DEADLINES: Mutex<Vec<(usize, Instant)>> = Mutex::new(Vec::new());

/// How often the timer looks at a parent flag: a plain `AtomicBool` can't wake it.
const PARENT_TICK: Duration = Duration::from_millis(100);

/// Go's `ctx, cancel := context.WithTimeout(parent, d); defer cancel()`: runs f
/// with a flag that turns true once parent is set (seen within 100 ms), d has
/// passed, or f has returned. One timer thread, woken and joined as f returns.
/// Callers see an expired deadline as a cancel ("context canceled", not Go's
/// "context deadline exceeded").
pub fn with_deadline<R>(
    parent: Option<&AtomicBool>,
    d: Duration,
    f: impl FnOnce(&Arc<AtomicBool>) -> R,
) -> R {
    let until = Instant::now() + d;
    let flag = Arc::new(AtomicBool::new(false));
    let key = Arc::as_ptr(&flag) as usize;
    lock(&DEADLINES).push((key, until));
    let done = (Mutex::new(false), Condvar::new());

    /// Ends the timer and the deadline even if f panics.
    struct Cancel<'a>(&'a (Mutex<bool>, Condvar), &'a AtomicBool, usize);
    impl Drop for Cancel<'_> {
        fn drop(&mut self) {
            self.1.store(true, Ordering::SeqCst);
            lock(&DEADLINES).retain(|e| e.0 != self.2);
            *lock(&self.0.0) = true;
            self.0.1.notify_all();
        }
    }

    std::thread::scope(|s| {
        let _cancel = Cancel(&done, &flag, key);
        s.spawn(|| {
            let mut g = lock(&done.0);
            while !*g {
                let now = Instant::now();
                if now >= until || parent.is_some_and(|p| p.load(Ordering::SeqCst)) {
                    flag.store(true, Ordering::SeqCst);
                    return;
                }
                let wait = if parent.is_some() {
                    (until - now).min(PARENT_TICK)
                } else {
                    until - now
                };
                g = done
                    .1
                    .wait_timeout(g, wait)
                    .unwrap_or_else(PoisonError::into_inner)
                    .0;
            }
        });
        f(&flag)
    })
}

/// How long until the deadline of a flag from [`with_deadline`] (zero once
/// passed); None for any other flag.
pub fn remaining(cancel: &AtomicBool) -> Option<Duration> {
    let key = cancel as *const AtomicBool as usize;
    let now = Instant::now();
    lock(&DEADLINES)
        .iter()
        .filter(|e| e.0 == key)
        .map(|e| e.1.saturating_duration_since(now))
        .min()
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::thread::sleep;

    #[test]
    fn builds() {
        super::agent(std::time::Duration::from_secs(1)).unwrap();
    }

    /// Waits up to 5 s for f; reports whether it became true.
    fn soon(f: impl Fn() -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(5);
        while Instant::now() < end {
            if f() {
                return true;
            }
            sleep(Duration::from_millis(5));
        }
        false
    }

    #[test]
    fn deadline_fires_after_d() {
        let t = Instant::now();
        with_deadline(None, Duration::from_millis(100), |c| {
            assert!(!c.load(Ordering::SeqCst));
            assert!(remaining(c).is_some_and(|r| r <= Duration::from_millis(100)));
            assert!(soon(|| c.load(Ordering::SeqCst)));
            assert!(t.elapsed() >= Duration::from_millis(100));
            assert_eq!(remaining(c), Some(Duration::ZERO));
        });
    }

    #[test]
    fn deadline_fires_when_parent_set() {
        let parent = AtomicBool::new(false);
        with_deadline(Some(&parent), Duration::from_secs(3600), |c| {
            sleep(Duration::from_millis(150));
            assert!(!c.load(Ordering::SeqCst));
            parent.store(true, Ordering::SeqCst);
            assert!(soon(|| c.load(Ordering::SeqCst)));
        });
    }

    #[test]
    fn deadline_ends_with_f() {
        let parent = AtomicBool::new(false);
        for p in [None, Some(&parent)] {
            let t = Instant::now();
            let c = with_deadline(p, Duration::from_secs(3600), Arc::clone);
            // The timer thread is joined: a 1 h wait would show here.
            assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
            assert!(
                c.load(Ordering::SeqCst),
                "returning cancels, like Go's defer cancel()"
            );
            assert_eq!(remaining(&c), None);
        }
        assert_eq!(remaining(&AtomicBool::new(false)), None);
    }
}
