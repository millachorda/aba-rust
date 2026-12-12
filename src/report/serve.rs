//! Handing the page to the browser (Go: `serve.go`).

use std::fmt;
use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const GONE: &str = "This report was already shown once and isn't kept here. To see it again, open it from ABA again.";
/// Go's `ReadHeaderTimeout`.
const READ_HEADER_TIMEOUT: Duration = Duration::from_secs(10);
/// How often the accept loop looks for a new connection (std's listeners
/// can't be woken from another thread, so `close` flips a flag it sees).
const POLL: Duration = Duration::from_millis(25);

/// Once hands one page to the browser, one time, from this computer only.
///
/// It listens on 127.0.0.1 (nothing on the network can reach it) at a
/// random port, and answers only at a path made of 128 random bits: nothing
/// on this computer can guess the address. The first time the page is
/// fetched, it's sent and the server stops: a second fetch, by the browser
/// reloading it or anything else, finds nothing there. The page is sent with
/// no-store, so the browser doesn't keep a copy in its cache either.
pub struct Once {
    pub url: String,

    sent: Arc<Sent>,
    stop: Arc<AtomicBool>,
    accept: Mutex<Option<JoinHandle<()>>>,
}

#[derive(Default)]
struct Sent {
    /// (served, loaded): asked for once; and sent whole.
    st: Mutex<(bool, bool)>,
    loaded: Condvar,
}

/// Serve starts handing out page. Wait for it to be loaded, then close
/// (dropping it closes it too).
pub fn serve(page: Vec<u8>) -> anyhow::Result<Once> {
    let ln = TcpListener::bind("127.0.0.1:0")?;
    ln.set_nonblocking(true)?;
    let mut key = [0u8; 16];
    crate::clipbait::rand_bytes(&mut key);
    let host = ln.local_addr()?.to_string();
    let path = format!(
        "/{}",
        key.iter().map(|b| format!("{b:02x}")).collect::<String>()
    );
    let o = Once {
        url: format!("http://{host}{path}"),
        sent: Arc::default(),
        stop: Arc::default(),
        accept: Mutex::new(None),
    };
    let (sent, stop, page) = (o.sent.clone(), o.stop.clone(), Arc::<[u8]>::from(page));
    let h = thread::spawn(move || {
        while !stop.load(Ordering::SeqCst) {
            match ln.accept() {
                Ok((c, _)) => {
                    let (sent, page, host, path) =
                        (sent.clone(), page.clone(), host.clone(), path.clone());
                    thread::spawn(move || {
                        let _ = handle(c, &page, &host, &path, &sent);
                    });
                }
                Err(_) => thread::sleep(POLL),
            }
        }
    });
    *o.accept.lock().unwrap() = Some(h);
    Ok(o)
}

/// One request: the page the first time it's asked for at its address by its
/// own name, 410 after that, 404 for anything else.
fn handle(mut c: TcpStream, page: &[u8], host: &str, path: &str, sent: &Sent) -> io::Result<()> {
    c.set_nonblocking(false)?;
    c.set_read_timeout(Some(READ_HEADER_TIMEOUT))?;
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let end = loop {
        let n = c.read(&mut tmp)?;
        if n == 0 {
            return Ok(());
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i;
        }
        if buf.len() > 1 << 20 {
            return Ok(()); // Go's DefaultMaxHeaderBytes
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut hl = head.split("\r\n");
    let mut req = hl.next().unwrap_or_default().split(' ');
    let (method, target) = (
        req.next().unwrap_or_default(),
        req.next().unwrap_or_default(),
    );
    let (mut req_host, mut body) = ("", 0usize);
    for h in hl {
        let Some((k, v)) = h.split_once(':') else {
            continue;
        };
        if k.eq_ignore_ascii_case("host") {
            req_host = v.trim();
        } else if k.eq_ignore_ascii_case("content-length") {
            body = v.trim().parse().unwrap_or(0);
        }
    }
    // Read the body (a POST's) before answering: on Windows, closing a
    // socket with unread data resets it, and the client may lose the answer.
    let mut left = body.min(1 << 20).saturating_sub(buf.len() - end - 4);
    while left > 0 {
        let n = c.read(&mut tmp[..left.min(4096)])?;
        if n == 0 {
            break;
        }
        left -= n;
    }
    // Only this address, by its own name (not a name some web page pointed
    // at 127.0.0.1), and only a plain GET.
    let req_path = target.split('?').next().unwrap_or_default();
    if req_path != path || req_host != host || method != "GET" {
        return respond(
            &mut c,
            "404 Not Found",
            "text/plain; charset=utf-8",
            b"404 page not found\n",
        );
    }
    let first = {
        let mut st = sent.st.lock().unwrap();
        let first = !st.0;
        st.0 = true;
        first
    };
    if !first {
        return respond(
            &mut c,
            "410 Gone",
            "text/plain; charset=utf-8",
            format!("{GONE}\n").as_bytes(),
        );
    }
    let r = respond(&mut c, "200 OK", "text/html; charset=utf-8", page);
    sent.st.lock().unwrap().1 = true;
    sent.loaded.notify_all();
    r
}

fn respond(c: &mut TcpStream, status: &str, ctype: &str, body: &[u8]) -> io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nReferrer-Policy: no-referrer\r\nX-Frame-Options: DENY\r\nContent-Security-Policy: {CSP}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    c.write_all(head.as_bytes())?;
    c.write_all(body)?;
    c.flush()?;
    c.shutdown(Shutdown::Write)
}

/// ErrNotOpened: nothing fetched the page in time (find it with `downcast_ref`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ErrNotOpened;

impl fmt::Display for ErrNotOpened {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the page wasn't opened in time")
    }
}

impl std::error::Error for ErrNotOpened {}

impl Once {
    /// Wait waits until the page has been sent, or for at most d.
    pub fn wait(&self, d: Duration) -> anyhow::Result<()> {
        let st = self.sent.st.lock().unwrap();
        let (st, _) = self
            .sent
            .loaded
            .wait_timeout_while(st, d, |s| !s.1)
            .unwrap();
        if st.1 {
            Ok(())
        } else {
            Err(ErrNotOpened.into())
        }
    }

    /// Close stops the server. A page that's still being sent finishes: each
    /// connection has its own thread. Closing twice is fine.
    pub fn close(&self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept.lock().unwrap().take() {
            let _ = h.join(); // drops the listener: nothing answers there after this
        }
    }
}

impl Drop for Once {
    fn drop(&mut self) {
        self.close();
    }
}

/// OpenTime is how long the browser gets to open the page.
pub const OPEN_TIME: Duration = Duration::from_secs(3 * 60);

/// Show opens page in the browser of the person at the screen (see
/// [`open`](super::open)), waits until it has loaded and stops serving it.
pub fn show(page: Vec<u8>) -> anyhow::Result<()> {
    show_with(page, super::open)
}

/// show with the browser swapped (Go swaps the `open` variable in tests).
pub(super) fn show_with(
    page: Vec<u8>,
    open: impl FnOnce(&str) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let o = serve(page)?;
    open(&o.url)?;
    o.wait(OPEN_TIME)
}
