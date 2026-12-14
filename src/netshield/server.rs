//! The DNS listener: UDP and TCP on one address and port, each query handed
//! to `handle` (Go: `netshield.Server`).

use std::io::{ErrorKind, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use super::resolver::{parse_question, refuse_with, truncate};

/// Answers one query (tcp: it came over TCP); None sends nothing.
pub type Handler = Arc<dyn Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync>;
pub type Logf = Arc<dyn Fn(String) + Send + Sync>;

/// At most this many queries are answered at once.
const MAX_BUSY: usize = 256;
/// How often the loops look at the stop flag.
const TICK: Duration = Duration::from_millis(200);

struct Running {
    at: SocketAddr,
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
}

pub struct Server {
    pub addr: IpAddr,
    pub port: u16,
    pub handle: Handler,
    pub logf: Option<Logf>,
    run: Mutex<Option<Running>>,
}

struct Busy(Arc<AtomicUsize>);

impl Busy {
    fn take(n: &Arc<AtomicUsize>) -> Option<Busy> {
        n.try_update(Ordering::SeqCst, Ordering::SeqCst, |v| {
            (v < MAX_BUSY).then_some(v + 1)
        })
        .ok()
        .map(|_| Busy(n.clone()))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Server {
    pub fn new(addr: IpAddr, port: u16, handle: Handler, logf: Option<Logf>) -> Server {
        Server {
            addr,
            port,
            handle,
            logf,
            run: Mutex::new(None),
        }
    }

    /// start listens on UDP and then TCP on the port UDP got; without TCP it
    /// still answers over UDP.
    pub fn start(&self) -> std::io::Result<()> {
        let mut g = self.run.lock().unwrap_or_else(PoisonError::into_inner);
        if g.is_some() {
            return Ok(());
        }
        let udp = UdpSocket::bind(SocketAddr::new(self.addr, self.port))?;
        let at = udp.local_addr()?;
        udp.set_read_timeout(Some(TICK))?;
        let stop = Arc::new(AtomicBool::new(false));
        let busy = Arc::new(AtomicUsize::new(0));
        let mut threads = Vec::new();
        match TcpListener::bind(at) {
            Ok(l) => {
                l.set_nonblocking(true)?;
                let (h, s, b) = (self.handle.clone(), stop.clone(), busy.clone());
                threads.push(thread::spawn(move || serve_tcp(l, h, s, b)));
            }
            Err(e) => {
                if let Some(f) = &self.logf {
                    f(format!("netshield: no DNS over TCP ({e}); UDP only"));
                }
            }
        }
        let (h, s) = (self.handle.clone(), stop.clone());
        threads.push(thread::spawn(move || serve_udp(udp, h, s, busy)));
        *g = Some(Running { at, stop, threads });
        Ok(())
    }

    /// Where it listens; None when it doesn't.
    pub fn addr_port(&self) -> Option<SocketAddr> {
        self.run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(|r| r.at)
    }

    pub fn stop(&self) {
        let r = self
            .run
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(r) = r {
            r.stop.store(true, Ordering::SeqCst);
            for t in r.threads {
                let _ = t.join();
            }
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop();
    }
}

fn serve_udp(c: UdpSocket, h: Handler, stop: Arc<AtomicBool>, busy: Arc<AtomicUsize>) {
    let c = Arc::new(c);
    let mut buf = [0u8; 4096];
    while !stop.load(Ordering::SeqCst) {
        let (n, from) = match c.recv_from(&mut buf) {
            Ok(x) => x,
            Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => continue,
            Err(_) => continue, // Windows reports an ICMP "port unreachable" for an earlier send here
        };
        let q = buf[..n].to_vec();
        let Some(slot) = Busy::take(&busy) else {
            if let Some(r) = refuse_with(&q, 2) {
                let _ = c.send_to(&r, from);
            }
            continue;
        };
        let (c, h) = (c.clone(), h.clone());
        thread::spawn(move || {
            let _slot = slot;
            let Ok(Some(mut resp)) =
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(&q, false)))
            else {
                return;
            };
            let edns = parse_question(&q).is_some_and(|q| q.edns);
            if resp.len() > 512 && (!edns || q.len() < 12) {
                resp = truncate(&resp);
            }
            let _ = c.send_to(&resp, from);
        });
    }
}

fn serve_tcp(l: TcpListener, h: Handler, stop: Arc<AtomicBool>, busy: Arc<AtomicUsize>) {
    let conns: Arc<AtomicUsize> = Arc::new(AtomicUsize::new(0));
    while !stop.load(Ordering::SeqCst) {
        let c = match l.accept() {
            Ok((c, _)) => c,
            Err(_) => {
                thread::sleep(Duration::from_millis(20));
                continue;
            }
        };
        let (h, s, b, n) = (h.clone(), stop.clone(), busy.clone(), conns.clone());
        n.fetch_add(1, Ordering::SeqCst);
        thread::spawn(move || {
            serve_conn(c, &h, &s, &b);
            n.fetch_sub(1, Ordering::SeqCst);
        });
    }
    let end = Instant::now() + Duration::from_secs(5);
    while conns.load(Ordering::SeqCst) > 0 && Instant::now() < end {
        thread::sleep(Duration::from_millis(20));
    }
}

fn serve_conn(mut c: TcpStream, h: &Handler, stop: &AtomicBool, busy: &Arc<AtomicUsize>) {
    let _ = c.set_nonblocking(false);
    for _ in 0..32 {
        if stop.load(Ordering::SeqCst) {
            return;
        }
        let _ = c.set_read_timeout(Some(Duration::from_secs(10)));
        let _ = c.set_write_timeout(Some(Duration::from_secs(10)));
        let mut hdr = [0u8; 2];
        if c.read_exact(&mut hdr).is_err() {
            return;
        }
        let mut q = vec![0u8; u16::from_be_bytes(hdr) as usize];
        if c.read_exact(&mut q).is_err() {
            return;
        }
        let slot = loop {
            if let Some(s) = Busy::take(busy) {
                break s;
            }
            if stop.load(Ordering::SeqCst) {
                return;
            }
            thread::sleep(Duration::from_millis(5));
        };
        let resp = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h(&q, true)))
            .ok()
            .flatten();
        drop(slot);
        let Some(resp) = resp else {
            return;
        };
        let mut frame = (resp.len() as u16).to_be_bytes().to_vec();
        frame.extend_from_slice(&resp);
        if c.write_all(&frame).is_err() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_udp_and_tcp_on_port_0() {
        let h: Handler = Arc::new(|q: &[u8], tcp| {
            let mut r = q.to_vec();
            r[2] |= 0x80;
            r[3] = u8::from(tcp);
            Some(r)
        });
        let s = Server::new("127.0.0.1".parse().unwrap(), 0, h, None);
        s.start().unwrap();
        let at = s.addr_port().unwrap();
        let q = crate::netshield::resolver::check_query();
        let u = UdpSocket::bind("127.0.0.1:0").unwrap();
        u.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        u.send_to(&q, at).unwrap();
        let mut b = [0u8; 512];
        let n = u.recv(&mut b).unwrap();
        assert_eq!((n, b[3]), (q.len(), 0));
        let mut t = TcpStream::connect(at).unwrap();
        t.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut f = (q.len() as u16).to_be_bytes().to_vec();
        f.extend_from_slice(&q);
        t.write_all(&f).unwrap();
        let mut hdr = [0u8; 2];
        t.read_exact(&mut hdr).unwrap();
        let mut r = vec![0u8; u16::from_be_bytes(hdr) as usize];
        t.read_exact(&mut r).unwrap();
        assert_eq!(r[3], 1);
        drop(t);
        s.stop();
        assert!(s.addr_port().is_none());
    }
}
