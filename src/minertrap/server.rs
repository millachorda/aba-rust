//! The fake pool and the DNS responder (Go: `server.go`).

use std::cell::Cell;
use std::collections::HashMap;
use std::fmt;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::windows::io::AsRawSocket;
use std::rc::Rc;
#[cfg(test)]
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use anyhow::bail;
use chrono::{DateTime, Datelike, Local};
use rustls::pki_types::PrivateKeyDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};
use windows::Win32::Networking::WinSock::{
    POLLERR, POLLNVAL, POLLRDNORM, SOCKET, WSAPOLLFD, WSAPoll,
};

use super::dns::{Query, answer};
use super::stratum::{Login, MAX_LINE, clean, parse_message, subscribe_reply};

/// A program that logged in to mine at the fake pool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Catch {
    pub time: DateTime<Local>,
    /// The program's end of the connection.
    pub client: SocketAddr,
    /// The fake pool's end.
    pub server: SocketAddr,
    pub tls: bool,
    /// The pool name it asked for in TLS (most miners send it).
    pub sni: String,
    pub login: Login,
    /// The pool names looked up in the minutes before, oldest first: the pool
    /// it wanted, when it didn't say. (Windows looks names up for every
    /// program itself, so a lookup can't be tied to a program; and XMRig, for
    /// one, names no server in TLS.)
    pub names: Vec<String>,
}

impl Catch {
    /// The pool it wanted, as best as ABA can tell, and whether that's sure
    /// (it said so) or a guess (the pool name looked up last before it
    /// connected: programs look a name up right before connecting to it).
    pub fn pool(&self) -> (String, bool) {
        if !self.sni.is_empty() {
            return (self.sni.clone(), true);
        }
        (self.names.last().cloned().unwrap_or_default(), false)
    }
}

// How long the fake pool waits: for a program to say anything once
// connected, for a TLS handshake, for the wallet once it said hello, and how
// long it keeps the line of a caught program open. A caught miner is frozen
// in a moment; one that isn't (the response is "alert only") is given
// nothing to mine, and sits waiting until it gives up. Miners say nothing
// for minutes on end, so nothing here is short.
const FIRST_WAIT: Duration = Duration::from_secs(10 * 60);
const HANDSHAKE_WAIT: Duration = Duration::from_secs(30);
const WALLET_WAIT: Duration = Duration::from_secs(15);
const HOLD_FOR: Duration = Duration::from_secs(30 * 60);
pub(crate) const MAX_CONNS: usize = 128;
const RECENT_FOR: Duration = Duration::from_secs(3 * 60);

type Callback<T> = Option<Box<dyn Fn(T) + Send + Sync>>;
type Logf = Option<Box<dyn Fn(fmt::Arguments<'_>) + Send + Sync>>;

/// The fake pool and the DNS responder, listening on `addr`. Made by [`Trap::new`].
/// What answers the questions that aren't for a pool (Go: the service's one
/// DNS listener, where the miner trap is a hook): NetShield's resolver.
pub type Fallback = Arc<dyn Fn(&[u8], bool) -> Option<Vec<u8>> + Send + Sync>;

static FALLBACK: Mutex<Option<Fallback>> = Mutex::new(None);
/// Where the trap's DNS responder listens ("" while it doesn't).
static DNS_AT: Mutex<String> = Mutex::new(String::new());

/// set_fallback hands non-pool questions to f (None: refuse them again).
pub fn set_fallback(f: Option<Fallback>) {
    *FALLBACK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = f;
}

/// dns_at: where a running trap answers DNS, if it does.
pub fn dns_at() -> Option<String> {
    let at = DNS_AT
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    (!at.is_empty()).then_some(at)
}

/// reply is the trap's answer, or the fallback's for a name that isn't a pool.
fn reply(msg: &[u8], resp: Vec<u8>, q: &Query, tcp: bool) -> Option<Vec<u8>> {
    if !q.pool.is_empty() {
        return Some(resp);
    }
    let f = FALLBACK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    match f {
        Some(f) => f(msg, tcp),
        None => Some(resp),
    }
}

pub struct Trap {
    pub addr: IpAddr,
    /// 53; 0 picks a free one (tests).
    pub dns_port: u16,
    /// The pool's ports; a 0 picks a free one (tests).
    pub ports: Vec<u16>,
    /// Told about each program that logs in to mine. The fake pool holds that
    /// program's connection meanwhile, and answers it nothing.
    pub on_catch: Callback<Catch>,
    /// If set, hears about every DNS question answered.
    pub on_query: Callback<Query>,
    pub logf: Logf,

    st: Mutex<State>,
    cert: OnceLock<Result<Arc<ServerConfig>, String>>,
    /// How many times the listening thread woke (tests: none at rest).
    #[cfg(test)]
    pub(crate) wakes: AtomicUsize,
}

#[derive(Default)]
struct State {
    conns: HashMap<u64, TcpStream>,
    next_conn: u64,
    recent: Vec<(String, Instant)>,
    dns_at: String,
    pool_at: Vec<SocketAddr>,
    failed: Vec<String>,
    stopped: bool,
    threads: Vec<JoinHandle<()>>,
    /// The listening thread sleeps until a socket has something; a byte sent
    /// to this one wakes it to stop.
    wake: Option<UdpSocket>,
}

impl Trap {
    /// A trap on `addr` with no callbacks: set the public ones, then put it
    /// in an `Arc` and [`Trap::start`] it. (Go builds a `&Trap{...}` literal;
    /// the private state here rules that out.)
    pub fn new(addr: IpAddr, dns_port: u16, ports: Vec<u16>) -> Trap {
        Trap {
            addr,
            dns_port,
            ports,
            on_catch: None,
            on_query: None,
            logf: None,
            st: Mutex::default(),
            cert: OnceLock::new(),
            #[cfg(test)]
            wakes: AtomicUsize::new(0),
        }
    }
}

/// What's listening.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Status {
    /// The DNS responder's address ("" if it isn't running).
    pub dns: String,
    /// The fake pool's addresses.
    pub pool: Vec<SocketAddr>,
    /// What couldn't listen, and why.
    pub failed: Vec<String>,
}

#[derive(Clone, Copy)]
enum Kind {
    Dns,
    Pool,
}

/// What the listening thread waits on (Go has a goroutine blocked on each).
enum Sock {
    Wake(UdpSocket),
    Dns(UdpSocket),
    Tcp(TcpListener, Kind),
}

impl Sock {
    fn raw(&self) -> u64 {
        match self {
            Sock::Wake(s) | Sock::Dns(s) => s.as_raw_socket(),
            Sock::Tcp(l, _) => l.as_raw_socket(),
        }
    }
}

impl Trap {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn logf(&self, args: fmt::Arguments<'_>) {
        if let Some(f) = &self.logf {
            f(args);
        }
    }

    fn fail(&self, what: String) {
        self.lock().failed.push(what);
    }

    /// Opens every listener it can. It fails only if the DNS responder and
    /// every pool port failed: a port something else holds is skipped (logged
    /// in `status().failed`), and the rest still trap.
    pub fn start(self: &Arc<Self>) -> anyhow::Result<()> {
        let host = self.addr;
        let wake = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        self.lock().wake = Some(wake.try_clone()?);
        let mut socks = vec![Sock::Wake(wake)];

        match UdpSocket::bind(SocketAddr::new(host, self.dns_port)) {
            Err(e) => self.fail(format!("DNS (udp {}): {e}", self.dns_port)),
            Ok(pc) => {
                let at = pc.local_addr()?;
                socks.push(Sock::Dns(pc));
                // The same port over TCP, which a resolver falls back to.
                if let Ok(l) = TcpListener::bind(at) {
                    socks.push(Sock::Tcp(l, Kind::Dns));
                }
                self.lock().dns_at = at.to_string();
                *DNS_AT
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = at.to_string();
            }
        }
        for &port in &self.ports {
            match TcpListener::bind(SocketAddr::new(host, port)) {
                Err(e) => self.fail(format!("port {port}: {e}")),
                Ok(l) => {
                    self.lock().pool_at.push(l.local_addr()?);
                    socks.push(Sock::Tcp(l, Kind::Pool));
                }
            }
        }
        // Non-blocking, so a socket that's ready and then isn't can't hang the thread.
        for s in &socks {
            match s {
                Sock::Wake(u) | Sock::Dns(u) => u.set_nonblocking(true)?,
                Sock::Tcp(l, _) => l.set_nonblocking(true)?,
            }
        }
        if socks.len() > 1 {
            let t = Arc::clone(self);
            let h = thread::spawn(move || t.listen(socks));
            self.lock().threads.push(h);
        }
        let st = self.status();
        if st.dns.is_empty() && st.pool.is_empty() {
            self.stop();
            bail!("nothing could listen on {host}: {:?}", st.failed);
        }
        Ok(())
    }

    /// Says what's listening.
    pub fn status(&self) -> Status {
        let st = self.lock();
        Status {
            dns: st.dns_at.clone(),
            pool: st.pool_at.clone(),
            failed: st.failed.clone(),
        }
    }

    /// Closes every listener and connection. It doesn't wait for `on_catch`.
    pub fn stop(&self) {
        let (threads, conns, wake) = {
            let mut st = self.lock();
            st.stopped = true;
            if !st.dns_at.is_empty() {
                DNS_AT
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .clear();
            }
            st.dns_at.clear();
            st.pool_at.clear();
            (
                std::mem::take(&mut st.threads),
                std::mem::take(&mut st.conns),
                st.wake.take(),
            )
        };
        for c in conns.values() {
            let _ = c.shutdown(Shutdown::Both);
        }
        // A datagram stays queued until read, so this wakes the thread even
        // if it isn't waiting yet.
        if let Some(w) = wake
            && let Ok(at) = w.local_addr()
        {
            let _ = w.send_to(&[0], at);
        }
        // The listening thread owns the listeners: once it's done, nothing listens.
        let me = thread::current().id();
        for h in threads {
            if h.thread().id() != me {
                let _ = h.join();
            }
        }
    }

    fn is_stopped(&self) -> bool {
        self.lock().stopped
    }

    /// Waits for every socket at once, without a timeout: at rest the thread
    /// sleeps until a connection or a DNS question arrives, or `stop` wakes it.
    fn listen(self: Arc<Self>, mut socks: Vec<Sock>) {
        let mut fds: Vec<WSAPOLLFD> = socks
            .iter()
            .map(|s| WSAPOLLFD {
                fd: SOCKET(s.raw() as usize),
                events: POLLRDNORM,
                revents: Default::default(),
            })
            .collect();
        let mut buf = [0u8; 1500];
        while !self.is_stopped() {
            // SAFETY: fds is a valid array of fds.len() entries, each a socket
            // that `socks` keeps open for the whole call.
            let n = unsafe { WSAPoll(fds.as_mut_ptr(), fds.len() as u32, -1) };
            #[cfg(test)]
            self.wakes.fetch_add(1, Ordering::Relaxed);
            if self.is_stopped() {
                return;
            }
            if n < 0 {
                self.logf(format_args!(
                    "miner trap: stopped listening: {}",
                    io::Error::last_os_error()
                ));
                return;
            }
            for i in (0..fds.len()).rev() {
                let ev = fds[i].revents.0;
                fds[i].revents = Default::default();
                if ev == 0 {
                    continue;
                }
                // Everything ready is read now: the poll would report it again.
                match &socks[i] {
                    Sock::Wake(w) => while w.recv_from(&mut buf).is_ok() {},
                    Sock::Dns(pc) => self.dns_udp(pc, &mut buf),
                    Sock::Tcp(l, kind) => {
                        while let Ok((c, _)) = l.accept() {
                            if !self.take(c, *kind) {
                                return;
                            }
                        }
                    }
                }
                if ev & (POLLNVAL.0 | POLLERR.0) != 0 && matches!(socks[i], Sock::Tcp(..)) {
                    // A broken listener would be reported ready forever.
                    self.logf(format_args!("miner trap: a listener broke (poll {ev:#x})"));
                    socks.swap_remove(i);
                    fds.swap_remove(i);
                }
            }
        }
    }

    /// Serves an accepted connection on its own thread. False once stopped.
    fn take(self: &Arc<Self>, c: TcpStream, kind: Kind) -> bool {
        if c.set_nonblocking(false).is_err() {
            return true;
        }
        let id = {
            let mut st = self.lock();
            if st.stopped {
                return false;
            }
            if st.conns.len() >= MAX_CONNS {
                return true; // that many open at once is no miner; dropping `c` closes it
            }
            let Ok(clone) = c.try_clone() else {
                return true;
            };
            st.next_conn += 1;
            let id = st.next_conn;
            st.conns.insert(id, clone);
            id
        };
        let t = Arc::clone(self);
        thread::spawn(move || {
            let peer = c.peer_addr().map(|a| a.to_string()).unwrap_or_default();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| match kind {
                Kind::Dns => t.dns_tcp(c),
                Kind::Pool => t.serve(c),
            }));
            if r.is_err() {
                t.logf(format_args!("miner trap: PANIC serving {peer}"));
            }
            if let Some(c) = t.lock().conns.remove(&id) {
                let _ = c.shutdown(Shutdown::Both);
            }
        });
        true
    }

    // ---- DNS ----

    /// Answers every question waiting on the UDP socket.
    fn dns_udp(&self, pc: &UdpSocket, buf: &mut [u8]) {
        // Bounded: a flood mustn't keep the thread from the listeners.
        for _ in 0..256 {
            let (n, from) = match pc.recv_from(buf) {
                Ok(r) => r,
                // An earlier answer bounced (ICMP port unreachable): skip it.
                Err(e) if e.kind() == io::ErrorKind::ConnectionReset => continue,
                Err(_) => return,
            };
            let Ok((resp, q)) = answer(&buf[..n], self.addr) else {
                continue;
            };
            let resp = reply(&buf[..n], resp, &q, false);
            self.heard(q);
            if let Some(resp) = resp {
                let _ = pc.send_to(&resp, from);
            }
        }
    }

    fn dns_tcp(&self, c: TcpStream) {
        let deadline = Rc::new(Cell::new(Instant::now()));
        let mut c = Conn {
            s: c,
            deadline: deadline.clone(),
        };
        for _ in 0..16 {
            deadline.set(Instant::now() + Duration::from_secs(10));
            let mut n = [0u8; 2];
            if c.read_exact(&mut n).is_err() {
                return;
            }
            let mut msg = vec![0u8; u16::from_be_bytes(n) as usize];
            if c.read_exact(&mut msg).is_err() {
                return;
            }
            let Ok((resp, q)) = answer(&msg, self.addr) else {
                return;
            };
            let Some(resp) = reply(&msg, resp, &q, true) else {
                return;
            };
            self.heard(q);
            let mut out = (resp.len() as u16).to_be_bytes().to_vec();
            out.extend_from_slice(&resp);
            if c.write_all(&out).is_err() {
                return;
            }
        }
    }

    /// Notes a question, to say later which pool a plain connection wanted.
    fn heard(&self, q: Query) {
        let (name, is_pool) = (q.name.clone(), !q.pool.is_empty());
        if let Some(f) = &self.on_query {
            f(q);
        }
        if !is_pool {
            return;
        }
        let mut st = self.lock();
        let now = Instant::now();
        st.recent
            .retain(|(n, at)| now.duration_since(*at) < RECENT_FOR && *n != name);
        st.recent.push((name, now));
        let extra = st.recent.len().saturating_sub(32);
        st.recent.drain(..extra);
    }

    fn recent_names(&self) -> Vec<String> {
        let st = self.lock();
        st.recent
            .iter()
            .filter(|(_, at)| at.elapsed() < RECENT_FOR)
            .map(|(n, _)| n.clone())
            .collect()
    }

    // ---- the fake pool ----

    fn serve(&self, c: TcpStream) {
        let unknown = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
        let ap = c.peer_addr().unwrap_or(unknown);
        let local = c.local_addr().unwrap_or(unknown);
        let deadline = Rc::new(Cell::new(Instant::now() + FIRST_WAIT));
        let mut br = BufReader::with_capacity(
            4096,
            Conn {
                s: c,
                deadline: deadline.clone(),
            },
        );
        match br.fill_buf() {
            Ok(b) if !b.is_empty() => {}
            _ => return,
        }
        let mut tls = false;
        let mut sni = String::new();
        let mut line: Box<dyn Line> = if br.buffer()[0] == 0x16 {
            // A TLS handshake.
            deadline.set(Instant::now() + HANDSHAKE_WAIT);
            let cfg = match self.certificate() {
                Ok(cfg) => cfg,
                Err(e) => {
                    self.logf(format_args!(
                        "miner trap: TLS from {ap} on port {}: {e}",
                        local.port()
                    ));
                    return;
                }
            };
            let Ok(mut sc) = ServerConnection::new(cfg) else {
                return;
            };
            let mut sock = Peeked(br);
            while sc.is_handshaking() {
                if let Err(e) = sc.complete_io(&mut sock) {
                    self.logf(format_args!(
                        "miner trap: TLS from {ap} on port {} didn't finish: {e}",
                        local.port()
                    ));
                    return;
                }
            }
            tls = true;
            sni = clean(sc.server_name().unwrap_or(""), 255);
            deadline.set(Instant::now() + FIRST_WAIT);
            Box::new(BufReader::with_capacity(4096, StreamOwned::new(sc, sock)))
        } else {
            Box::new(br)
        };
        let (first, err) = read_line(&mut line);
        if err && first.is_empty() {
            return;
        }
        let first = first.trim_ascii();
        if looks_http(first) {
            let _ = write!(
                line.writer(),
                "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                BLOCKED_PAGE.len(),
                BLOCKED_PAGE
            );
            let _ = line.writer().flush();
            self.logf(format_args!(
                "miner trap: a web request for {sni:?} on port {} (not a miner): {}",
                local.port(),
                clean(&String::from_utf8_lossy(first), 120)
            ));
            return;
        }
        let Some((mut login, id)) = parse_message(first) else {
            self.logf(format_args!(
                "miner trap: {ap} on port {} sent something that isn't a miner's login ({} bytes, starts {:?})",
                local.port(),
                first.len(),
                clean(&String::from_utf8_lossy(&first[..first.len().min(40)]), 60)
            ));
            return;
        };
        if login.wallet.is_empty()
            && (login.method == "mining.subscribe" || login.method == "mining.hello")
        {
            // It said hello; the wallet comes when it authorizes.
            let _ = line.writer().write_all(&subscribe_reply(&id));
            let _ = line.writer().flush();
            deadline.set(Instant::now() + WALLET_WAIT);
            for _ in 0..4 {
                if !login.wallet.is_empty() {
                    break;
                }
                let (next, err) = read_line(&mut line);
                if let Some((m, _)) = parse_message(next.trim_ascii()) {
                    login.merge(m);
                }
                if err {
                    break;
                }
            }
        }
        let catch = Catch {
            time: Local::now(),
            client: ap,
            server: local,
            tls,
            sni,
            login,
            names: self.recent_names(),
        };
        if let Some(f) = &self.on_catch {
            f(catch);
        }
        // Hold the line, answering nothing: no work to do, no reason to go
        // elsewhere. (A frozen program holds it until it's let go or killed.)
        deadline.set(Instant::now() + HOLD_FOR);
        let _ = io::copy(&mut (&mut line).take(1 << 20), &mut io::sink());
    }

    /// The fake pool's certificate: self-signed, made on this PC the first
    /// time a miner asks for TLS, and kept only in memory. Miners don't check
    /// whose a certificate is (they'd have to be told the pool's fingerprint).
    fn certificate(&self) -> Result<Arc<ServerConfig>, String> {
        self.cert
            .get_or_init(|| self_signed().map_err(|e| format!("{e:#}")))
            .clone()
    }
}

/// What a browser opening a pool's website gets, over plain HTTP (over HTTPS
/// it first warns about the certificate, which is right: it isn't the pool's).
const BLOCKED_PAGE: &str = "This is a crypto-mining pool's address. A Better Antivirus's miner trap is on, so on this PC it leads to a fake pool.\n\
If you mine on purpose, turn the trap off: open a terminal as administrator and run  aba miners off\n";

/// Reads one line of at most [`MAX_LINE`] bytes, and whether reading stopped
/// on an error or the end (what was read before it is kept, as in Go).
fn read_line(br: &mut impl BufRead) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    let r = br.take(MAX_LINE as u64 + 1).read_until(b'\n', &mut out);
    if out.len() > MAX_LINE {
        return (Vec::new(), true); // line too long
    }
    let err = r.is_err() || !out.ends_with(b"\n");
    (out, err)
}

fn looks_http(line: &[u8]) -> bool {
    [
        "GET ", "POST ", "HEAD ", "PUT ", "OPTIONS ", "CONNECT ", "DELETE ", "PATCH ",
    ]
    .iter()
    .any(|m| line.starts_with(m.as_bytes()))
}

/// A connection with a deadline for every read and write, like Go's
/// `SetDeadline` (std's timeouts are per call).
struct Conn {
    s: TcpStream,
    deadline: Rc<Cell<Instant>>,
}

impl Conn {
    fn left(&self) -> io::Result<Duration> {
        match self.deadline.get().checked_duration_since(Instant::now()) {
            Some(d) if !d.is_zero() => Ok(d),
            _ => Err(io::ErrorKind::TimedOut.into()),
        }
    }
}

fn timed_out(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::WouldBlock {
        io::ErrorKind::TimedOut.into()
    } else {
        e
    }
}

impl Read for Conn {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.s.set_read_timeout(Some(self.left()?))?;
        self.s.read(buf).map_err(timed_out)
    }
}

impl Write for Conn {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.s.set_write_timeout(Some(self.left()?))?;
        self.s.write(buf).map_err(timed_out)
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// A connection whose first bytes were already read into the buffer.
struct Peeked(BufReader<Conn>);

impl Read for Peeked {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Peeked {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.get_mut().write(buf)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.get_mut().flush()
    }
}

/// The line a program is on, plain or TLS: read in lines, written to as is.
trait Line: BufRead {
    fn writer(&mut self) -> &mut dyn Write;
}

impl Line for BufReader<Conn> {
    fn writer(&mut self) -> &mut dyn Write {
        self.get_mut()
    }
}

impl Line for BufReader<StreamOwned<ServerConnection, Peeked>> {
    fn writer(&mut self) -> &mut dyn Write {
        self.get_mut()
    }
}

fn self_signed() -> anyhow::Result<Arc<ServerConfig>> {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256)?;
    let mut params = rcgen::CertificateParams::default();
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "pool");
    let ymd = |t: DateTime<Local>| rcgen::date_time_ymd(t.year(), t.month() as u8, t.day() as u8);
    let now = Local::now();
    params.not_before = ymd(now - chrono::Duration::hours(24));
    params.not_after = ymd(now + chrono::Duration::days(5 * 365));
    params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let cert = params.self_signed(&key)?;
    // ring, not rustls' default aws-lc-rs (which needs CMake and NASM to build).
    // Its "deprecated" is only for lacking post-quantum key exchange, which
    // a fake pool on loopback has no use for.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let cfg = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(
            vec![cert.der().clone()],
            PrivateKeyDer::Pkcs8(key.serialize_der().into()),
        )?;
    Ok(Arc::new(cfg))
}
