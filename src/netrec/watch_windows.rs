//! On Windows the record comes from Windows' own event tracing, no driver:
//! one private real-time session with three of Windows' providers, each
//! filtered (by Windows, before anything is written) to the few events used:
//!
//!   - Microsoft-Windows-Kernel-Network: a TCP connection made, TCP or UDP
//!     data sent (which process, to where, how many bytes). Not what's
//!     received: that's most of the traffic, and none of it leaves.
//!   - Microsoft-Windows-Kernel-Process: a process started (and by which
//!     process) or exited, so what a program started is found, and a number
//!     reused by another process isn't mixed up with it.
//!   - Microsoft-Windows-DNS-Client: the answers to name lookups, to name
//!     the addresses ("discord.com", not 162.159.135.232).

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU32, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::anyhow;
use chrono::{Local, Months, TimeDelta};
use windows::core::GUID;

use super::{Record, Time, dns_addrs};
use crate::etw::{self, EventRecord, Provider, Session};
use crate::procinfo;

/// The name of ABA's trace session (`logman query -ets` lists it).
pub const SESSION_NAME: &str = "ABA Network Record";

const KERNEL_NETWORK: GUID = GUID::from_values(
    0x7DD42A49,
    0x5329,
    0x4832,
    [0x8D, 0xFD, 0x43, 0xD9, 0x79, 0x15, 0x3A, 0x88],
);
const KERNEL_PROCESS: GUID = GUID::from_values(
    0x22FB2CD6,
    0x0E7B,
    0x422B,
    [0xA0, 0xC7, 0x2F, 0xAD, 0x1F, 0xD0, 0xE7, 0x16],
);
const DNS_CLIENT: GUID = GUID::from_values(
    0x1C95126E,
    0x7EEA,
    0x49A9,
    [0xA3, 0xFE, 0xA3, 0x78, 0xB0, 0x3D, 0xDB, 0x4D],
);

// The events used.
const EV_TCP_SEND4: u16 = 10;
const EV_TCP_CONNECT4: u16 = 12;
const EV_TCP_SEND6: u16 = 26;
const EV_TCP_CONNECT6: u16 = 28;
const EV_UDP_SEND4: u16 = 42;
const EV_UDP_SEND6: u16 = 58;
const EV_PROC_START: u16 = 1;
const EV_PROC_STOP: u16 = 2;
const EV_DNS_DONE: u16 = 3008;

fn providers() -> Vec<Provider> {
    vec![
        Provider {
            guid: KERNEL_NETWORK,
            level: 5,
            keywords: 0x30, // IPv4, IPv6
            event_ids: vec![
                EV_TCP_SEND4,
                EV_TCP_CONNECT4,
                EV_TCP_SEND6,
                EV_TCP_CONNECT6,
                EV_UDP_SEND4,
                EV_UDP_SEND6,
            ],
        },
        Provider {
            guid: KERNEL_PROCESS,
            level: 5,
            keywords: 0x10, // processes
            event_ids: vec![EV_PROC_START, EV_PROC_STOP],
        },
        Provider {
            guid: DNS_CLIENT,
            level: 5,
            keywords: 0,
            event_ids: vec![EV_DNS_DONE],
        },
    ]
}

/// What the reader thread and the catch-up share.
#[derive(Default)]
struct Shared {
    /// The time of the latest event read (unix nanoseconds).
    last: AtomicI64,
    /// The port of the loopback send that shows the session has caught up
    /// (see `catch_up`); seen is set when it's read.
    mark_port: AtomicU32,
    seen: AtomicBool,
}

/// The running session's event handler.
struct Watcher {
    r: Arc<Record>,
    me: u32,
    sh: Arc<Shared>,
}

/// Keeps r from Windows' event tracing until stop is set, or the session
/// fails. r says, all along, whether it's running. (Go took a context; here
/// stop is polled every 100 ms.)
pub fn watch(
    r: Arc<Record>,
    stop: &AtomicBool,
    logf: &dyn Fn(fmt::Arguments<'_>),
) -> anyhow::Result<()> {
    watch_named(SESSION_NAME, r, stop, logf)
}

/// `watch` with the session's name (tests use their own, so they don't stop
/// an installed service's).
fn watch_named(
    name: &str,
    r: Arc<Record>,
    stop: &AtomicBool,
    logf: &dyn Fn(fmt::Arguments<'_>),
) -> anyhow::Result<()> {
    let s = match Session::start(name, &providers()) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            r.stopped(Local::now(), &format!("it couldn't start: {e:#}"));
            return Err(e);
        }
    };
    let sh = Arc::new(Shared::default());
    let began = Local::now();
    // The processes already running, so their children and their sends are
    // placed (the session is on already: one starting now is heard either
    // way, and `started` takes it once).
    if let Ok(snap) = procinfo::snapshot() {
        for e in snap.values() {
            if let Some(t) = etw::file_time(e.create_time) {
                r.started(e.pid, e.ppid, t, &e.exe);
            }
        }
    }
    let (tx, rx) = mpsc::channel();
    let reader = {
        let s = s.clone();
        let mut w = Watcher {
            r: r.clone(),
            me: std::process::id(),
            sh: sh.clone(),
        };
        thread::spawn(move || {
            let _ = tx.send(s.read(&mut w));
        })
    };
    let cu = {
        let s = s.clone();
        let sh = sh.clone();
        Arc::new(move |t: Duration| catch_up(&s, &sh, t))
    };
    r.began(began, Some(cu));
    logf(format_args!("network record: on (Windows event tracing)"));

    let mut tick = Instant::now() + Duration::from_secs(5);
    let mut prune = Instant::now() + Duration::from_secs(600);
    let (mut lost_ev, mut lost_buf) = (0u32, 0u32);
    let mut last_poll = began;
    loop {
        if stop.load(Ordering::SeqCst) {
            let _ = s.stop();
            let _ = reader.join();
            r.stopped(Local::now(), "the service stopped");
            return Ok(());
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            done => {
                let err = match done {
                    Ok(Err(e)) => e,
                    Ok(Ok(())) => anyhow!("Windows stopped it"),
                    Err(_) => anyhow!("the reader stopped"),
                };
                r.stopped(Local::now(), &format!("{err:#}"));
                let _ = etw::stop_by_name(name);
                let _ = reader.join();
                return Err(err);
            }
        }
        if Instant::now() >= tick {
            tick += Duration::from_secs(5);
            let now = Local::now();
            if let Ok((ev, buf)) = s.losses()
                && (ev > lost_ev || buf > lost_buf)
            {
                let n = ev
                    .wrapping_sub(lost_ev)
                    .wrapping_add(buf.wrapping_sub(lost_buf));
                r.lost(
                    last_poll - TimeDelta::seconds(2),
                    now,
                    &format!("Windows dropped {n} of its reports (it was too busy)"),
                );
                logf(format_args!(
                    "network record: Windows dropped {} events, {} buffers",
                    ev.wrapping_sub(lost_ev),
                    buf.wrapping_sub(lost_buf)
                ));
                (lost_ev, lost_buf) = (ev, buf);
            }
            last_poll = now;
        }
        if Instant::now() >= prune {
            prune += Duration::from_secs(600);
            r.prune();
        }
    }
}

/// Makes sure what happened up to now has been read: it sends a datagram to
/// itself (on loopback, so nothing leaves, and the record doesn't keep it),
/// has Windows hand over what it has, and waits to read that send.
fn catch_up(s: &Session, sh: &Shared, timeout: Duration) -> bool {
    let mark = Instant::now();
    let mark_ns = Local::now().timestamp_nanos_opt().unwrap_or(0);
    sh.seen.store(false, Ordering::SeqCst);
    let _sock = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).ok().inspect(|c| {
        if let Ok(a) = c.local_addr() {
            sh.mark_port.store(a.port().into(), Ordering::SeqCst);
            let _ = c.send_to(b"aba", a);
        }
    });
    let deadline = mark + timeout;
    let mut ok = false;
    while Instant::now() < deadline {
        let _ = s.flush();
        // Its own send read, or (should Windows not report sends to itself)
        // anything that happened after it asked.
        if sh.seen.load(Ordering::SeqCst)
            || (mark.elapsed() > Duration::from_secs(1)
                && sh.last.load(Ordering::SeqCst) >= mark_ns)
        {
            // Events come in buffers, one per processor: one more round for
            // the others.
            thread::sleep(Duration::from_millis(100));
            let _ = s.flush();
            thread::sleep(Duration::from_millis(100));
            ok = true;
            break;
        }
        thread::sleep(Duration::from_millis(50));
    }
    sh.mark_port.store(0, Ordering::SeqCst);
    ok
}

/// Counts the events read (for the cost test).
static EVENTS: AtomicI64 = AtomicI64::new(0);

impl etw::Handler for Watcher {
    fn on_event(&mut self, e: &EventRecord) {
        EVENTS.fetch_add(1, Ordering::Relaxed);
        let Some(at) = etw::time(e) else { return };
        self.sh
            .last
            .fetch_max(at.timestamp_nanos_opt().unwrap_or(0), Ordering::SeqCst);
        let d = etw::data(e);
        let h = &e.EventHeader;
        let id = h.EventDescriptor.Id;
        if h.ProviderId == KERNEL_NETWORK {
            self.network(at, id, d);
        } else if h.ProviderId == KERNEL_PROCESS {
            if id == EV_PROC_START {
                if let Some((pid, ppid, start, image)) =
                    proc_start(at, h.EventDescriptor.Version, d)
                {
                    self.r.started(pid, ppid, start, &image);
                }
            } else if id == EV_PROC_STOP
                && let Some((pid, start, exit)) = proc_stop(at, d)
            {
                self.r.exited(pid, start, exit);
            }
        } else if h.ProviderId == DNS_CLIENT && id == EV_DNS_DONE {
            let (name, Some(off)) = utf16z(d, 0) else {
                return;
            };
            if off + 16 > d.len() {
                return;
            }
            let status = le32(d, off + 12);
            let (results, _) = utf16z(d, off + 16);
            if status != 0 || name.is_empty() {
                return;
            }
            let addrs = dns_addrs(&results);
            if !addrs.is_empty() {
                let name = name.to_lowercase();
                let name = name.strip_suffix('.').unwrap_or(&name);
                self.r.resolved(at, h.ProcessId, name, &addrs);
            }
        }
    }

    fn on_lost(&mut self, at: Option<Time>, why: &str) {
        let at = at.unwrap_or_else(Local::now);
        self.r.lost(at - TimeDelta::seconds(2), at, why);
    }
}

impl Watcher {
    fn network(&self, at: Time, id: u16, d: &[u8]) {
        let Some(s) = network(id, d) else { return };
        if s.pid == self.me && s.udp && s.remote.ip().is_loopback() {
            let mp = self.sh.mark_port.load(Ordering::SeqCst);
            if mp != 0 && u32::from(s.remote.port()) == mp {
                self.sh.seen.store(true, Ordering::SeqCst);
            }
            return;
        }
        self.r
            .send(at, s.pid, s.remote, s.size.into(), s.conn, s.udp);
    }
}

/// A Kernel-Network send or connect event, read.
#[derive(Debug, PartialEq, Eq)]
struct NetEvent {
    pid: u32,
    size: u32,
    remote: SocketAddr,
    conn: bool,
    udp: bool,
}

fn network(id: u16, d: &[u8]) -> Option<NetEvent> {
    let (v6, conn, udp) = match id {
        EV_TCP_SEND4 => (false, false, false),
        EV_TCP_CONNECT4 => (false, true, false),
        EV_UDP_SEND4 => (false, false, true),
        EV_TCP_SEND6 => (true, false, false),
        EV_TCP_CONNECT6 => (true, true, false),
        EV_UDP_SEND6 => (true, false, true),
        _ => return None,
    };
    if d.len() < if v6 { 44 } else { 20 } {
        return None;
    }
    let (addr, port) = if v6 {
        let a: [u8; 16] = d[8..24].try_into().ok()?;
        (
            IpAddr::V6(Ipv6Addr::from(a)),
            u16::from_be_bytes([d[40], d[41]]),
        )
    } else {
        let a: [u8; 4] = d[8..12].try_into().ok()?;
        (
            IpAddr::V4(Ipv4Addr::from(a)),
            u16::from_be_bytes([d[16], d[17]]),
        )
    };
    Some(NetEvent {
        pid: le32(d, 0),
        size: if conn { 0 } else { le32(d, 4) },
        remote: SocketAddr::new(addr.to_canonical(), port),
        conn,
        udp,
    })
}

/// Reads a process start event. Since Windows 10 it carries the process's
/// sequence number after its ID (and its parent's after the parent's ID),
/// and its elevation and integrity level before its image name; older
/// versions don't. The start time tells the layouts apart: it has to be a
/// moment before the event.
fn proc_start(at: Time, version: u8, d: &[u8]) -> Option<(u32, u32, Time, String)> {
    if d.len() >= 52 && plausible(at, d, 12) {
        // ProcessID, ProcessSequenceNumber, CreateTime, ParentProcessID,
        // ParentProcessSequenceNumber, SessionID, Flags, elevation type,
        // elevated, MandatoryLabel (a SID), ImageName…
        let img = 48 + 8 + 4 * usize::from(d[49]);
        let image = if img <= d.len() {
            utf16z(d, img).0
        } else {
            String::new()
        };
        return Some((
            le32(d, 0),
            le32(d, 20),
            etw::file_time(le64(d, 12))?,
            base_name(&image).to_string(),
        ));
    }
    if d.len() >= 20 && plausible(at, d, 4) {
        // ProcessID, CreateTime, ParentProcessID, SessionID, [Flags,] ImageName
        let img = if version >= 1 { 24 } else { 20 };
        let (image, _) = utf16z(d, img);
        return Some((
            le32(d, 0),
            le32(d, 12),
            etw::file_time(le64(d, 4))?,
            base_name(&image).to_string(),
        ));
    }
    None
}

/// Reads a process stop event (the same two layouts). An unknown exit time
/// is skipped: Go's zero time changed nothing there either.
fn proc_stop(at: Time, d: &[u8]) -> Option<(u32, Time, Time)> {
    let (s, x) = if d.len() >= 28 && plausible(at, d, 12) {
        (12, 20)
    } else if d.len() >= 20 && plausible(at, d, 4) {
        (4, 12)
    } else {
        return None;
    };
    Some((
        le32(d, 0),
        etw::file_time(le64(d, s))?,
        etw::file_time(le64(d, x))?,
    ))
}

/// The FILETIME at d[i..] is a moment in the 30 years before at.
fn plausible(at: Time, d: &[u8], i: usize) -> bool {
    let Some(t) = etw::file_time(le64(d, i)) else {
        return false;
    };
    t <= at + TimeDelta::seconds(5)
        && at
            .checked_sub_months(Months::new(360))
            .is_none_or(|lo| t > lo)
}

fn base_name(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

fn le32(b: &[u8], i: usize) -> u32 {
    u32::from_le_bytes(b[i..i + 4].try_into().expect("4 bytes"))
}

fn le64(b: &[u8], i: usize) -> i64 {
    i64::from_le_bytes(b[i..i + 8].try_into().expect("8 bytes"))
}

/// Reads a zero-terminated UTF-16 string at b[i..], and says where what
/// follows it starts (None if it isn't terminated).
fn utf16z(b: &[u8], i: usize) -> (String, Option<usize>) {
    let mut u = Vec::new();
    let mut j = i;
    while j + 1 < b.len() {
        let c = u16::from_le_bytes([b[j], b[j + 1]]);
        if c == 0 {
            return (String::from_utf16_lossy(&u), Some(j + 2));
        }
        u.push(c);
        j += 2;
    }
    (String::from_utf16_lossy(&u), None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netrec::{Member, Query};
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::process::Command;

    fn ft(t: Time) -> [u8; 8] {
        let ns = t.timestamp_nanos_opt().unwrap() as i128;
        ((ns / 100 + 116_444_736_000_000_000) as i64).to_le_bytes()
    }

    fn wide(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain([0])
            .flat_map(u16::to_le_bytes)
            .collect()
    }

    // Not in the Go tests: the event layouts, on synthetic events.
    #[test]
    fn parse_events() {
        let mut d = vec![0u8; 20];
        d[0..4].copy_from_slice(&1234u32.to_le_bytes());
        d[4..8].copy_from_slice(&77u32.to_le_bytes());
        d[8..12].copy_from_slice(&[162, 159, 135, 232]);
        d[16..18].copy_from_slice(&443u16.to_be_bytes());
        let want = NetEvent {
            pid: 1234,
            size: 77,
            remote: "162.159.135.232:443".parse().unwrap(),
            conn: false,
            udp: false,
        };
        assert_eq!(network(EV_TCP_SEND4, &d), Some(want));
        assert_eq!(network(EV_TCP_CONNECT4, &d).unwrap().size, 0);
        assert_eq!(network(EV_TCP_SEND6, &d), None, "too short for IPv6");

        // The old process start layout: PID, CreateTime, PPID, SessionID, Flags, ImageName.
        let at = Local::now();
        let start = at - TimeDelta::seconds(1);
        let mut d = Vec::new();
        d.extend(10u32.to_le_bytes());
        d.extend(ft(start));
        d.extend(5u32.to_le_bytes());
        d.extend([0u8; 8]);
        d.extend(wide(r"\Device\HarddiskVolume3\Windows\System32\curl.exe"));
        let (pid, ppid, s, image) = proc_start(at, 1, &d).unwrap();
        assert_eq!((pid, ppid, image.as_str()), (10, 5, "curl.exe"));
        assert!((s - start).abs() < TimeDelta::microseconds(1));
        assert!(
            proc_start(start - TimeDelta::seconds(60), 1, &d).is_none(),
            "a start after the event isn't one"
        );

        assert_eq!(utf16z(&wide("ab"), 0), ("ab".to_string(), Some(6)));
        assert_eq!(utf16z(b"a", 4), (String::new(), None));
    }

    // Needs an elevated shell and the internet: ABA_INTEGRATION=1.
    #[test]
    #[ignore = "admin"]
    fn watch_sees_what_leaves() {
        if std::env::var_os("ABA_INTEGRATION").is_none() {
            eprintln!("set ABA_INTEGRATION=1 (elevated, online)");
            return;
        }
        let r = Arc::new(Record::new());
        let stop = Arc::new(AtomicBool::new(false));
        let w = {
            let (r, stop) = (r.clone(), stop.clone());
            thread::spawn(move || {
                watch_named(&format!("{SESSION_NAME} (test)"), r, &stop, &|a| {
                    eprintln!("{a}")
                })
            })
        };
        let mut i = 0;
        while !r.status().running {
            assert!(i <= 100, "not running: {}", r.status().why);
            i += 1;
            thread::sleep(Duration::from_millis(50));
        }
        let from = Local::now();

        // Loopback: never kept.
        if let Ok(l) = TcpListener::bind("127.0.0.1:0") {
            let addr = l.local_addr().unwrap();
            thread::spawn(move || {
                if let Ok((mut c, _)) = l.accept() {
                    let _ = std::io::copy(&mut c, &mut std::io::sink());
                }
            });
            if let Ok(mut c) = TcpStream::connect(addr) {
                let _ = c.write_all(b"loopback");
            }
        }

        // This process: a request to example.com.
        let req = "GET / HTTP/1.0\r\nHost: example.com\r\n\r\n";
        let Ok(mut c) = TcpStream::connect("example.com:80") else {
            eprintln!("offline?");
            stop.store(true, Ordering::SeqCst);
            let _ = w.join();
            return;
        };
        c.write_all(req.as_bytes()).unwrap();
        let _ = c.read_to_end(&mut Vec::new());
        drop(c);

        // A program it starts: curl, to example.org.
        let mut child = Command::new(r"C:\Windows\System32\curl.exe")
            .args(["-s", "-o", "NUL", "http://example.org/"])
            .spawn()
            .unwrap();
        let child_pid = child.id();
        let _ = child.wait();

        let me = std::process::id();
        let start = procinfo::started_at(me).unwrap();
        let res = r.query(&Query {
            members: vec![Member {
                pid: me,
                start: Some(start),
            }],
            from: start,
            to: Local::now(),
        });
        assert!(!res.behind, "couldn't catch up");
        let (mut mine, mut curl) = (false, false);
        for s in &res.sends {
            eprintln!(
                "pid {} {} via {:?} {} first {} bytes {} sends {} conns {}",
                s.pid,
                s.image,
                s.via,
                s.where_(),
                s.first.format("%H:%M:%S%.3f"),
                s.bytes,
                s.sends,
                s.conns
            );
            assert!(
                !s.remote.is_some_and(|a| a.ip().is_loopback()),
                "loopback kept: {s:?}"
            );
            let port = s.remote.map(|a| a.port());
            if s.pid == me && port == Some(80) && s.bytes >= req.len() as i64 && s.conns >= 1 {
                mine = true;
                assert_eq!(s.name, "example.com");
                assert!(
                    s.first >= from - TimeDelta::seconds(1) && s.first <= Local::now(),
                    "time: {} (asked at {from})",
                    s.first
                );
            }
            if s.pid == child_pid && port == Some(80) {
                curl = true;
                assert!(
                    s.via.contains("started by") && s.image.eq_ignore_ascii_case("curl.exe"),
                    "curl: via {:?} image {:?}",
                    s.via,
                    s.image
                );
            }
        }
        assert!(mine, "its own request to example.com wasn't recorded");
        assert!(
            curl,
            "curl's request (a program it started) wasn't recorded"
        );
        stop.store(true, Ordering::SeqCst);
        w.join().unwrap().unwrap();
        assert!(!r.status().running, "still running after it stopped");
    }

    // ABA_NET_COST=<seconds>: run the record that long and say what it cost
    // (drive traffic meanwhile). Rewritten: no heap figure (Go's MemStats).
    #[test]
    #[ignore = "admin"]
    fn cost() {
        use windows::Win32::Foundation::FILETIME;
        use windows::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};
        fn cpu_time() -> Duration {
            let (mut c, mut e, mut k, mut u) = Default::default();
            // SAFETY: plain call with valid out pointers.
            let _ = unsafe { GetProcessTimes(GetCurrentProcess(), &mut c, &mut e, &mut k, &mut u) };
            let n = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
            Duration::from_nanos((n(k) + n(u)) * 100)
        }
        let secs: u64 = std::env::var("ABA_NET_COST")
            .ok()
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        if secs == 0 {
            eprintln!("ABA_NET_COST=<seconds>");
            return;
        }
        let r = Arc::new(Record::new());
        let stop = Arc::new(AtomicBool::new(false));
        let w = {
            let (r, stop) = (r.clone(), stop.clone());
            thread::spawn(move || {
                watch_named(&format!("{SESSION_NAME} (test)"), r, &stop, &|a| {
                    eprintln!("{a}")
                })
            })
        };
        thread::sleep(Duration::from_secs(1));
        let (cpu0, ev0, t0) = (cpu_time(), EVENTS.load(Ordering::Relaxed), Instant::now());
        while t0.elapsed() < Duration::from_secs(secs) {
            thread::sleep(Duration::from_secs(5));
            r.prune();
        }
        let el = t0.elapsed().as_secs_f64();
        let cpu = cpu_time() - cpu0;
        let n = EVENTS.load(Ordering::Relaxed) - ev0;
        eprintln!(
            "{el:.0} s: {n} events ({:.1}/s), CPU {cpu:?} = {:.3}% of one core, status {:?}",
            n as f64 / el,
            100.0 * cpu.as_secs_f64() / el,
            r.status()
        );
        stop.store(true, Ordering::SeqCst);
        let _ = w.join();
    }

    // ABA_ETW_DUMP=1: print the process and DNS events of a curl run, raw.
    // Rewritten: a plain hex listing instead of Go's hex.Dump.
    #[test]
    #[ignore = "admin"]
    fn dump_events() {
        struct Dump;
        impl etw::Handler for Dump {
            fn on_event(&mut self, e: &EventRecord) {
                let h = &e.EventHeader;
                if h.ProviderId == KERNEL_NETWORK {
                    return;
                }
                let d = etw::data(e);
                eprintln!(
                    "prov {:?} id {} v{} hdrpid {} len {}\n{:02x?}",
                    h.ProviderId,
                    h.EventDescriptor.Id,
                    h.EventDescriptor.Version,
                    h.ProcessId,
                    d.len(),
                    d
                );
            }
        }
        if std::env::var_os("ABA_ETW_DUMP").is_none() {
            eprintln!("ABA_ETW_DUMP=1");
            return;
        }
        let s = Arc::new(Session::start(&format!("{SESSION_NAME} dump"), &providers()).unwrap());
        let reader = {
            let s = s.clone();
            thread::spawn(move || s.read(&mut Dump))
        };
        thread::sleep(Duration::from_millis(500));
        let mut cmd = Command::new(r"C:\Windows\System32\curl.exe")
            .args(["-s", "-o", "NUL", "http://example.org/"])
            .spawn()
            .unwrap();
        let _ = cmd.wait();
        eprintln!("curl pid {}, me {}", cmd.id(), std::process::id());
        thread::sleep(Duration::from_millis(2500));
        let _ = s.stop();
        let _ = reader.join();
    }
}
