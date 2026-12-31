//! Alerts to your phone (Go: `phone.go`): ntfy, Pushover, a Discord webhook
//! or email, from the service.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{anyhow, bail};
use base64::Engine as _;

use crate::alerts::{self, Alert};
use crate::config::{NtfyConfig, PhoneConfig, PushoverConfig, TIER_CRITICAL, TIER_WARN};
use crate::{gojson, platform, report};

/// Message is a channel-neutral alert.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Message {
    pub title: String,
    pub body: String,
    /// 1 (low) .. 5 (urgent)
    pub priority: i64,
}

/// machineName is this computer's name, as alerts show it (Go's
/// `os.Hostname`: the physical DNS host name).
pub(crate) fn machine_name() -> String {
    use windows::Win32::System::SystemInformation::{
        ComputerNamePhysicalDnsHostname, GetComputerNameExW,
    };
    use windows::core::PWSTR;
    let mut n = 0u32;
    // SAFETY: the first call only asks for the size; the buffer then fits it.
    unsafe {
        let _ = GetComputerNameExW(ComputerNamePhysicalDnsHostname, None, &mut n);
        let mut buf = vec![0u16; n as usize + 1];
        if GetComputerNameExW(
            ComputerNamePhysicalDnsHostname,
            Some(PWSTR(buf.as_mut_ptr())),
            &mut n,
        )
        .is_err()
        {
            return String::new();
        }
        clean_name(&String::from_utf16_lossy(&buf[..n as usize]))
    }
}

/// cleanName keeps the characters computer names are made of, so a name can
/// go in a mail subject or a header as it is.
pub(super) fn clean_name(s: &str) -> String {
    s.chars()
        .filter(|r| r.is_ascii_alphanumeric() || matches!(r, '-' | '_' | '.'))
        .collect()
}

/// FromAutopsy is the phone message for an autopsy that found the caught
/// program had read real data (and whether any of it left).
pub fn from_autopsy(a: &Alert) -> Message {
    let mut m = Message {
        title: format!("What {} had already opened", a.exe_name()),
        priority: 5,
        ..Default::default()
    };
    if a.autopsy
        .as_ref()
        .is_some_and(|ap| ap.sent == alerts::SENT_NOTHING)
    {
        m = Message {
            title: format!("{} was stopped before it sent anything", a.exe_name()),
            priority: 3,
            ..Default::default()
        };
    }
    let host = machine_name();
    if !host.is_empty() {
        let _ = write!(m.title, " ({host})");
    }
    let mut b = String::new();
    if let Some(ap) = &a.autopsy {
        b += &ap.headline;
        b += "\n";
        for (i, st) in ap.steps.iter().enumerate() {
            let _ = writeln!(b, "{}. {st}", i + 1);
        }
    }
    let _ = write!(b, "Full report, on the {}: {}", platform::PC, report::WHERE);
    m.body = b;
    m
}

/// FromAlert builds the phone message for an alert. It names the computer,
/// for whoever gets alerts from more than one (a laptop and a desktop, a
/// parent's PC).
pub fn from_alert(a: &Alert) -> Message {
    from_alert_on(a, &machine_name())
}

/// `from_alert` with the computer's name given (Go swaps `machineName` in tests).
pub(super) fn from_alert_on(a: &Alert, host: &str) -> Message {
    let mut m = Message {
        title: a.title.clone(),
        priority: 3,
        ..Default::default()
    };
    if !host.is_empty() {
        let _ = write!(m.title, " ({host})");
    }
    let mut b = String::new();
    if !a.summary.is_empty() {
        let _ = writeln!(b, "{}", a.summary);
    }
    for h in &a.baits {
        let _ = writeln!(b, "• {} {}", h.access, h.name);
    }
    for l in a.mine.as_ref().map(alerts::Mine::lines).unwrap_or_default() {
        let _ = writeln!(b, "{l}");
    }
    if let Some(p) = &a.process {
        let _ = writeln!(b, "Process: {} (pid {})", a.exe_name(), p.pid);
        if !p.image.is_empty() {
            let _ = writeln!(b, "Path: {}", p.image);
        }
        let _ = writeln!(b, "Signature: {}", p.signature);
        if let Some(o) = &p.origin {
            let _ = writeln!(b, "{}", o.line(&p.image));
        }
    }
    for r in &a.actions {
        let mark = if r.ok { "✓" } else { "✗" };
        let _ = writeln!(b, "{mark} {}", r.action);
    }
    if a.learning {
        b += "(learning mode: no action taken)\n";
    }
    let _ = write!(b, "Alert {}", a.id);
    m.body = b;
    if a.tier == TIER_CRITICAL {
        m.priority = 5;
    } else if a.tier == TIER_WARN {
        m.priority = 4;
    }
    if a.test {
        m.title = format!("[TEST] {}", m.title);
        m.priority = 3;
    }
    m
}

/// Sender sends messages using a dialer that survives isolation: while the PC
/// is isolated DNS is blocked, so it falls back to IPs resolved earlier.
pub struct Sender {
    pub phone: PhoneConfig,
    cache: Arc<DialCache>,
}

/// NewSender. `cache` is shared with whoever refreshes it (the service);
/// None starts an empty one (Go: nil).
pub fn new_sender(p: PhoneConfig, cache: impl Into<Option<Arc<DialCache>>>) -> Sender {
    Sender {
        phone: p,
        cache: cache
            .into()
            .unwrap_or_else(|| new_dial_cache(BTreeMap::new())),
    }
}

const DIAL_TIMEOUT: Duration = Duration::from_secs(8);

impl Sender {
    /// The HTTP client. Go builds its own `http.Transport` here (no proxy,
    /// the cache's dialer), so this is not `httpx::agent`: same TLS (the
    /// Windows store), but names resolve through the dial cache and
    /// environment proxies are not used.
    fn client(&self) -> anyhow::Result<ureq::Agent> {
        let tls = native_tls::TlsConnector::new()?;
        let cache = self.cache.clone();
        Ok(ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .timeout(Duration::from_secs(20))
            .timeout_connect(DIAL_TIMEOUT)
            .resolver(move |netloc: &str| cache.resolve(netloc))
            .build())
    }

    /// Hosts returns the hostnames this config talks to (for pre-resolving).
    pub fn hosts(&self) -> Vec<String> {
        match self.phone.kind.as_str() {
            "ntfy" => vec![host_of(&ntfy_server(&self.phone.ntfy))],
            "pushover" => vec!["api.pushover.net".into()],
            "discord" => vec![host_of(&self.phone.discord.webhook_url)],
            "email" => vec![self.phone.email.host.clone()],
            _ => vec![],
        }
    }

    /// Send delivers m via the configured channel. A raised `cancel` (Go: a
    /// done context) stops it before it connects, with "context canceled".
    pub fn send(&self, cancel: &AtomicBool, m: Message) -> anyhow::Result<()> {
        if self.phone.kind.is_empty() {
            return Ok(());
        }
        if cancel.load(Ordering::Relaxed) {
            bail!("context canceled");
        }
        match self.phone.kind.as_str() {
            "ntfy" => self.ntfy(&m),
            "pushover" => self.pushover(&m),
            "discord" => self.discord(&m),
            "email" => self.email(cancel, &m),
            k => bail!("unknown phone channel {k:?}"),
        }
    }

    fn post(
        &self,
        url: &str,
        content_type: &str,
        body: &[u8],
        headers: &[(&str, String)],
    ) -> anyhow::Result<()> {
        let mut req = self.client()?.post(url);
        if !content_type.is_empty() {
            req = req.set("Content-Type", content_type);
        }
        for (k, v) in headers {
            req = req.set(k, v);
        }
        let resp = match req.send_bytes(body) {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(e) => return Err(anyhow!("Post {url:?}: {e}")),
        };
        let code = resp.status();
        if code >= 300 {
            let mut b = Vec::new();
            let _ = resp.into_reader().take(512).read_to_end(&mut b);
            bail!(
                "{}: HTTP {code}: {}",
                authority(url),
                String::from_utf8_lossy(&b).trim()
            );
        }
        Ok(())
    }

    fn ntfy(&self, m: &Message) -> anyhow::Result<()> {
        let n = &self.phone.ntfy;
        let mut headers = vec![
            ("Title", ascii_header(&m.title)),
            ("Priority", m.priority.to_string()),
            ("Tags", "rotating_light".into()),
        ];
        if !n.token.is_empty() {
            headers.push(("Authorization", format!("Bearer {}", n.token)));
        }
        let url = format!("{}/{}", ntfy_server(n), path_escape(&n.topic));
        self.post(&url, "", m.body.as_bytes(), &headers)
    }

    fn pushover(&self, m: &Message) -> anyhow::Result<()> {
        self.post(
            "https://api.pushover.net/1/messages.json",
            "application/x-www-form-urlencoded",
            pushover_form(&self.phone.pushover, m).as_bytes(),
            &[],
        )
    }

    fn discord(&self, m: &Message) -> anyhow::Result<()> {
        self.post(
            &self.phone.discord.webhook_url,
            "application/json",
            discord_payload(m).as_bytes(),
            &[],
        )
    }

    fn email(&self, cancel: &AtomicBool, m: &Message) -> anyhow::Result<()> {
        let e = &self.phone.email;
        let port = match e.port {
            0 if e.implicit_tls => 465,
            0 => 587,
            p => p,
        };
        let addr = join_host_port(&e.host, &port.to_string());
        let from = if e.from.is_empty() {
            &e.username
        } else {
            &e.from
        };
        let msg = format!(
            "From: ABA <{from}>\r\nTo: {}\r\nSubject: {}\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=UTF-8\r\n\r\n{}",
            e.to,
            m.title,
            m.body.replace('\n', "\r\n")
        );

        let conn = self.cache.dial_context(cancel, &addr)?;
        // Go sets no deadline; a stuck server shouldn't hold the alert forever.
        conn.set_read_timeout(Some(Duration::from_secs(20)))?;
        let tls = native_tls::TlsConnector::new()?;
        let starttls = |conn: TcpStream| tls.connect(&e.host, conn).map_err(|err| anyhow!("{err}"));
        let mut c = if e.implicit_tls {
            let mut c = Smtp::new(starttls(conn)?)?;
            c.ehlo()?;
            c
        } else {
            let mut plain = Smtp::new(conn)?;
            if !plain.ehlo()?.contains_key("STARTTLS") {
                bail!(
                    "{} doesn't offer STARTTLS; refusing to send credentials in clear text",
                    e.host
                );
            }
            plain.cmd("STARTTLS", "220")?;
            let mut c = Smtp::new_after_greeting(starttls(plain.r.into_inner())?);
            c.ehlo()?;
            c
        };
        c.deliver(&e.username, &e.password, from, &e.to, &msg)
    }
}

/// A minimal SMTP client (Go: `net/smtp`), enough for one message.
pub(super) struct Smtp<S: Read + Write> {
    r: BufReader<S>,
    /// EHLO's extensions, upper-case name -> parameters
    ext: BTreeMap<String, String>,
}

impl<S: Read + Write> Smtp<S> {
    /// Connects and reads the server's 220 greeting.
    pub(super) fn new(s: S) -> anyhow::Result<Self> {
        let mut c = Self::new_after_greeting(s);
        c.reply("220")?;
        Ok(c)
    }

    fn new_after_greeting(s: S) -> Self {
        Smtp {
            r: BufReader::new(s),
            ext: BTreeMap::new(),
        }
    }

    /// Everything after the greeting and TLS: AUTH PLAIN (when there is a
    /// user name), MAIL, RCPT for each address in `to`, DATA and QUIT.
    pub(super) fn deliver(
        &mut self,
        user: &str,
        pass: &str,
        from: &str,
        to: &str,
        msg: &str,
    ) -> anyhow::Result<()> {
        if !user.is_empty() {
            let cred =
                base64::engine::general_purpose::STANDARD.encode(format!("\0{user}\0{pass}"));
            self.cmd(&format!("AUTH PLAIN {cred}"), "235")?;
        }
        let mut mail = format!("MAIL FROM:<{from}>");
        if self.ext.contains_key("8BITMIME") {
            mail += " BODY=8BITMIME";
        }
        if self.ext.contains_key("SMTPUTF8") {
            mail += " SMTPUTF8";
        }
        self.cmd(&mail, "250")?;
        for to in to.split(',') {
            self.cmd(&format!("RCPT TO:<{}>", to.trim()), "25")?;
        }
        self.cmd("DATA", "354")?;
        self.cmd(&dot_stuff(msg), "250")?;
        self.cmd("QUIT", "221")?;
        Ok(())
    }

    /// EHLO, as Go's client says it ("localhost").
    pub(super) fn ehlo(&mut self) -> anyhow::Result<&BTreeMap<String, String>> {
        let text = self.cmd("EHLO localhost", "250")?;
        self.ext = text
            .lines()
            .skip(1)
            .map(|l| {
                let (k, v) = l.split_once(' ').unwrap_or((l, ""));
                (k.to_ascii_uppercase(), v.to_string())
            })
            .collect();
        Ok(&self.ext)
    }

    /// Sends one line (CRLF added) and reads a reply whose code starts with want.
    fn cmd(&mut self, line: &str, want: &str) -> anyhow::Result<String> {
        let w = self.r.get_mut();
        w.write_all(line.as_bytes())?;
        w.write_all(b"\r\n")?;
        w.flush()?;
        self.reply(want)
    }

    /// Reads a (possibly multi-line) reply; its text, lines joined by "\n".
    fn reply(&mut self, want: &str) -> anyhow::Result<String> {
        let mut text = Vec::new();
        loop {
            let mut l = String::new();
            if self.r.read_line(&mut l)? == 0 {
                bail!("short response: unexpected EOF");
            }
            let l = l.trim_end_matches(['\r', '\n']);
            // (get, not split_at: before STARTTLS anyone on the path can send bytes)
            let (Some(code), Some(rest)) = (l.get(..3), l.get(3..)) else {
                bail!("short response: {l}");
            };
            text.push(rest.get(1..).unwrap_or("").to_string());
            if !rest.starts_with('-') {
                let text = text.join("\n");
                if !code.starts_with(want) {
                    bail!("{code} {text}");
                }
                return Ok(text);
            }
        }
    }
}

/// The DATA body as Go's DotWriter sends it: lines starting with "." get
/// another, then the closing ".". (Without the trailing CRLF: `cmd` adds it.)
fn dot_stuff(msg: &str) -> String {
    let mut out: String = msg
        .split("\r\n")
        .map(|l| {
            if l.starts_with('.') {
                format!(".{l}")
            } else {
                l.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("\r\n");
    if !out.ends_with("\r\n") && !out.is_empty() {
        out += "\r\n";
    }
    out + "."
}

/// asciiHeader keeps header values ASCII (ntfy decodes UTF-8 bodies, not headers).
fn ascii_header(s: &str) -> String {
    s.chars().filter(char::is_ascii).collect()
}

fn ntfy_server(n: &NtfyConfig) -> String {
    if n.server.is_empty() {
        return "https://ntfy.sh".into();
    }
    n.server.strip_suffix('/').unwrap_or(&n.server).to_string()
}

/// The form Go's `url.Values.Encode` makes for Pushover (keys sorted).
pub(super) fn pushover_form(p: &PushoverConfig, m: &Message) -> String {
    let pri = if m.priority >= 5 { "1" } else { "0" };
    [
        ("message", m.body.as_str()),
        ("priority", pri),
        ("title", &m.title),
        ("token", &p.app_token),
        ("user", &p.user_key),
    ]
    .iter()
    .map(|(k, v)| format!("{}={}", escape(k, true), escape(v, true)))
    .collect::<Vec<_>>()
    .join("&")
}

/// The JSON Go's `json.Marshal` makes for the webhook (keys sorted, `<>&` escaped).
pub(super) fn discord_payload(m: &Message) -> String {
    let color = if m.priority >= 5 { 0xE5484D } else { 0xF5A623 };
    let v = serde_json::json!({
        "username": "A Better Antivirus",
        "embeds": [{"title": m.title, "description": m.body, "color": color}],
    });
    gojson::marshal(&v).unwrap_or_default()
}

/// Go's `url.QueryEscape` (query: true) and `url.PathEscape` (false).
fn escape(s: &str, query: bool) -> String {
    let mut out = String::new();
    for &c in s.as_bytes() {
        let keep = c.is_ascii_alphanumeric()
            || matches!(c, b'-' | b'_' | b'.' | b'~')
            || (!query && matches!(c, b'$' | b'&' | b'+' | b':' | b'=' | b'@'));
        if keep {
            out.push(c as char);
        } else if query && c == b' ' {
            out.push('+');
        } else {
            let _ = write!(out, "%{c:02X}");
        }
    }
    out
}

pub(super) fn path_escape(s: &str) -> String {
    escape(s, false)
}

/// The host[:port] of a URL (Go: `URL.Host`).
fn authority(raw: &str) -> &str {
    let rest = raw.split_once("://").map_or(raw, |(_, r)| r);
    let rest = &rest[..rest.find(['/', '?', '#']).unwrap_or(rest.len())];
    rest.rsplit_once('@').map_or(rest, |(_, h)| h)
}

/// hostOf is Go's `URL.Hostname()`: the host without port or brackets.
pub(super) fn host_of(raw: &str) -> String {
    let a = authority(raw);
    if let Some(v6) = a.strip_prefix('[') {
        return v6.split(']').next().unwrap_or("").to_string();
    }
    a.split(':').next().unwrap_or("").to_string()
}

/// Go's `net.SplitHostPort` (enough of it: "host:port" and "[v6]:port").
fn split_host_port(addr: &str) -> anyhow::Result<(&str, &str)> {
    let (host, port) = addr
        .rsplit_once(':')
        .ok_or_else(|| anyhow!("address {addr}: missing port in address"))?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    Ok((host, port))
}

fn join_host_port(host: &str, port: &str) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// DialCache remembers resolved IPs so alerts still go out when DNS is blocked.
#[derive(Debug, Default)]
pub struct DialCache {
    ips: Mutex<BTreeMap<String, Vec<String>>>,
}

/// NewDialCache starts a cache from what was saved (`State.dial_cache`).
pub fn new_dial_cache(seed: BTreeMap<String, Vec<String>>) -> Arc<DialCache> {
    Arc::new(DialCache {
        ips: Mutex::new(seed),
    })
}

/// Resolves host's addresses, giving up after timeout (Go: LookupHost with
/// a context deadline). The lookup thread is left to finish on its own.
fn lookup_host(host: &str, timeout: Duration) -> io::Result<Vec<String>> {
    let (tx, rx) = std::sync::mpsc::channel();
    let h = host.to_string();
    std::thread::spawn(move || {
        let r = (h.as_str(), 0)
            .to_socket_addrs()
            .map(|it| it.map(|a| a.ip().to_string()).collect::<Vec<_>>());
        let _ = tx.send(r);
    });
    rx.recv_timeout(timeout)
        .unwrap_or_else(|_| Err(io::Error::new(io::ErrorKind::TimedOut, "i/o timeout")))
}

impl DialCache {
    fn ips(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Vec<String>>> {
        self.ips.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Snapshot returns a copy for persisting.
    pub fn snapshot(&self) -> BTreeMap<String, Vec<String>> {
        self.ips().clone()
    }

    /// Refresh resolves hosts now (call while online). A raised cancel stops it.
    pub fn refresh(&self, cancel: &AtomicBool, hosts: &[String]) {
        for h in hosts {
            if cancel.load(Ordering::Relaxed) {
                return;
            }
            if h.is_empty() || h.parse::<IpAddr>().is_ok() {
                continue;
            }
            if let Ok(addrs) = lookup_host(h, Duration::from_secs(5))
                && !addrs.is_empty()
            {
                self.ips().insert(h.to_lowercase(), addrs);
            }
        }
    }

    /// The addresses to try for host: normal resolution briefly, then the
    /// cached IPs.
    fn addrs(&self, host: &str) -> anyhow::Result<Vec<String>> {
        if host.parse::<IpAddr>().is_ok() {
            return Ok(vec![host.to_string()]);
        }
        match lookup_host(host, Duration::from_secs(2)) {
            Ok(addrs) if !addrs.is_empty() => {
                self.ips().insert(host.to_lowercase(), addrs.clone());
                Ok(addrs)
            }
            r => {
                let cached = self
                    .ips()
                    .get(&host.to_lowercase())
                    .cloned()
                    .unwrap_or_default();
                if cached.is_empty() {
                    let why = r
                        .err()
                        .map_or("no such host".to_string(), |e| e.to_string());
                    bail!("resolve {host}: {why} (and no cached address)");
                }
                Ok(cached)
            }
        }
    }

    /// The ureq resolver: "host:port" to the addresses to dial.
    fn resolve(&self, netloc: &str) -> io::Result<Vec<SocketAddr>> {
        let err = |e: anyhow::Error| io::Error::other(e.to_string());
        let (host, port) = split_host_port(netloc).map_err(err)?;
        let port: u16 = port
            .parse()
            .map_err(|_| io::Error::other(format!("invalid port {port:?}")))?;
        let ips = self.addrs(host).map_err(err)?;
        Ok(ips
            .iter()
            .filter_map(|ip| ip.parse::<IpAddr>().ok())
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    /// DialContext tries normal resolution briefly, then cached IPs, and
    /// connects over TCP to the first address that answers.
    pub fn dial_context(&self, cancel: &AtomicBool, addr: &str) -> anyhow::Result<TcpStream> {
        let mut last = anyhow!("no address to dial for {addr}");
        for sa in self.resolve(addr)? {
            if cancel.load(Ordering::Relaxed) {
                bail!("context canceled");
            }
            match TcpStream::connect_timeout(&sa, DIAL_TIMEOUT) {
                Ok(c) => return Ok(c),
                Err(e) => last = anyhow!("dial tcp {sa}: {e}"),
            }
        }
        Err(last)
    }
}
