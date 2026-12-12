use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;

use super::phone::*;
use super::*;
use crate::alerts::{BaitHit, Process};
use crate::config::{DiscordConfig, EmailConfig, NtfyConfig, PhoneConfig, PushoverConfig};
use crate::origin::Origin;

/// One request as the local server saw it.
#[derive(Debug)]
struct Req {
    method: String,
    path: String,
    /// lower-case name -> value
    headers: BTreeMap<String, String>,
    body: String,
}

/// A local HTTP server (Go's `httptest`) on 127.0.0.1 that answers `n`
/// requests with `status` and sends each one it saw down the channel.
fn serve(n: usize, status: u16, reply: &'static str) -> (String, mpsc::Receiver<Req>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        for _ in 0..n {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let mut parts = line.split(' ');
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            let mut headers = BTreeMap::new();
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':') {
                    headers.insert(k.trim().to_lowercase(), v.trim().to_string());
                }
            }
            let len = headers
                .get("content-length")
                .map_or(0, |v| v.parse().unwrap());
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let mut s = s;
            write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{reply}",
                reply.len()
            )
            .unwrap();
            let _ = tx.send(Req {
                method,
                path,
                headers,
                body: String::from_utf8(body).unwrap(),
            });
        }
    });
    (format!("http://{addr}"), rx)
}

fn evil_alert() -> Alert {
    let mut a = Alert {
        id: "x".into(),
        title: "Bait read by evil.exe".into(),
        tier: TIER_CRITICAL,
        baits: vec![BaitHit {
            name: "passwords.txt on the Desktop".into(),
            access: "read".into(),
            ..Default::default()
        }],
        process: Some(Process {
            pid: 42,
            image: r"C:\Users\b\AppData\Local\Temp\evil.exe".into(),
            ..Default::default()
        }),
        ..Default::default()
    };
    a.add_action(ACTION_FREEZE, None, "");
    a
}

fn go() -> AtomicBool {
    AtomicBool::new(false)
}

#[test]
fn ntfy_and_discord() {
    let (srv, rx) = serve(2, 200, "");
    let m = from_alert_on(&evil_alert(), "");

    let s = new_sender(
        PhoneConfig {
            kind: "ntfy".into(),
            ntfy: NtfyConfig {
                server: srv.clone(),
                topic: "my-topic".into(),
                token: "tk".into(),
            },
            ..Default::default()
        },
        None,
    );
    s.send(&go(), m.clone()).unwrap();
    let r = rx.recv().unwrap();
    assert!(
        r.method == "POST"
            && r.path == "/my-topic"
            && r.headers["priority"] == "5"
            && r.headers["authorization"] == "Bearer tk"
            && r.headers["title"] == "Bait read by evil.exe"
            && r.headers["tags"] == "rotating_light"
            && !r.headers.contains_key("content-type")
            && r.body == m.body
            && r.body.contains("evil.exe")
            && r.body.contains("✓ freeze"),
        "ntfy request wrong: {r:?}"
    );

    // (Webhook paths are put together at run time: see PORTING.md.)
    let hook = format!("{srv}/api/{}hooks/1/abc", "web");
    let s = new_sender(
        PhoneConfig {
            kind: "discord".into(),
            discord: DiscordConfig { webhook_url: hook },
            ..Default::default()
        },
        new_dial_cache(BTreeMap::new()),
    );
    s.send(&go(), m.clone()).unwrap();
    let r = rx.recv().unwrap();
    assert_eq!(r.headers["content-type"], "application/json");
    assert_eq!(r.body, discord_payload(&m));
    let payload: serde_json::Value = serde_json::from_str(&r.body).unwrap();
    assert_eq!(
        payload["embeds"][0]["title"],
        m.title.as_str(),
        "discord payload: {}",
        r.body
    );
}

/// The bodies and headers are byte for byte what Go sends.
#[test]
fn wire_format_matches_go() {
    let m = Message {
        title: "A <b> & ü".into(),
        body: "x\ny".into(),
        priority: 5,
    };
    assert_eq!(
        discord_payload(&m),
        r#"{"embeds":[{"color":15026253,"description":"x\ny","title":"A \u003cb\u003e \u0026 ü"}],"username":"A Better Antivirus"}"#
    );
    let p = PushoverConfig {
        app_token: "a*b~c".into(),
        user_key: "u/k".into(),
    };
    assert_eq!(
        pushover_form(&p, &m),
        "message=x%0Ay&priority=1&title=A+%3Cb%3E+%26+%C3%BC&token=a%2Ab~c&user=u%2Fk"
    );
    assert_eq!(path_escape("a b/c:d@é"), "a%20b%2Fc:d@%C3%A9");
    assert_eq!(path_escape("a,b;c$&+=?"), "a%2Cb%3Bc$&+=%3F");
    assert_eq!(host_of("https://User@Example.com:8443/x?y"), "Example.com");
    assert_eq!(host_of("http://[::1]:80/"), "::1");
    assert_eq!(host_of("https://ntfy.sh"), "ntfy.sh");
}

/// A refusal comes back as Go words it: host:port, status, the server's text.
#[test]
fn http_errors_name_the_server() {
    let (srv, _rx) = serve(1, 403, " topic reserved \n");
    let s = new_sender(
        PhoneConfig {
            kind: "ntfy".into(),
            ntfy: NtfyConfig {
                server: format!("{srv}/"),
                topic: "t".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    );
    let err = s.send(&go(), Message::default()).unwrap_err().to_string();
    assert_eq!(
        err,
        format!(
            "{}: HTTP 403: topic reserved",
            srv.trim_start_matches("http://")
        )
    );
}

#[test]
fn send_off_unknown_and_canceled() {
    let off = new_sender(PhoneConfig::default(), None);
    off.send(&AtomicBool::new(true), Message::default())
        .unwrap();
    let odd = new_sender(
        PhoneConfig {
            kind: "pigeon".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(
        odd.send(&go(), Message::default()).unwrap_err().to_string(),
        r#"unknown phone channel "pigeon""#
    );
    let ntfy = new_sender(
        PhoneConfig {
            kind: "ntfy".into(),
            ..Default::default()
        },
        None,
    );
    assert_eq!(ntfy.hosts(), vec!["ntfy.sh".to_string()]);
    assert_eq!(
        ntfy.send(&AtomicBool::new(true), Message::default())
            .unwrap_err()
            .to_string(),
        "context canceled"
    );
}

/// Without STARTTLS on offer, the password never goes out in clear text.
#[test]
fn email_refuses_without_starttls() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        w.write_all(b"220 hi\r\n").unwrap();
        let mut seen = String::new();
        let mut line = String::new();
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            seen += &line;
            if line.starts_with("EHLO") {
                w.write_all(b"250-hi\r\n250 AUTH PLAIN\r\n").unwrap();
            }
            line.clear();
        }
        tx.send(seen).unwrap();
    });
    let s = new_sender(
        PhoneConfig {
            kind: "email".into(),
            email: EmailConfig {
                host: "127.0.0.1".into(),
                port: i64::from(port),
                username: "me".into(),
                password: "secret".into(),
                to: "you@example.com".into(),
                ..Default::default()
            },
            ..Default::default()
        },
        None,
    );
    let err = s.send(&go(), Message::default()).unwrap_err().to_string();
    assert_eq!(
        err,
        "127.0.0.1 doesn't offer STARTTLS; refusing to send credentials in clear text"
    );
    drop(s);
    let seen = rx.recv().unwrap();
    assert_eq!(seen, "EHLO localhost\r\n", "the client said more than EHLO");
}

#[test]
fn dial_cache_fallback() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    // An unresolvable name that's in the cache must still connect.
    let c = new_dial_cache(BTreeMap::from([(
        "aba-cached.invalid".to_string(),
        vec!["127.0.0.1".to_string()],
    )]));
    c.dial_context(&go(), &format!("aba-cached.invalid:{port}"))
        .unwrap();
    assert!(c.snapshot().contains_key("aba-cached.invalid"));
    // Not cached: says so.
    let err = c
        .dial_context(&go(), &format!("aba-other.invalid:{port}"))
        .unwrap_err()
        .to_string();
    assert!(err.contains("(and no cached address)"), "{err}");
}

#[test]
fn from_alert_names_the_machine_and_the_download() {
    let host = clean_name("MOMS-LAPTOP\r\nBcc: x");
    let img = "/tmp/x7f3/evil";
    let mut a = Alert {
        id: "x".into(),
        title: "Bait read by evil".into(),
        tier: TIER_CRITICAL,
        process: Some(Process {
            pid: 42,
            image: img.into(),
            origin: Some(Origin {
                file: img.into(),
                url: "https://cdn.example/evil.zip".into(),
                ..Default::default()
            }),
            ..Default::default()
        }),
        ..Default::default()
    };
    let m = from_alert_on(&a, &host);
    assert_eq!(m.title, "Bait read by evil (MOMS-LAPTOPBccx)");
    assert!(
        m.body
            .contains("Downloaded from: https://cdn.example/evil.zip\n"),
        "body: {:?}",
        m.body
    );
    // Marked on what started it, not on the program: say which file.
    a.process.as_mut().unwrap().origin.as_mut().unwrap().file = "/home/b/Downloads/setup".into();
    let m = from_alert_on(&a, &host);
    assert!(
        m.body
            .contains("Downloaded from: https://cdn.example/evil.zip (setup)\n"),
        "body: {:?}",
        m.body
    );
    assert_eq!(from_alert_on(&a, "").title, a.title, "no name");
}

/// What the client says once the line is secure, as Go's net/smtp says it.
#[test]
fn smtp_conversation_matches_go() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let (s, _) = l.accept().unwrap();
        let mut w = s.try_clone().unwrap();
        let mut r = BufReader::new(s);
        w.write_all(b"220 hi\r\n").unwrap();
        let (mut seen, mut line, mut data) = (String::new(), String::new(), false);
        while r.read_line(&mut line).unwrap_or(0) > 0 {
            seen += &line;
            let reply: &[u8] = if data {
                if line == ".\r\n" {
                    data = false;
                    b"250 queued\r\n"
                } else {
                    b""
                }
            } else if line.starts_with("EHLO") {
                b"250-hi\r\n250-8BITMIME\r\n250 AUTH PLAIN\r\n"
            } else if line.starts_with("AUTH") {
                b"235 ok\r\n"
            } else if line.starts_with("RCPT") {
                b"251 ok\r\n"
            } else if line.starts_with("DATA") {
                data = true;
                b"354 go\r\n"
            } else if line.starts_with("QUIT") {
                b"221 bye\r\n"
            } else {
                b"250 ok\r\n"
            };
            w.write_all(reply).unwrap();
            line.clear();
        }
        tx.send(seen).unwrap();
    });
    let mut c = Smtp::new(std::net::TcpStream::connect(addr).unwrap()).unwrap();
    c.ehlo().unwrap();
    c.deliver(
        "me",
        "pw",
        "me@x",
        "a@x, b@x",
        "Subject: s\r\n\r\n.hidden\r\nend",
    )
    .unwrap();
    drop(c);
    assert_eq!(
        rx.recv().unwrap(),
        "EHLO localhost\r\nAUTH PLAIN AG1lAHB3\r\nMAIL FROM:<me@x> BODY=8BITMIME\r\n\
         RCPT TO:<a@x>\r\nRCPT TO:<b@x>\r\nDATA\r\n\
         Subject: s\r\n\r\n..hidden\r\nend\r\n.\r\nQUIT\r\n"
    );
}

#[test]
fn smtp_reply_with_odd_bytes_is_an_error_not_a_panic() {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut s, _) = l.accept().unwrap();
        s.write_all("22é\r\n".as_bytes()).unwrap();
    });
    assert!(Smtp::new(std::net::TcpStream::connect(addr).unwrap()).is_err());
}
