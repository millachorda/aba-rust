//! Go: closed package `internal/takedown` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Reporting where a caught stealer sends its loot, so it is shut down: a Discord
//! webhook can be deleted by anyone holding its address (`aba ioc delete`), a
//! Telegram bot can only be reported to Telegram (`aba ioc bot-report`).

use std::collections::HashSet;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use anyhow::{Result, bail};
use chrono::{DateTime, Local, Utc};
use regex::Regex;
use serde::{Deserialize, Serialize};

/// Hosts a webhook address may name.
static DISCORD_HOSTS: LazyLock<HashSet<&'static str>> = LazyLock::new(|| {
    HashSet::from([
        "discord.com",
        "discordapp.com",
        "canary.discord.com",
        "ptb.discord.com",
    ])
});

static WEBHOOK_PATH: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^/api/(?:v[0-9]{1,2}/)?webhooks/([0-9]{15,25})/([A-Za-z0-9_-]{20,120})$")
        .expect("valid regex")
});

static BOT_TOKEN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^([0-9]{5,12}):([A-Za-z0-9_-]{30,64})$").expect("valid regex"));

/// Discord's webhook API, in pieces like the Go (a whole webhook URL in the
/// binary looks like a stealer to antivirus engines).
const API_PARTS: [&str; 5] = ["https://", "discord.com", "/api/v10/", "web", "hooks/"];

/// A report for the user to send by email (Go: `takedown.Report`).
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Report {
    #[serde(rename = "to")]
    pub to: String,
    #[serde(rename = "subject")]
    pub subject: String,
    #[serde(rename = "body")]
    pub body: String,
    #[serde(rename = "botId")]
    pub bot_id: String,
    #[serde(rename = "notes", deserialize_with = "crate::gojson::null_default")]
    pub notes: Vec<String>,
}

/// What a delete did. `state` is "deleted", "already-gone", "rate-limited" or
/// "failed"; `words` says it to the user; `retry_after` is set when rate-limited.
// guess: the Go returns an unnamed-in-the-binary 3-field struct (state, words,
// retryAfter time.Duration); the name is ours.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Outcome {
    pub state: String,
    pub words: String,
    pub retry_after: Duration,
}

/// Talks to Discord. The zero value is ready to use.
// guess: field names (the Go struct is {*http.Client, string}).
#[derive(Default, Clone)]
pub struct Client {
    /// The HTTP client; None builds one (20 s, TLS 1.2+, no redirects).
    pub http: Option<ureq::Agent>,
    /// The webhook API base, ending in "/"; empty is Discord's.
    pub api: String,
}

/// The Discord body ABA reads (Go: an anonymous struct).
#[derive(Deserialize, Default)]
#[serde(default)]
struct DiscordReply {
    #[serde(rename = "code")]
    #[allow(dead_code)] // decoded like the Go, never read
    code: i64,
    #[serde(rename = "message")]
    message: String,
    #[serde(rename = "retry_after")]
    retry_after: f64,
}

/// Webhook splits a Discord webhook address into its ID and token.
pub fn webhook(raw: &str) -> Result<(String, String)> {
    let Some(u) = GoUrl::parse(raw.trim()) else {
        bail!("not a web address");
    };
    if u.scheme != "https"
        || u.user
        || !u.opaque.is_empty()
        || !split_host_port(&u.host).1.is_empty()
        || !u.raw_query.is_empty()
        || !u.fragment.is_empty()
    {
        bail!("not a plain Discord webhook address");
    }
    if !DISCORD_HOSTS.contains(split_host_port(&u.host).0.to_lowercase().as_str()) {
        bail!("not a Discord address");
    }
    let Some(m) = WEBHOOK_PATH.captures(&u.path) else {
        bail!("not a Discord webhook's address");
    };
    Ok((m[1].to_string(), m[2].to_string()))
}

/// BotID is the bot's numeric ID from a Telegram bot token, or "" if it isn't one.
pub fn bot_id(token: &str) -> String {
    BOT_TOKEN
        .captures(token.trim())
        .map(|m| m[1].to_string())
        .unwrap_or_default()
}

/// BotReport writes the abuse report for a Telegram bot token found in a
/// stealer. sha256 (the program's) and seen are left out when empty.
pub fn bot_report(token: &str, sha256: &str, seen: Option<DateTime<Local>>) -> Result<Report> {
    let id = bot_id(token);
    if id.is_empty() {
        bail!("not a Telegram bot token");
    }
    let mut b = String::from("Hello,\n\n");
    b.push_str("A malicious program (an information stealer) that ran on my computer was set up to send what it steals to a Telegram bot. ");
    b.push_str("It was stopped before it could, but it is still out there and sends other people's passwords and files to this bot.\n\n");
    b.push_str(&format!("Bot ID: {id}\n"));
    b.push_str(&format!(
        "Bot token, as found in the program: {}\n",
        token.trim()
    ));
    if !sha256.is_empty() {
        b.push_str(&format!("The program's SHA-256: {sha256}\n"));
    }
    if let Some(t) = seen {
        b.push_str(&format!(
            "Seen: {}\n",
            t.with_timezone(&Utc).format("%-d %B %Y, %H:%M UTC")
        ));
    }
    b.push_str("\nPlease shut this bot down.\n\nThank you.\n");
    Ok(Report {
        to: "abuse@telegram.org".into(),
        subject: format!("Malware is sending stolen data to Telegram bot {id}"),
        body: b,
        bot_id: id,
        notes: vec![
            "Send it from your own email, from any device. ABA doesn't send it for you.".into(),
            "It holds the bot's ID and key, and the program's fingerprint: nothing of yours."
                .into(),
            "Only Telegram can take a bot down: an outsider can't delete it, the way a Discord webhook can be deleted."
                .into(),
        ],
    })
}

impl Client {
    fn http(&self) -> Result<ureq::Agent> {
        if let Some(a) = &self.http {
            return Ok(a.clone());
        }
        let tls = native_tls::TlsConnector::builder()
            .min_protocol_version(Some(native_tls::Protocol::Tlsv12))
            .build()?;
        Ok(ureq::AgentBuilder::new()
            .tls_connector(Arc::new(tls))
            .try_proxy_from_env(true)
            .timeout(Duration::from_secs(20))
            // Go: CheckRedirect returns http.ErrUseLastResponse.
            .redirects(0)
            .build())
    }

    /// DeleteWebhook deletes a Discord webhook, given its address. Go takes a
    /// context; here cancel (a flag from `httpx::with_deadline`) also bounds the
    /// request, and a set flag reads as Discord not answering in time.
    pub fn delete_webhook(&self, cancel: &AtomicBool, raw: &str) -> Outcome {
        let failed = |words: String| Outcome {
            state: "failed".into(),
            words,
            retry_after: Duration::ZERO,
        };
        let (id, token) = match webhook(raw) {
            Ok(v) => v,
            Err(e) => return failed(format!("ABA didn't try: {e}.")),
        };
        let base = if self.api.is_empty() {
            API_PARTS.concat()
        } else {
            self.api.clone()
        };
        let url = format!("{base}{id}/{token}");
        let agent = match self.http() {
            Ok(a) => a,
            Err(e) => return failed(format!("ABA couldn't make the request: {e}.")),
        };
        let mut req = agent.delete(&url);
        if let Some(left) = crate::httpx::remaining(cancel) {
            req = req.timeout(left);
        }
        let timed_out = || {
            failed(
                "Discord didn't answer in time. The webhook may still work: try again in a while."
                    .into(),
            )
        };
        if cancel.load(Ordering::SeqCst) {
            return timed_out();
        }
        let resp = match req.call() {
            Ok(r) => r,
            Err(ureq::Error::Status(_, r)) => r,
            Err(ureq::Error::Transport(t)) => {
                if cancel.load(Ordering::SeqCst) || is_timeout(&t) {
                    return timed_out();
                }
                return failed(format!(
                    "ABA couldn't reach Discord ({}). The webhook may still work: try again once this computer is online.",
                    plain_err(&t)
                ));
            }
        };
        let code = resp.status();
        let status = format!("{} {}", code, resp.status_text());
        let header_retry = resp.header("Retry-After").map(str::to_string);
        let mut raw_body = Vec::new();
        resp.into_reader()
            .take(64 << 10)
            .read_to_end(&mut raw_body)
            .ok();
        let reply: DiscordReply = serde_json::from_slice(&raw_body).unwrap_or_default();
        match code {
            200 | 204 => Outcome {
                state: "deleted".into(),
                words: "Deleted. Discord took the webhook down: the thief's program can't send anything there any more, from any computer.".into(),
                retry_after: Duration::ZERO,
            },
            404 => Outcome {
                state: "already-gone".into(),
                words: "It was already gone: Discord says this webhook doesn't exist any more (someone deleted it, maybe Discord itself).".into(),
                retry_after: Duration::ZERO,
            },
            401 => failed("Discord refused the key ABA found for it. ABA may have read it wrong from the program's memory: the webhook may still work. Copy the address and report it to Discord if you can.".into()),
            429 => {
                let mut wait = (reply.retry_after * 1e9) as i64;
                if wait <= 0
                    && let Some(n) = header_retry
                        .as_deref()
                        .and_then(|h| h.trim().parse::<i64>().ok())
                        .filter(|&n| n > 0)
                {
                    wait = n.saturating_mul(1_000_000_000);
                }
                if wait <= 0 {
                    wait = 60_000_000_000;
                }
                let wait = Duration::from_nanos(wait.min(86_400_000_000_000) as u64);
                Outcome {
                    state: "rate-limited".into(),
                    words: format!(
                        "Discord asked to wait before trying again ({}). Nothing was deleted yet.",
                        wait_words(wait)
                    ),
                    retry_after: wait,
                }
            }
            c if c < 500 => {
                let s = if reply.message.is_empty() {
                    status
                } else {
                    format!("{status}: {}", clip(&reply.message, 120))
                };
                failed(format!("Discord refused ({s}). The webhook may still work."))
            }
            _ => failed(format!(
                "Discord had a problem ({status}). The webhook may still work: try again in a while."
            )),
        }
    }
}

/// Go's `errors.As(err, &net.Error) && Timeout()` for a ureq transport error.
fn is_timeout(t: &ureq::Transport) -> bool {
    let mut e: Option<&(dyn std::error::Error + 'static)> = std::error::Error::source(t);
    while let Some(x) = e {
        if x.downcast_ref::<std::io::Error>()
            .is_some_and(|io| io.kind() == std::io::ErrorKind::TimedOut)
        {
            return true;
        }
        e = x.source();
    }
    false
}

/// The error without Go's `url.Error` wrapping (here: ureq's), one clipped line.
fn plain_err(t: &ureq::Transport) -> String {
    let s = match std::error::Error::source(t) {
        Some(inner) => inner.to_string(),
        None => t.to_string(),
    };
    clip(&s, 160)
}

/// waitWords says a wait the way people do.
fn wait_words(d: Duration) -> String {
    let secs = d.as_secs_f64();
    if d < Duration::from_secs(60) {
        format!("{} seconds", (secs + 0.5) as i64)
    } else if d < Duration::from_secs(2 * 3600) {
        format!("about {} minutes", (secs / 60.0 + 0.5) as i64)
    } else {
        format!("about {} hours", (secs / 3600.0 + 0.5) as i64)
    }
}

/// clip makes s one line of at most n bytes (plus "…").
fn clip(s: &str, n: usize) -> String {
    let s: String = s
        .chars()
        .map(|r| {
            if (r as u32) < 0x20 || r == '\x7f' {
                ' '
            } else {
                r
            }
        })
        .collect();
    if s.len() <= n {
        return s;
    }
    // Go cuts at byte n; a char boundary keeps the string valid.
    let mut end = n;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

/// The parts of Go's `url.Parse` that `webhook` looks at.
#[derive(Default)]
struct GoUrl {
    scheme: String,
    opaque: String,
    user: bool,
    host: String,
    /// Go's `EscapedPath`, which for anything the webhook pattern accepts is
    /// the path as written.
    path: String,
    raw_query: String,
    fragment: String,
}

impl GoUrl {
    /// None where Go's `url.Parse` fails.
    fn parse(raw: &str) -> Option<GoUrl> {
        if raw.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return None;
        }
        let (rest, frag) = match raw.split_once('#') {
            Some((r, f)) => (r, f),
            None => (raw, ""),
        };
        let mut u = GoUrl {
            fragment: unescape(frag)?,
            ..Default::default()
        };
        let mut rest = rest;
        // Go's getScheme.
        for (i, c) in rest.char_indices() {
            match c {
                'a'..='z' | 'A'..='Z' => {}
                '0'..='9' | '+' | '-' | '.' if i > 0 => {}
                ':' => {
                    if i == 0 {
                        return None; // missing protocol scheme
                    }
                    u.scheme = rest[..i].to_lowercase();
                    rest = &rest[i + 1..];
                    break;
                }
                _ => break,
            }
        }
        if rest.ends_with('?') && rest.matches('?').count() == 1 {
            rest = &rest[..rest.len() - 1];
        } else if let Some((r, q)) = rest.split_once('?') {
            u.raw_query = q.to_string();
            rest = r;
        }
        if !rest.starts_with('/') && !u.scheme.is_empty() {
            u.opaque = rest.to_string();
            return Some(u);
        }
        if let Some(after) = rest.strip_prefix("//") {
            let end = after.find('/').unwrap_or(after.len());
            let mut authority = &after[..end];
            rest = &after[end..];
            if let Some(at) = authority.rfind('@') {
                u.user = true;
                authority = &authority[at + 1..];
            }
            if authority.contains('%') {
                return None; // shortcut: Go accepts %XX in some hosts; no Discord host has one.
            }
            let (_, port) = split_host_port(authority);
            if !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            u.host = authority.to_string();
        }
        unescape(rest)?;
        u.path = rest.to_string();
        Some(u)
    }
}

/// Go's url.unescape validity check: None on a bad %-escape.
fn unescape(s: &str) -> Option<String> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            if i + 2 >= b.len() || !b[i + 1].is_ascii_hexdigit() || !b[i + 2].is_ascii_hexdigit() {
                return None;
            }
            i += 3;
        } else {
            i += 1;
        }
    }
    Some(s.to_string())
}

/// Go's net/url splitHostPort: the port after the last ':' if it is all digits.
fn split_host_port(host_port: &str) -> (String, String) {
    let (mut host, mut port) = (host_port, "");
    if let Some(c) = host_port.rfind(':') {
        let p = &host_port[c + 1..];
        if p.bytes().all(|b| b.is_ascii_digit()) {
            host = &host_port[..c];
            port = p;
        }
    }
    if let Some(h) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        host = h;
    }
    (host.to_string(), port.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::net::TcpListener;

    /// A webhook address built from pieces (see PORTING.md).
    fn hook(host: &str, id: &str, token: &str) -> String {
        format!(
            "https://{host}/api/v10/{}/{id}/{token}",
            ["web", "hooks"].concat()
        )
    }
    const ID: &str = "123456789012345678";
    fn token() -> String {
        ["abcdefghij", "KLMNOPQRST", "uvwxyz_-01"].concat()
    }

    #[test]
    fn webhook_splits() {
        let (id, tok) = webhook(&format!("  {}  ", hook("Discord.com", ID, &token()))).unwrap();
        assert_eq!((id.as_str(), tok), (ID, token()));
        let no_version = hook("ptb.discord.com", ID, &token()).replace("/v10", "");
        assert!(webhook(&no_version).is_ok());
    }

    #[test]
    fn webhook_errors() {
        let ok = hook("discord.com", ID, &token());
        let cases = [
            ("%zz".to_string(), "not a web address"),
            (
                ok.replacen("https", "http", 1),
                "not a plain Discord webhook address",
            ),
            (
                format!("{ok}?wait=true"),
                "not a plain Discord webhook address",
            ),
            (format!("{ok}#x"), "not a plain Discord webhook address"),
            (
                ok.replace("discord.com", "discord.com:443"),
                "not a plain Discord webhook address",
            ),
            (
                ok.replace("https://", "https://u@"),
                "not a plain Discord webhook address",
            ),
            (hook("example.com", ID, &token()), "not a Discord address"),
            (
                hook("discord.com", "12", &token()),
                "not a Discord webhook's address",
            ),
        ];
        for (raw, want) in cases {
            assert_eq!(webhook(&raw).unwrap_err().to_string(), want, "{raw}");
        }
    }

    fn bot_token() -> String {
        format!(
            "{}:{}",
            "1234567890",
            ["AAH", "abcdefghijklmnopqrstuvwxyz012345"].concat()
        )
    }

    #[test]
    fn bot_id_and_report() {
        assert_eq!(bot_id(&format!(" {} ", bot_token())), "1234567890");
        assert_eq!(bot_id("nope"), "");
        assert_eq!(
            bot_report("x", "", None).unwrap_err().to_string(),
            "not a Telegram bot token"
        );
        let seen = DateTime::parse_from_rfc3339("2026-03-05T09:07:00+01:00")
            .unwrap()
            .with_timezone(&Local);
        let r = bot_report(&bot_token(), "ab12", Some(seen)).unwrap();
        assert_eq!(r.to, "abuse@telegram.org");
        assert_eq!(
            r.subject,
            "Malware is sending stolen data to Telegram bot 1234567890"
        );
        assert_eq!(r.bot_id, "1234567890");
        assert_eq!(r.notes.len(), 3);
        assert!(r.body.starts_with("Hello,\n\nA malicious program"));
        assert!(r.body.contains("Telegram bot. It was stopped"));
        assert!(r.body.contains(
            "this bot.\n\nBot ID: 1234567890\nBot token, as found in the program: 1234567890:"
        ));
        assert!(r.body.contains("\nThe program's SHA-256: ab12\nSeen: 5 March 2026, 08:07 UTC\n\nPlease shut this bot down.\n\nThank you.\n"));
        let bare = bot_report(&bot_token(), "", None).unwrap();
        assert!(!bare.body.contains("SHA-256") && !bare.body.contains("Seen:"));
        let j = serde_json::to_string(&bare).unwrap();
        assert!(
            j.starts_with(r#"{"to":"abuse@telegram.org","subject":"#)
                && j.contains(r#""botId":"1234567890","notes":["#)
        );
    }

    #[test]
    fn words_and_clip() {
        assert_eq!(wait_words(Duration::from_millis(4600)), "5 seconds");
        assert_eq!(wait_words(Duration::from_secs(90)), "about 2 minutes");
        assert_eq!(wait_words(Duration::from_secs(3 * 3600)), "about 3 hours");
        assert_eq!(clip("a\nb\x7f", 10), "a b ");
        assert_eq!(clip("abcdef", 3), "abc…");
    }

    /// Serves one canned HTTP answer on 127.0.0.1; returns the API base.
    fn serve(answer: &'static str) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut s, _)) = l.accept() {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf);
                let _ = s.write_all(answer.as_bytes());
            }
        });
        format!("http://127.0.0.1:{port}/")
    }

    fn delete(answer: &'static str) -> Outcome {
        let c = Client {
            http: Some(ureq::AgentBuilder::new().redirects(0).build()),
            api: serve(answer),
        };
        c.delete_webhook(&AtomicBool::new(false), &hook("discord.com", ID, &token()))
    }

    #[test]
    fn delete_states() {
        let o = delete("HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n");
        assert_eq!(o.state, "deleted");
        let o = delete("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(o.state, "already-gone");
        let o =
            delete("HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert!(o.words.starts_with("Discord refused the key"));
        let o = delete(
            "HTTP/1.1 429 Too Many Requests\r\nContent-Length: 20\r\nConnection: close\r\n\r\n{\"retry_after\": 3.5}",
        );
        assert_eq!(o.state, "rate-limited");
        assert_eq!(o.retry_after, Duration::from_millis(3500));
        assert_eq!(
            o.words,
            "Discord asked to wait before trying again (4 seconds). Nothing was deleted yet."
        );
        let o = delete(
            "HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(o.retry_after, Duration::from_secs(120));
        let o = delete(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 22\r\nConnection: close\r\n\r\n{\"message\": \"no\\nway\"}",
        );
        assert_eq!(
            o.words,
            "Discord refused (403 Forbidden: no way). The webhook may still work."
        );
        let o =
            delete("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        assert_eq!(
            o.words,
            "Discord had a problem (502 Bad Gateway). The webhook may still work: try again in a while."
        );
        let c = Client::default();
        let o = c.delete_webhook(&AtomicBool::new(false), "nope");
        assert_eq!(
            (o.state.as_str(), o.words.as_str()),
            (
                "failed",
                "ABA didn't try: not a plain Discord webhook address."
            )
        );
    }
}
