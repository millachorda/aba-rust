//! Phone alerts as Settings shows them, secrets masked (Go: appapi's
//! phoneView, and config.PhoneConfig.Describe/SendProblem of 0.12.3, which
//! mask the ntfy topic differently from the public source).

use super::Source;
use super::types::{Phone, PhoneDiscord, PhoneEmail, PhoneNtfy, PhonePushover};
use crate::config::PhoneConfig;

const MASK: &str = "********";
const NTFY_DEFAULT: &str = "https://ntfy.sh";

/// The ntfy topic is the only secret of ntfy: all of it but the last two bytes is hidden.
fn mask_topic(t: &str) -> String {
    if t.len() < 10 || !t.is_char_boundary(t.len() - 2) {
        return MASK.into();
    }
    format!("{MASK}{}", &t[t.len() - 2..])
}

fn ntfy_server(p: &PhoneConfig) -> String {
    let s = if p.ntfy.server.is_empty() {
        NTFY_DEFAULT
    } else {
        &p.ntfy.server
    };
    s.strip_suffix('/').unwrap_or(s).to_string()
}

/// Go (0.12.3): config.PhoneConfig.Describe.
pub fn describe(p: &PhoneConfig) -> String {
    match p.kind.as_str() {
        "ntfy" => format!("ntfy ({}/{})", ntfy_server(p), mask_topic(&p.ntfy.topic)),
        "email" => format!("Email to {}", p.email.to),
        "discord" => "Discord webhook".into(),
        "pushover" => "Pushover".into(),
        _ => "off".into(),
    }
}

/// The host of a URL: after `scheme://` and any `user@`, before the port or path.
fn url_host(u: &str) -> Option<String> {
    let rest = u.split_once("://")?.1;
    let auth = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = auth.rsplit_once('@').map_or(auth, |(_, h)| h);
    let host = if let Some(v6) = host.strip_prefix('[') {
        v6.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    Some(host.to_string())
}

/// Go: config.onOwnNetwork (guessed): localhost, a private address, or a .local name.
fn own_network(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") || host.to_lowercase().ends_with(".local") {
        return true;
    }
    match host.parse::<std::net::IpAddr>() {
        Ok(std::net::IpAddr::V4(a)) => a.is_private() || a.is_loopback() || a.is_link_local(),
        Ok(std::net::IpAddr::V6(a)) => a.is_loopback() || (a.segments()[0] & 0xfe00) == 0xfc00,
        Err(_) => false,
    }
}

/// Go: config.CheckNtfyServer over config.webAddress.
// guess: webAddress's host-name regex and onOwnNetwork weren't decoded; the
// messages are the binary's, the checks around them approximate it.
fn check_ntfy_server(srv: &str) -> Result<(), String> {
    const WHAT: &str = "the ntfy server";
    if srv.len() > 512 || srv.chars().any(|c| (c as u32) < 0x20 || c == '\u{7f}') {
        return Err(format!("{WHAT} has a character that can't be in it"));
    }
    let Some((scheme, _)) = srv.split_once("://") else {
        return Err(format!("{WHAT} isn't a web address (https://…)"));
    };
    if srv.contains('#') || srv.contains('?') {
        return Err(format!("{WHAT} isn't a web address (https://…)"));
    }
    let host = url_host(srv).unwrap_or_default();
    match scheme {
        "https" => {}
        "http" if own_network(&host) => {}
        "http" => {
            return Err(format!(
                "{WHAT} has to start with https:// (http:// only works for a server on your own network: localhost, an address like 192.168.x.x or 10.x.x.x, or a name like nas.local)"
            ));
        }
        _ => return Err(format!("{WHAT} has to start with https://")),
    }
    if host.is_empty() || host.contains(|c: char| c.is_whitespace()) {
        return Err(format!("{WHAT} has a bad host name"));
    }
    let path = srv.split_once("://").map_or("", |x| x.1);
    let path = path.find('/').map_or("", |i| &path[i..]);
    if !path.is_empty() && path != "/" {
        return Err(
            "the ntfy server is just its address (https://ntfy.sh), without a topic".into(),
        );
    }
    Ok(())
}

/// Go (0.12.3): config.PhoneConfig.SendProblem: only an ntfy server set by
/// hand is checked.
pub fn send_problem(p: &PhoneConfig) -> String {
    if p.kind == "ntfy" && !p.ntfy.server.is_empty() {
        let s = &p.ntfy.server;
        if let Err(e) = check_ntfy_server(s.strip_suffix('/').unwrap_or(s)) {
            return format!("alerts aren't sent: {e}");
        }
    }
    String::new()
}

impl Source {
    /// How alerts reach the phone (Go: Source.PhoneVia, set by appapi.Load
    /// from the secrets' kind).
    pub fn phone_via(&self) -> String {
        self.secrets
            .as_ref()
            .map(|s| s.phone.kind.clone())
            .unwrap_or_default()
    }

    /// Go: appapi.(*Source).phoneView: never a password, token or whole topic.
    pub fn phone_view(&self) -> Phone {
        let tier = self.cfg.phone_min_tier.as_str();
        let via = self.phone_via();
        let mut p = Phone {
            on: !via.is_empty(),
            via,
            min_tier: if tier.is_empty() {
                "warn".into()
            } else {
                tier.into()
            },
            weekly: self.cfg.weekly_summary,
            ..Default::default()
        };
        let Some(pc) = self
            .secrets
            .as_ref()
            .map(|s| &s.phone)
            .filter(|pc| !pc.kind.is_empty())
        else {
            return p;
        };
        p.on = true;
        p.via = pc.kind.clone();
        p.describe = describe(pc);
        p.problem = send_problem(pc);
        match pc.kind.as_str() {
            "ntfy" => {
                p.ntfy = Some(PhoneNtfy {
                    server: ntfy_server(pc),
                    topic: mask_topic(&pc.ntfy.topic),
                    has_token: !pc.ntfy.token.is_empty(),
                });
            }
            "email" => {
                let e = &pc.email;
                p.email = Some(PhoneEmail {
                    host: e.host.clone(),
                    port: e.port,
                    implicit_tls: e.implicit_tls,
                    username: e.username.clone(),
                    has_password: !e.password.is_empty(),
                    from: e.from.clone(),
                    to: e.to.clone(),
                });
            }
            "discord" => {
                p.discord = Some(PhoneDiscord {
                    host: url_host(&pc.discord.webhook_url).unwrap_or_default(),
                });
            }
            "pushover" => {
                p.pushover = Some(PhonePushover {
                    set: !pc.pushover.app_token.is_empty() && !pc.pushover.user_key.is_empty(),
                });
            }
            _ => {}
        }
        p
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config;

    fn src(phone: PhoneConfig) -> Source {
        Source {
            version: String::new(),
            now: chrono::Local::now(),
            cfg: config::default(),
            state: config::State::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: Some(config::Secrets {
                phone,
                ..Default::default()
            }),
            app_dir: Default::default(),
        }
    }

    #[test]
    fn ntfy_is_masked() {
        let mut pc = PhoneConfig {
            kind: "ntfy".into(),
            ..Default::default()
        };
        pc.ntfy.topic = "aba-secret-topic-xy".into();
        pc.ntfy.token = "tk".into();
        let p = src(pc).phone_view();
        let n = p.ntfy.unwrap();
        assert_eq!(n.topic, "********xy");
        assert_eq!(n.server, NTFY_DEFAULT);
        assert!(n.has_token);
        assert_eq!(p.describe, "ntfy (https://ntfy.sh/********xy)");
        assert!(p.on && p.problem.is_empty());
        assert_eq!(mask_topic("short"), MASK);
    }

    #[test]
    fn discord_host_only_and_email_password_hidden() {
        let mut pc = PhoneConfig {
            kind: "discord".into(),
            ..Default::default()
        };
        pc.discord.webhook_url = format!("https://{}.com:443/api/webhooks/1/abc", "discord");
        assert_eq!(src(pc).phone_view().discord.unwrap().host, "discord.com");
        let mut pc = PhoneConfig {
            kind: "email".into(),
            ..Default::default()
        };
        pc.email.password = "pw".into();
        let j = serde_json::to_string(&src(pc).phone_view()).unwrap();
        assert!(j.contains("\"hasPassword\":true") && !j.contains("pw\""));
    }

    #[test]
    fn ntfy_server_problems() {
        let mut pc = PhoneConfig {
            kind: "ntfy".into(),
            ..Default::default()
        };
        pc.ntfy.server = "http://example.com".into();
        assert!(send_problem(&pc).starts_with(
            "alerts aren't sent: the ntfy server has to start with https:// (http://"
        ));
        pc.ntfy.server = "http://192.168.1.5:8080/".into();
        assert_eq!(send_problem(&pc), "");
        pc.ntfy.server = "https://ntfy.example/topic".into();
        assert!(send_problem(&pc).ends_with("without a topic"));
    }
}
