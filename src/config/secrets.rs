use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::gojson::{self, null_default};
use super::{protect, write_file_atomic};
use crate::paths;

/// Secrets hold credentials for phone alerts and canary tokens. The file is
/// encrypted with a key the operating system keeps for this machine (DPAPI on
/// Windows) and only the system and administrators may open it, so malware
/// running as the user can't read your webhook or SMTP password. Both halves
/// are in protect.rs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Secrets {
    #[serde(rename = "phone", deserialize_with = "null_default")]
    pub phone: PhoneConfig,
    #[serde(rename = "canary", deserialize_with = "null_default")]
    pub canary: CanaryConfig,

    /// ClipboardSeed (hex) is what the clipboard bait's addresses and their
    /// keys are made from (see clipbait.Keys).
    #[serde(rename = "clipboardSeed", skip_serializing_if = "String::is_empty")]
    pub clipboard_seed: String,
}

// Go's `omitempty` never drops a struct, so the sub-configs are always written.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PhoneConfig {
    /// "" | ntfy | pushover | discord | email
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "ntfy", deserialize_with = "null_default")]
    pub ntfy: NtfyConfig,
    #[serde(rename = "pushover", deserialize_with = "null_default")]
    pub pushover: PushoverConfig,
    #[serde(rename = "discord", deserialize_with = "null_default")]
    pub discord: DiscordConfig,
    #[serde(rename = "email", deserialize_with = "null_default")]
    pub email: EmailConfig,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct NtfyConfig {
    /// Default https://ntfy.sh
    #[serde(rename = "server")]
    pub server: String,
    #[serde(rename = "topic")]
    pub topic: String,
    #[serde(rename = "token", skip_serializing_if = "String::is_empty")]
    pub token: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct PushoverConfig {
    #[serde(rename = "appToken")]
    pub app_token: String,
    #[serde(rename = "userKey")]
    pub user_key: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct DiscordConfig {
    #[serde(rename = "webhookUrl")]
    pub webhook_url: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct EmailConfig {
    #[serde(rename = "host")]
    pub host: String,
    #[serde(rename = "port")]
    pub port: i64,
    #[serde(rename = "username")]
    pub username: String,
    #[serde(rename = "password")]
    pub password: String,
    #[serde(rename = "from")]
    pub from: String,
    #[serde(rename = "to")]
    pub to: String,
    /// Port 465 style.
    #[serde(rename = "implicitTls")]
    pub implicit_tls: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryConfig {
    #[serde(rename = "email", skip_serializing_if = "String::is_empty")]
    pub email: String,
    #[serde(
        rename = "tokens",
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "null_default"
    )]
    pub tokens: Vec<CanaryToken>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CanaryToken {
    /// aws_keys | web
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "token")]
    pub token: String,
    #[serde(rename = "authToken")]
    pub auth_token: String,
    #[serde(rename = "manageUrl")]
    pub manage_url: String,
    #[serde(rename = "baitId")]
    pub bait_id: String,
    /// Kind-specific payload (access key id/secret/region, or URL).
    #[serde(rename = "data", deserialize_with = "null_default")]
    pub data: BTreeMap<String, String>,
}

impl PhoneConfig {
    pub fn enabled(&self) -> bool {
        !self.kind.is_empty()
    }

    pub fn describe(&self) -> String {
        match self.kind.as_str() {
            "ntfy" => {
                let srv = if self.ntfy.server.is_empty() {
                    "https://ntfy.sh"
                } else {
                    &self.ntfy.server
                };
                format!(
                    "ntfy ({}/{})",
                    srv.strip_suffix('/').unwrap_or(srv),
                    mask(&self.ntfy.topic)
                )
            }
            "pushover" => "Pushover".into(),
            "discord" => "Discord webhook".into(),
            "email" => format!("Email to {}", self.email.to),
            _ => "off".into(),
        }
    }
}

fn mask(s: &str) -> String {
    let b = s.as_bytes();
    if b.len() <= 4 {
        return "****".into();
    }
    // Byte-wise, like Go.
    let mut out = b[..2].to_vec();
    out.resize(b.len() - 2, b'*');
    out.extend_from_slice(&b[b.len() - 2..]);
    String::from_utf8_lossy(&out).into_owned()
}

pub fn load_secrets() -> anyhow::Result<Secrets> {
    load_secrets_from(&paths::secrets_file())
}

fn load_secrets_from(path: &str) -> anyhow::Result<Secrets> {
    let b = match std::fs::read_to_string(path) {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Secrets::default()),
        Err(e) => return Err(e.into()),
    };
    let raw = protect::base64_decode(b.trim())?;
    let plain = protect::unprotect(&raw)?;
    Ok(serde_json::from_slice(&plain)?)
}

pub fn save_secrets(s: &Secrets) -> anyhow::Result<()> {
    save_secrets_to(&paths::secrets_file(), s)?;
    // The system and administrators only, whatever the folder it's in allows.
    protect::restrict_secrets(&paths::secrets_file())
}

fn save_secrets_to(path: &str, s: &Secrets) -> anyhow::Result<()> {
    let plain = gojson::marshal(s)?;
    let enc = protect::protect(plain.as_bytes())?;
    write_file_atomic(path, protect::base64_encode(&enc)?.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn describe_masks_the_topic() {
        let mut p = PhoneConfig {
            kind: "ntfy".into(),
            ..Default::default()
        };
        p.ntfy.topic = "abcdefgh".into();
        assert_eq!(p.describe(), "ntfy (https://ntfy.sh/ab****gh)");
        p.ntfy.server = "https://x/".into();
        p.ntfy.topic = "abc".into();
        assert_eq!(p.describe(), "ntfy (https://x/****)");
        assert_eq!(PhoneConfig::default().describe(), "off");
    }

    // Not in Go: a DPAPI round trip through the file format, in a temp folder
    // (no ACL change: restrict_secrets is left out).
    #[test]
    fn secrets_round_trip() {
        let d = super::super::test_dir("secrets");
        let p = d.join("secrets.json");
        let ps = p.to_str().unwrap();
        assert_eq!(load_secrets_from(ps).unwrap(), Secrets::default());
        let mut s = Secrets::default();
        s.phone.kind = "discord".into();
        s.phone.discord.webhook_url = "https://example.invalid/hook?a=1&b=<2>".into();
        save_secrets_to(ps, &s).unwrap();
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(!text.contains("example"), "{text}");
        assert_eq!(load_secrets_from(ps).unwrap(), s);
        let _ = std::fs::remove_dir_all(&d);
    }
}
