//! Indicators to share: what lets someone else recognise the same malware,
//! or take down where it sends, and nothing of yours. The file is written
//! locally; sharing it is up to you.

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use regex::Regex;
use serde::Serialize;

use super::patterns::{KIND_CONN, shareable};
use crate::alerts::{self, Alert};
use crate::{gofs, gojson, paths};

/// IOC is the shareable record of one catch.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct Ioc {
    #[serde(rename = "format")]
    pub format: String,
    #[serde(rename = "generated", with = "utc")]
    pub generated: Option<DateTime<Utc>>,
    #[serde(rename = "detected", with = "utc")]
    pub detected: Option<DateTime<Utc>>,
    /// stealer | clipper | miner
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "file", skip_serializing_if = "Option::is_none")]
    pub file: Option<IocFile>,
    #[serde(rename = "payload", skip_serializing_if = "Option::is_none")]
    pub payload: Option<IocFile>,
    #[serde(rename = "sendingTo", skip_serializing_if = "Vec::is_empty")]
    pub sending: Vec<IocAddr>,
    /// AttackerWallet is the address a clipper swapped in for yours: where
    /// it wanted your money sent. For a miner, the wallet it mines for.
    #[serde(rename = "attackerWallet", skip_serializing_if = "String::is_empty")]
    pub attacker_wallet: String,
    /// Pool is the mining pool a miner wanted (it reached ABA's fake one).
    #[serde(rename = "pool", skip_serializing_if = "String::is_empty")]
    pub pool: String,
    #[serde(rename = "note")]
    pub note: String,
}

/// IOCFile is the program, by its fingerprint.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct IocFile {
    #[serde(rename = "sha256", skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    #[serde(rename = "name")]
    pub name: String,
    /// with your home folder written as ~
    #[serde(rename = "path", skip_serializing_if = "String::is_empty")]
    pub path: String,
    #[serde(rename = "signed")]
    pub signed: bool,
    #[serde(rename = "signer", skip_serializing_if = "String::is_empty")]
    pub signer: String,
    #[serde(rename = "virustotal", skip_serializing_if = "String::is_empty")]
    pub virustotal: String,
}

/// IOCAddr is somewhere it was sending to.
#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct IocAddr {
    #[serde(rename = "kind")]
    pub kind: String,
    #[serde(rename = "value")]
    pub value: String,
    #[serde(rename = "seenIn")]
    pub r#where: String,
}

/// Go's `time.Time` set with `.UTC()`: written with "Z"; None is Go's zero time.
mod utc {
    use chrono::{DateTime, Utc};
    use serde::Serializer;

    pub fn serialize<S: Serializer>(t: &Option<DateTime<Utc>>, s: S) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_str(&crate::gojson::format_time(t)),
            None => s.serialize_str("0001-01-01T00:00:00Z"),
        }
    }
}

const IOC_NOTE: &str = "Written by A Better Antivirus for you to share if you choose. It holds the program's fingerprint and where it was sending, and nothing of yours: no file contents, no memory, no user name, no addresses that could be your own data. ABA never uploads it.";

/// MakeIOC builds the shareable record of a.
pub fn make_ioc(a: &Alert, home: &str) -> Ioc {
    let mut out = Ioc {
        format: "aba-ioc/1".into(),
        generated: Some(Utc::now()),
        detected: a.time.map(|t| t.with_timezone(&Utc)),
        kind: "stealer".into(),
        note: IOC_NOTE.into(),
        ..Default::default()
    };
    if a.kind == alerts::KIND_CLIPPER {
        out.kind = "clipper".into();
    } else if a.kind == alerts::KIND_MINER {
        out.kind = "miner".into();
        if let Some(h) = a
            .baits
            .iter()
            .find(|h| h.access == "mine" && !h.path.is_empty())
        {
            out.pool = h.path.clone();
        }
    }
    if let Some(p) = &a.process
        && !p.image.is_empty()
    {
        out.file = Some(IocFile {
            sha256: p.sha256.clone(),
            name: gofs::base(&p.image),
            path: redact_home(&p.image, home),
            signed: p.signature.valid,
            signer: p.signature.signer.clone(),
            virustotal: if p.sha256.is_empty() {
                String::new()
            } else {
                format!("https://www.virustotal.com/gui/file/{}", p.sha256)
            },
        });
    }
    if let Some(ap) = &a.autopsy {
        out.attacker_wallet = ap.attacker_wallet.clone();
        out.sending = ap
            .addresses
            .iter()
            .filter(|ad| shareable(&ad.kind, &ad.value, &ad.r#where))
            .map(|ad| IocAddr {
                kind: ad.kind.clone(),
                value: ad.value.clone(),
                r#where: ad.r#where.clone(),
            })
            .collect();
    } else if let Some(p) = &a.process {
        out.sending = p
            .connections
            .iter()
            .filter(|c| !c.remote.is_empty())
            .map(|c| IocAddr {
                kind: KIND_CONN.into(),
                value: c.remote.clone(),
                r#where: "connection".into(),
            })
            .collect();
    }
    out
}

/// redactHome writes the home folder as "~": the rest of a path says where
/// the malware put itself, the home folder says who you are.
pub(crate) fn redact_home(p: &str, home: &str) -> String {
    if !home.is_empty() && (paths::same(p, home) || paths::under(p, home)) {
        let rest = p.get(home.len()..).unwrap_or_default();
        let rel = rest.strip_prefix('\\').unwrap_or(rest);
        return format!("~\\{rel}");
    }
    // Any account's folder, under whatever name the path reached it by: the
    // home folder as given can miss it (Windows also knows C:\Users\johnsmith
    // as C:\Users\JOHNSM~1, and a program may run from another account's
    // folder), and the name in it is still a person's.
    if let Some(m) = ACCOUNT_FOLDER.find(p) {
        return format!("~{}", &p[m.end()..]);
    }
    p.to_string()
}

/// accountFolder matches the start of a path inside somebody's home folder.
static ACCOUNT_FOLDER: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:[a-z]:\\users\\[^\\]+|/users/[^/]+|/home/[^/]+)").expect("valid regex")
});

/// MarshalIOC is the file's contents.
pub fn marshal_ioc(i: &Ioc) -> anyhow::Result<Vec<u8>> {
    let mut b = gojson::marshal_indent(i)?.into_bytes();
    b.push(b'\n');
    Ok(b)
}
