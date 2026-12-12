//! Stratum is how miners talk to pools: one JSON-RPC message per line, over a
//! plain or TLS connection. A miner's first message logs in, and names the
//! wallet it mines for. There are three dialects:
//!
//!   - Monero's (XMRig and its copies): `{"method":"login","params":{"login":
//!     "<wallet>","pass":"x","agent":"XMRig/6.24.0 ...","algo":["rx/0"]}}`
//!   - Bitcoin's "stratum v1", used for most other coins: "mining.subscribe"
//!     (with the miner's name), then "mining.authorize" `["<wallet.worker>","x"]`
//!   - Ethereum's proxy dialect: "eth_submitLogin" `["<wallet>","x"]`
//!
//! Any of them is a program trying to mine. Nothing else that reaches a
//! pool's name speaks it (a browser opening the pool's website speaks HTTP).

use serde::Deserialize;
use serde_json::value::RawValue;

/// The longest message the fake pool reads. A login is a few hundred bytes;
/// anything this long is not a miner.
pub const MAX_LINE: usize = 16 << 10;

/// What a miner sent to log in.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Login {
    /// "login", "mining.subscribe", "mining.authorize", "eth_submitLogin", ...
    pub method: String,
    /// The wallet (or account) it mines for; "" if it didn't say yet.
    pub wallet: String,
    /// The "password": usually x, or a worker or campaign name.
    pub pass: String,
    /// The miner's name and version, as it gives them.
    pub agent: String,
    /// Algorithms it offered.
    pub algo: Vec<String>,
    /// The rig ID it gave.
    pub rig: String,
}

/// Reports whether `method` is one only a miner sends.
pub fn is_stratum(method: &str) -> bool {
    matches!(
        method,
        "login" | "eth_submitLogin" | "eth_login" | "submitLogin"
    ) || method.starts_with("mining.")
}

// Every field is optional: Go's decoder takes `null` for a string (as "") and
// a missing field alike.
#[derive(Deserialize)]
struct Rpc {
    #[serde(default)]
    id: Option<Box<RawValue>>,
    #[serde(default)]
    method: Option<String>,
    #[serde(default)]
    params: Option<Box<RawValue>>,
    #[serde(default)]
    worker: Option<String>,
}

#[derive(Deserialize)]
struct LoginParams {
    #[serde(default)]
    login: Option<String>,
    #[serde(default)]
    pass: Option<String>,
    #[serde(default)]
    agent: Option<String>,
    #[serde(default)]
    algo: Option<Vec<Option<String>>>,
    #[serde(default)]
    rigid: Option<String>,
}

#[derive(Deserialize)]
struct Hello {
    #[serde(default)]
    agent: Option<String>,
}

/// Reads one Stratum message: the login and the message's raw JSON `id`
/// ("" when it had none). `None` when `line` isn't one (not JSON, not an
/// object, no method only a miner sends).
pub fn parse_message(line: &[u8]) -> Option<(Login, String)> {
    if line.len() > MAX_LINE {
        return None;
    }
    // Go's decoder takes invalid UTF-8 (as U+FFFD); serde_json would refuse it.
    let text = String::from_utf8_lossy(line);
    let m: Rpc = serde_json::from_str(&text).ok()?;
    let method = m.method.unwrap_or_default();
    if !is_stratum(&method) {
        return None;
    }
    let params = m.params.as_deref().map(RawValue::get);
    let mut l = Login {
        method,
        ..Login::default()
    };
    match l.method.as_str() {
        "login" => {
            if let Some(p) = params.and_then(|p| serde_json::from_str::<LoginParams>(p).ok()) {
                l.wallet = p.login.unwrap_or_default();
                l.pass = p.pass.unwrap_or_default();
                l.agent = p.agent.unwrap_or_default();
                l.algo = p
                    .algo
                    .unwrap_or_default()
                    .into_iter()
                    .map(Option::unwrap_or_default)
                    .collect();
                l.rig = p.rigid.unwrap_or_default();
            }
        }
        "mining.subscribe" | "mining.hello" => {
            if let Some(a) = string_args(params).into_iter().next() {
                l.agent = a;
            }
            if let Some(a) = params
                .and_then(|p| serde_json::from_str::<Hello>(p).ok())
                .and_then(|h| h.agent)
                .filter(|a| !a.is_empty())
            {
                l.agent = a;
            }
        }
        "mining.authorize" | "eth_submitLogin" | "eth_login" | "submitLogin" => {
            let mut args = string_args(params).into_iter();
            if let Some(a) = args.next() {
                l.wallet = a;
            }
            if let Some(a) = args.next() {
                l.pass = a;
            }
            if let Some(w) = m.worker.filter(|w| !w.is_empty()) {
                l.rig = w;
            }
        }
        _ => {}
    }
    l.wallet = clean(&l.wallet, 200);
    l.pass = clean(&l.pass, 200);
    l.agent = clean(&l.agent, 300);
    l.rig = clean(&l.rig, 100);
    l.algo.truncate(16);
    for a in &mut l.algo {
        *a = clean(a, 40);
    }
    let id = m.id.map(|id| id.get().to_string()).unwrap_or_default();
    Some((l, id))
}

/// A JSON array's leading strings (`null` counts as "", as in Go).
fn string_args(raw: Option<&str>) -> Vec<String> {
    let Some(arr) = raw.and_then(|r| serde_json::from_str::<Vec<serde_json::Value>>(r).ok()) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for a in arr {
        match a {
            serde_json::Value::String(s) => out.push(s),
            serde_json::Value::Null => out.push(String::new()),
            _ => break,
        }
    }
    out
}

/// Makes what a miner sent safe to show: printable, on one line, cut to `max` bytes.
pub(crate) fn clean(s: &str, max: usize) -> String {
    let mut b = String::new();
    for r in s.chars() {
        if b.len() >= max {
            b.push('…');
            break;
        }
        let c = r as u32;
        if c < 0x20
            || c == 0x7f
            || (0x80..0xa0).contains(&c)
            || c == 0x2028
            || c == 0x2029
            || (0x202a..=0x202e).contains(&c)
            || (0x2066..=0x2069).contains(&c)
        {
            continue; // control characters, and the ones that reorder text on screen
        }
        b.push(r);
    }
    b
}

impl Login {
    /// Adds what a later message said to what's known.
    pub fn merge(&mut self, m: Login) {
        if self.method.is_empty() || (!m.wallet.is_empty() && self.wallet.is_empty()) {
            self.method = m.method;
        }
        if self.wallet.is_empty() {
            self.wallet = m.wallet;
        }
        if self.pass.is_empty() {
            self.pass = m.pass;
        }
        if self.agent.is_empty() {
            self.agent = m.agent;
        }
        if self.algo.is_empty() {
            self.algo = m.algo;
        }
        if self.rig.is_empty() {
            self.rig = m.rig;
        }
    }
}

/// Answers mining.subscribe so the miner goes on to authorize, which names its wallet.
pub(crate) fn subscribe_reply(id: &str) -> Vec<u8> {
    let id = if id.is_empty() { "null" } else { id };
    let mut b = format!(r#"{{"id":{id},"result":[[["mining.notify","ab0a0a0a0a0a0a0a"]],"0a0a0a0a",4],"error":null}}"#).into_bytes();
    b.push(b'\n');
    b
}
