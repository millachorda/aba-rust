//! Creates Thinkst Canarytokens (canarytokens.org, free): fake credentials and
//! URLs that email you when someone uses them, even after the data has left
//! your PC.

use std::collections::BTreeMap;
use std::io::Read;
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use serde::Deserialize;

use crate::config::CanaryToken;
use crate::gojson::null_default;

/// The public canarytokens.org API base (it lives under an opaque path).
pub const ENDPOINT: &str = "https://canarytokens.org/d3aece8093b71007b5ccfedad91ebb11";

#[derive(Deserialize, Default)]
#[serde(default)]
struct Response {
    #[serde(deserialize_with = "null_default")]
    token: String,
    #[serde(deserialize_with = "null_default")]
    auth_token: String,
    #[serde(deserialize_with = "null_default")]
    token_url: String,
    #[serde(deserialize_with = "null_default")]
    aws_access_key_id: String,
    #[serde(deserialize_with = "null_default")]
    aws_secret_access_key: String,
    #[serde(deserialize_with = "null_default")]
    region: String,
    error: serde_json::Value,
    #[serde(deserialize_with = "null_default")]
    error_message: String,
}

/// Makes a token of kind "aws_keys" or "web". The memo is shown in the alert
/// email; it must not contain anything identifying.
///
/// Go takes a `context.Context`; here the call blocks, with the same 30 s
/// timeout as the Go HTTP client.
pub fn create(kind: &str, email: &str, memo: &str, bait_id: &str) -> Result<CanaryToken> {
    create_at(ENDPOINT, kind, email, memo, bait_id)
}

/// `create` against another API base (Go's tests overwrite `Endpoint`).
fn create_at(
    endpoint: &str,
    kind: &str,
    email: &str,
    memo: &str,
    bait_id: &str,
) -> Result<CanaryToken> {
    let body = crate::gojson::marshal(&BTreeMap::from([
        ("token_type", kind),
        ("email", email),
        ("memo", memo),
    ]))?;
    let url = format!(
        "{}/generate",
        endpoint.strip_suffix('/').unwrap_or(endpoint)
    );
    let agent = ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(30))
        .build();
    let resp = match agent
        .post(&url)
        .set("Content-Type", "application/json")
        .set("User-Agent", "a-better-antivirus")
        .send_string(&body)
    {
        Ok(r) => r,
        // Go reads the body whatever the status.
        Err(ureq::Error::Status(_, r)) => r,
        Err(e) => return Err(e.into()),
    };
    let status = resp.status();
    let mut raw = Vec::new();
    resp.into_reader().take(1 << 20).read_to_end(&mut raw).ok();
    let r: Response = match serde_json::from_slice(&raw) {
        Ok(r) => r,
        Err(_) => bail!(
            "canarytokens.org: HTTP {status}: {}",
            String::from_utf8_lossy(&raw).trim()
        ),
    };
    let err = sprint(&r.error);
    if !r.error_message.is_empty() || (!err.is_empty() && err != "<nil>") {
        let msg = if r.error_message.is_empty() {
            err
        } else {
            r.error_message
        };
        bail!("canarytokens.org: {msg}");
    }
    if r.token.is_empty() {
        bail!("canarytokens.org: unexpected response (HTTP {status})");
    }
    let mut t = CanaryToken {
        kind: kind.to_string(),
        manage_url: format!(
            "https://canarytokens.org/nest/manage/{}/{}",
            r.auth_token, r.token
        ),
        token: r.token,
        auth_token: r.auth_token,
        bait_id: bait_id.to_string(),
        data: BTreeMap::new(),
    };
    match kind {
        "aws_keys" => {
            if r.aws_access_key_id.is_empty() {
                return Err(anyhow!("canarytokens.org returned no AWS key"));
            }
            t.data.insert("id".into(), r.aws_access_key_id);
            t.data.insert("secret".into(), r.aws_secret_access_key);
            t.data.insert("region".into(), r.region);
        }
        "web" => {
            t.data.insert("url".into(), r.token_url);
        }
        _ => {}
    }
    Ok(t)
}

/// Go's `fmt.Sprint` of a JSON value decoded into `any`.
fn sprint(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Null => "<nil>".into(),
        serde_json::Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader, Write};
    use std::net::TcpListener;

    /// One-request local HTTP server (Go's `httptest`). `handler` gets the
    /// path and body and returns (status, body). Loopback only.
    fn serve_once(handler: fn(&str, &str) -> (u16, String)) -> String {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        std::thread::spawn(move || {
            let (s, _) = l.accept().unwrap();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            let mut len = 0;
            loop {
                let mut h = String::new();
                r.read_line(&mut h).unwrap();
                if h.trim().is_empty() {
                    break;
                }
                if let Some((k, v)) = h.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    len = v.trim().parse().unwrap();
                }
            }
            let mut body = vec![0; len];
            r.read_exact(&mut body).unwrap();
            let (code, out) = handler(&path, &String::from_utf8(body).unwrap());
            let mut s = s;
            write!(
                s,
                "HTTP/1.1 {code} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{out}",
                out.len()
            )
            .unwrap();
        });
        format!("http://{addr}")
    }

    #[test]
    fn create_aws() {
        let url = serve_once(|path, body| {
            let req: BTreeMap<String, String> = serde_json::from_str(body).unwrap();
            if path != "/generate"
                || req["token_type"] != "aws_keys"
                || req["email"] != "me@example.com"
            {
                return (400, "bad".into());
            }
            (
                200,
                r#"{"token":"tok","auth_token":"auth","aws_access_key_id":"AKIA123","aws_secret_access_key":"sec","region":"us-east-2"}"#.into(),
            )
        });
        let tk = create_at(&url, "aws_keys", "me@example.com", "memo", "aws").unwrap();
        assert!(
            tk.data["id"] == "AKIA123"
                && tk.data["region"] == "us-east-2"
                && tk.manage_url == "https://canarytokens.org/nest/manage/auth/tok",
            "{tk:?}"
        );
    }

    #[test]
    fn create_error() {
        let url = serve_once(|_, _| {
            (
                200,
                r#"{"error":5,"error_message":"Invalid email supplied"}"#.into(),
            )
        });
        assert!(create_at(&url, "web", "nope", "memo", "x").is_err());
    }

    /// Go reads `null` into a string field as "".
    #[test]
    fn create_nulls() {
        let url = serve_once(|_, _| {
            (
                200,
                r#"{"token":"tok","auth_token":"auth","token_url":null,"hostname":null,"error":null,"error_message":null}"#.into(),
            )
        });
        let tk = create_at(&url, "web", "me@example.com", "memo", "x").unwrap();
        assert_eq!(tk.data["url"], "");
    }
}
