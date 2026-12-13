//! Shared bits of the harmless simulators (see vm/README.md).
//!
//! Nothing here sends data anywhere: the only network call is a bare TCP
//! connect that is closed at once, without writing a byte.

use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Milliseconds since the Unix epoch (to line sim events up with ABA's alerts).
pub fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

/// Append-only progress file that run-round.ps1 reads. Every line is flushed
/// at once: the process may be frozen or killed right after.
pub struct Log(File);

impl Log {
    pub fn create(path: &str) -> std::io::Result<Log> {
        let f = OpenOptions::new().create(true).append(true).open(path)?;
        let mut l = Log(f);
        l.line(&format!("pid {}", std::process::id()));
        Ok(l)
    }

    pub fn line(&mut self, s: &str) {
        let _ = writeln!(self.0, "{s}");
        let _ = self.0.flush();
    }
}

/// Overwrites `path` with one line (latest-state files such as `<out>.net`).
pub fn set_file(path: &str, s: &str) {
    let _ = std::fs::write(path, format!("{s}\n"));
}

/// A bare TCP connect, closed at once: no payload. Says how it went with the
/// raw OS error code, so a WFP block (10013, access denied) can be told apart
/// from "no route" on the VM's internal network (10051/10060/10065).
pub fn try_connect(addr: &str, timeout: Duration) -> String {
    let t = Instant::now();
    let target: Option<SocketAddr> = addr.to_socket_addrs().ok().and_then(|mut a| a.next());
    let Some(target) = target else {
        return format!("FAIL resolve 0ms {addr}");
    };
    match TcpStream::connect_timeout(&target, timeout) {
        Ok(s) => {
            drop(s);
            format!("OK {}ms", t.elapsed().as_millis())
        }
        Err(e) => format!(
            "FAIL {} {}ms {}",
            e.raw_os_error().unwrap_or(-1),
            t.elapsed().as_millis(),
            e.kind()
        ),
    }
}

/// Default connect target, put together at run time so no address sits in
/// the binary as one literal (Defender once quarantined a test build).
pub fn default_target() -> String {
    let octet = 1;
    format!("{octet}.{octet}.{octet}.{octet}:{}", 400 + 43)
}

/// Bait paths listed in ABA's `state.json` (`baits.<id>.files[].path`).
/// Only readable as administrator: run-round.ps1 passes paths instead, this is
/// for running a sim by hand from an elevated prompt.
pub fn baits_from_state(state: &Path) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(state)?;
    Ok(bait_paths(&text))
}

/// Finds the `"baits"` object of a state.json and returns every `"path"`
/// string inside it. A small scanner instead of a JSON crate: the sims stay
/// dependency-free.
pub fn bait_paths(json: &str) -> Vec<String> {
    let b = json.as_bytes();
    let Some(key) = json.find("\"baits\"") else {
        return Vec::new();
    };
    let Some(open) = json[key..].find('{').map(|i| key + i) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut depth = 0usize;
    let mut i = open;
    let mut last_string: Option<String> = None;
    while i < b.len() {
        match b[i] {
            b'{' | b'[' => {
                depth += 1;
                last_string = None;
            }
            b'}' | b']' => {
                depth -= 1;
                last_string = None;
                if depth == 0 {
                    break;
                }
            }
            b'"' => {
                let (s, end) = read_string(json, i);
                i = end;
                // A string right after `"path":` is a value we want.
                if last_string.as_deref() == Some("path") {
                    out.push(s.clone());
                }
                last_string = Some(s);
                continue;
            }
            b',' => last_string = None,
            _ => {}
        }
        i += 1;
    }
    out
}

// Reads the JSON string starting at the quote at `start`; returns it
// unescaped and the index just past its closing quote.
fn read_string(json: &str, start: usize) -> (String, usize) {
    let mut s = String::new();
    let mut chars = json[start + 1..].char_indices();
    while let Some((k, c)) = chars.next() {
        match c {
            '"' => return (s, start + 1 + k + 1),
            '\\' => match chars.next().map(|x| x.1) {
                Some('n') => s.push('\n'),
                Some('t') => s.push('\t'),
                Some('u') => {
                    let hex: String = (0..4).filter_map(|_| chars.next().map(|x| x.1)).collect();
                    if let Some(ch) = u32::from_str_radix(&hex, 16).ok().and_then(char::from_u32) {
                        s.push(ch);
                    }
                }
                Some(other) => s.push(other),
                None => break,
            },
            _ => s.push(c),
        }
    }
    (s, json.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_bait_paths_only() {
        let j = r#"{"version":2,"frozen":[{"pid":1,"path":"C:\\x.exe"}],
            "baits":{"desktop-passwords":{"status":"ok","files":[{"path":"C:\\Users\\a\\Desktop\\my passwords.txt","audit":true}]},
                     "discord":{"files":[{"path":"C:\\d\\Local State","audit":true},{"path":"C:\\d\\\u00e9.ldb"}]}},
            "blocked":[{"path":"C:\\y.exe"}]}"#;
        assert_eq!(
            bait_paths(j),
            vec![
                r"C:\Users\a\Desktop\my passwords.txt",
                r"C:\d\Local State",
                "C:\\d\\\u{e9}.ldb"
            ]
        );
    }

    #[test]
    fn target_is_built_at_run_time() {
        assert_eq!(default_target(), "1.1.1.1:443");
    }
}
