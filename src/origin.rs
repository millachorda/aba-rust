//! Where a program came from, as the browser or the system wrote it down when
//! the file was downloaded (Go: `internal/origin`). On Windows: the Mark of
//! the Web, a Zone.Identifier stream on the file.
//!
//! It's a lead for the person reading the alert ("so that's the 'free
//! Photoshop' I got yesterday"), not evidence: the program could have written
//! the mark itself. Nothing here decides how severe an alert is.
//!
//! Not ported: `bplist.go`, only used by the macOS backend.

use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::Read;

/// Where a file was downloaded from.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Origin {
    /// The file that carries the mark.
    #[serde(rename = "file")]
    pub file: String,
    /// The download address.
    #[serde(rename = "url", default, skip_serializing_if = "String::is_empty")]
    pub url: String,
    /// The page it was downloaded from (or the archive it was unpacked from).
    #[serde(rename = "referrer", default, skip_serializing_if = "String::is_empty")]
    pub referrer: String,
    /// The app that downloaded it, when the system says (macOS).
    #[serde(rename = "via", default, skip_serializing_if = "String::is_empty")]
    pub via: String,
}

impl Origin {
    /// The one-line form: the address, or the next best thing.
    pub fn where_(&self) -> String {
        if !self.url.is_empty() {
            self.url.clone()
        } else if !self.referrer.is_empty() {
            self.referrer.clone()
        } else if !self.via.is_empty() {
            format!("the internet, by {}", self.via)
        } else {
            "the internet".to_string()
        }
    }

    /// The labelled one-line form for an alert about the program image,
    /// naming the marked file when it's another one (its script, its parent).
    pub fn line(&self, image: &str) -> String {
        let mut s = format!("Downloaded from: {}", self.where_());
        if self.file.to_lowercase() != image.to_lowercase() {
            s += &format!(" ({})", base(&self.file));
        }
        s
    }
}

/// Go's `(*Origin).Where` on a possibly nil origin.
pub fn where_of(o: Option<&Origin>) -> String {
    o.map(Origin::where_).unwrap_or_default()
}

/// Go's `(*Origin).Line` on a possibly nil origin.
pub fn line_of(o: Option<&Origin>, image: &str) -> String {
    o.map(|o| o.line(image)).unwrap_or_default()
}

fn base(p: &str) -> &str {
    p.rsplit(['\\', '/']).next().unwrap_or(p)
}

/// The origin of the first of files that has one.
pub fn find(files: &[&str]) -> Option<Origin> {
    let mut seen = HashSet::new();
    for f in files {
        if f.is_empty() || !seen.insert(f.to_lowercase()) {
            continue;
        }
        if let Some(o) = of(f) {
            return Some(o);
        }
    }
    None
}

/// The longest address kept: enough for any real download link, not for a
/// page of text a program wrote into its own mark.
const MAX_LEN: usize = 400;

/// Makes an attribute value safe to show: printable, one line, bounded.
fn clean(s: &str) -> String {
    let mut s: String = s
        .trim()
        .chars()
        .filter(|&r| !r.is_control() && r != char::REPLACEMENT_CHARACTER)
        .collect();
    if s.len() > MAX_LEN {
        let mut n = MAX_LEN;
        while n > 0 && !s.is_char_boundary(n) {
            n -= 1;
        }
        s.truncate(n);
        s.push('…');
    }
    s
}

/// Unknown marks are about:internet (Windows' placeholder) or empty.
fn useful(s: &str) -> bool {
    !s.is_empty()
        && !s.eq_ignore_ascii_case("about:internet")
        && !s.eq_ignore_ascii_case("about:blank")
}

/// Reads path's Mark of the Web: the Zone.Identifier stream browsers, mail
/// and chat apps attach to what they download, which Explorer copies onto
/// files unpacked from a marked archive. Only the internet zones count (3
/// Internet, 4 Restricted): files from this PC or the local network are not
/// "downloaded".
pub fn of(path: &str) -> Option<Origin> {
    let f = std::fs::File::open(format!("{path}:Zone.Identifier")).ok()?;
    let mut b = Vec::new();
    let _ = f.take(8 << 10).read_to_end(&mut b);
    parse_zone(path, &String::from_utf8_lossy(&b))
}

fn parse_zone(path: &str, s: &str) -> Option<Origin> {
    let mut zone: i64 = -1;
    let mut o = Origin {
        file: path.to_string(),
        ..Default::default()
    };
    let s = s.strip_prefix('\u{feff}').unwrap_or(s);
    for line in s.split('\n') {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        match k.trim().to_lowercase().as_str() {
            // Go's Atoi gives 0 on a bad number.
            "zoneid" => zone = v.trim().parse().unwrap_or(0),
            "hosturl" => {
                let v = clean(v);
                if useful(&v) {
                    o.url = v;
                }
            }
            "referrerurl" => {
                let v = clean(v);
                if useful(&v) {
                    o.referrer = v;
                }
            }
            _ => {}
        }
    }
    (zone >= 3).then_some(o)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clean_strips_and_bounds() {
        assert_eq!(
            clean(" https://x.example/a\r\nInjected: yes\x00 "),
            "https://x.example/aInjected: yes"
        );
        assert!(clean(&"x".repeat(1000)).len() <= MAX_LEN + 4);
    }

    #[test]
    fn where_() {
        assert_eq!(where_of(None), "");
        let cases = [
            (
                Origin {
                    url: "https://u".into(),
                    referrer: "https://r".into(),
                    ..Default::default()
                },
                "https://u",
            ),
            (
                Origin {
                    referrer: r"C:\Users\b\Downloads\x.zip".into(),
                    ..Default::default()
                },
                r"C:\Users\b\Downloads\x.zip",
            ),
            (
                Origin {
                    via: "Safari".into(),
                    ..Default::default()
                },
                "the internet, by Safari",
            ),
            (Origin::default(), "the internet"),
        ];
        for (o, want) in cases {
            assert_eq!(o.where_(), want, "{o:?}");
        }
    }

    #[test]
    fn parse_zone_cases() {
        let cases: &[(&str, &str, &str, bool)] = &[
            (
                "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=https://free-tools.example/get\r\nHostUrl=https://cdn.example/setup.exe\r\n",
                "https://cdn.example/setup.exe",
                "https://free-tools.example/get",
                true,
            ),
            // Unpacked from a downloaded zip by Explorer: the archive is the referrer.
            (
                "[ZoneTransfer]\r\nZoneId=3\r\nReferrerUrl=C:\\Users\\b\\Downloads\\crack.zip\r\n",
                "",
                r"C:\Users\b\Downloads\crack.zip",
                true,
            ),
            (
                "\u{feff}[ZoneTransfer]\nZoneId=3\nHostUrl=about:internet\n",
                "",
                "",
                true,
            ),
            ("[ZoneTransfer]\r\nZoneId=4\r\n", "", "", true),
            (
                "[ZoneTransfer]\r\nZoneId=2\r\nHostUrl=https://intranet/x.exe\r\n",
                "",
                "",
                false,
            ),
            ("[ZoneTransfer]\r\nZoneId=0\r\n", "", "", false),
            ("garbage", "", "", false),
        ];
        for &(input, url, referrer, marked) in cases {
            let o = parse_zone(r"C:\x.exe", input);
            assert_eq!(o.is_some(), marked, "{input:?}");
            if let Some(o) = o {
                assert_eq!(
                    (o.url.as_str(), o.referrer.as_str(), o.file.as_str()),
                    (url, referrer, r"C:\x.exe"),
                    "{input:?}"
                );
            }
        }
    }

    #[test]
    fn of_reads_the_stream() {
        let dir = std::env::temp_dir().join(format!("aba-origin-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let exe = dir.join("setup.exe");
        let exe = exe.to_str().unwrap();
        std::fs::write(exe, b"MZ").unwrap();
        assert!(of(exe).is_none(), "unmarked file has an origin");
        if std::fs::write(
            format!("{exe}:Zone.Identifier"),
            b"[ZoneTransfer]\r\nZoneId=3\r\nHostUrl=https://cdn.example/setup.exe\r\n",
        )
        .is_err()
        {
            return; // no alternate data streams here
        }
        let missing = dir.join("missing.exe");
        let o = find(&["", missing.to_str().unwrap(), exe]).expect("origin");
        assert_eq!(o.url, "https://cdn.example/setup.exe");
        assert_eq!(o.file, exe);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
