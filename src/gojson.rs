//! JSON the way Go's `encoding/json` writes and reads it, where serde differs:
//! `time.Time` text and zero value, `null` for nil slices and maps, and the
//! escaping of `<`, `>`, `&`, U+2028 and U+2029.

use chrono::{DateTime, Local, NaiveDate, Offset, TimeZone, Timelike};
use serde::{Deserialize, Deserializer, Serializer};

/// Go's `time.Time{}` as JSON.
const ZERO: &str = "0001-01-01T00:00:00Z";

/// Formats like Go's `time.RFC3339Nano`: fraction without trailing zeros,
/// "Z" for a zero offset.
pub fn format_time<Tz: TimeZone>(t: &DateTime<Tz>) -> String
where
    Tz::Offset: std::fmt::Display,
{
    let mut s = t.format("%Y-%m-%dT%H:%M:%S").to_string();
    let nanos = t.nanosecond() % 1_000_000_000;
    if nanos > 0 {
        let frac = format!("{nanos:09}");
        s.push('.');
        s.push_str(frac.trim_end_matches('0'));
    }
    let off = t.offset().fix().local_minus_utc();
    if off == 0 {
        s.push('Z');
    } else {
        let (sign, off) = if off < 0 { ('-', -off) } else { ('+', off) };
        s.push_str(&format!("{sign}{:02}:{:02}", off / 3600, off / 60 % 60));
    }
    s
}

/// Parses RFC 3339 text; Go's zero instant is `None`.
pub fn parse_time(s: &str) -> anyhow::Result<Option<DateTime<Local>>> {
    let t = DateTime::parse_from_rfc3339(s)?;
    let zero = NaiveDate::from_ymd_opt(1, 1, 1)
        .and_then(|d| d.and_hms_opt(0, 0, 0))
        .expect("valid date");
    if t.naive_utc() == zero {
        return Ok(None);
    }
    Ok(Some(t.with_timezone(&Local)))
}

/// `#[serde(with = "gotime")]` for `Option<DateTime<Local>>` fields that are a
/// `time.Time` in Go: `None` is written as Go's zero time (Go's `omitempty`
/// never drops a `time.Time`), and `null` or the zero time read back as `None`.
pub mod gotime {
    use super::*;

    pub fn serialize<S: Serializer>(t: &Option<DateTime<Local>>, s: S) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_str(&format_time(t)),
            None => s.serialize_str(ZERO),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<DateTime<Local>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(s) => parse_time(&s).map_err(serde::de::Error::custom),
        }
    }
}

/// `serialize_with` for a Go slice without `omitempty` that is nil when empty
/// (built by `append`): Go writes `null`, not `[]`.
pub fn nil_if_empty<S: Serializer, T: serde::Serialize>(v: &[T], s: S) -> Result<S::Ok, S::Error> {
    if v.is_empty() {
        s.serialize_none()
    } else {
        s.collect_seq(v)
    }
}

/// Reads `null` (a nil slice or map in Go) as the empty value.
pub fn null_default<'de, D, T>(d: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de> + Default,
{
    Ok(Option::<T>::deserialize(d)?.unwrap_or_default())
}

/// Escapes what Go's encoder escapes and serde_json doesn't. Outside strings,
/// JSON never contains these characters, so a plain replace is exact.
pub fn go_escape(s: String) -> String {
    if !s.contains(['<', '>', '&', '\u{2028}', '\u{2029}']) {
        return s;
    }
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            c => out.push(c),
        }
    }
    out
}

/// `json.Marshal`.
pub fn marshal<T: serde::Serialize>(v: &T) -> anyhow::Result<String> {
    Ok(go_escape(serde_json::to_string(v)?))
}

/// `json.MarshalIndent(v, "", "  ")`.
pub fn marshal_indent<T: serde::Serialize>(v: &T) -> anyhow::Result<String> {
    Ok(go_escape(serde_json::to_string_pretty(v)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::FixedOffset;

    #[test]
    fn time_text_matches_go() {
        let utc = FixedOffset::east_opt(0).unwrap();
        let t = utc
            .with_ymd_and_hms(2026, 1, 2, 3, 4, 5)
            .unwrap()
            .with_nanosecond(120_000_000)
            .unwrap()
            .with_timezone(&Local);
        // Whatever the local zone, the instant survives and the fraction is trimmed.
        let s = format_time(&t);
        assert!(s.contains(".12") && !s.contains(".120"), "{s}");
        assert_eq!(parse_time(&s).unwrap(), Some(t));
        let t2 = utc.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(format_time(&t2), "2026-01-02T03:04:05Z");
        let minus = FixedOffset::west_opt(5 * 3600 + 30 * 60).unwrap();
        let t3 = minus.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        assert_eq!(format_time(&t3), "2026-01-02T03:04:05-05:30");
        assert_eq!(parse_time(ZERO).unwrap(), None);
        assert!(parse_time("0001-01-01T00:00:00+01:00").unwrap().is_some());
    }

    #[test]
    fn escapes_like_go() {
        let want = ["\"", "\\u003c", "a", "\\u003e", "\\u0026", "\\u2028", "\""].concat();
        assert_eq!(marshal(&"<a>&\u{2028}").unwrap(), want);
    }
}
