//! serde helpers for the window's JSON (see types.rs).
#![allow(dead_code)]

use chrono::{DateTime, Local};
use serde::{Deserialize, Deserializer, Serializer};

pub use crate::gojson::gotime;

pub fn is_false(b: &bool) -> bool {
    !*b
}
pub fn is_zero_i64(n: &i64) -> bool {
    *n == 0
}
pub fn is_zero_u32(n: &u32) -> bool {
    *n == 0
}
pub fn is_zero_f64(n: &f64) -> bool {
    *n == 0.0
}

/// A Go `*time.Time`: nil is `null`.
pub mod opt_time {
    use super::*;

    pub fn serialize<S: Serializer>(t: &Option<DateTime<Local>>, s: S) -> Result<S::Ok, S::Error> {
        match t {
            Some(t) => s.serialize_str(&crate::gojson::format_time(t)),
            None => s.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<DateTime<Local>>, D::Error> {
        match Option::<String>::deserialize(d)? {
            None => Ok(None),
            Some(s) => crate::gojson::parse_time(&s).map_err(serde::de::Error::custom),
        }
    }
}
