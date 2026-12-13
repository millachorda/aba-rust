//! Calls into closed packages being ported elsewhere (whatsnew, tour,
//! catalog): one place to wire them in.

use aba::appapi::{Source, types};

pub fn catalog(src: &Source) -> types::Catalog {
    let _ = src;
    types::Catalog {
        schema: aba::appapi::SCHEMA,
        ..Default::default()
    }
}

pub fn tour_left() -> Vec<String> {
    Vec::new()
}

pub fn tour_write(left: &[String]) -> bool {
    let _ = left;
    true
}

pub fn whatsnew_card(src: &Source) -> Vec<types::WnItem> {
    let _ = src;
    Vec::new()
}

pub fn whatsnew_mark_seen(ids: &[String]) -> bool {
    let _ = ids;
    true
}

pub fn whatsnew_seen_all() {}
