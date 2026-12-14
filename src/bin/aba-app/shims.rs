//! The closed packages the window calls for its first screens: the welcome
//! tour and the "what's new" cards.

use aba::appapi::{Source, types};

pub fn catalog(src: &Source) -> types::Catalog {
    src.catalog_view()
}

pub fn tour_left() -> Vec<String> {
    aba::tour::left()
}

pub fn tour_write(left: &[String]) -> bool {
    aba::tour::write(left).is_ok()
}

pub fn whatsnew_card(src: &Source) -> Vec<types::WnItem> {
    aba::whatsnew::card(src, !crate::files::welcomed())
}

pub fn whatsnew_mark_seen(ids: &[String]) -> bool {
    aba::whatsnew::mark_seen(ids).is_ok()
}

pub fn whatsnew_seen_all() {
    let _ = aba::whatsnew::seen_all();
}
