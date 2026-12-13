//! The `History` view (Go: appapi.(*Source).History).

use super::Source;
use super::types::History;

impl Source {
    pub fn history_view(&self) -> History {
        History {
            schema: super::SCHEMA,
            ..Default::default()
        }
    }
}
