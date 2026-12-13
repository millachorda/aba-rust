//! The `Baits` view (Go: appapi.(*Source).Baits).

use super::Source;
use super::types::Baits;

impl Source {
    pub fn baits_view(&self) -> Baits {
        Baits {
            schema: super::SCHEMA,
            ..Default::default()
        }
    }
}
