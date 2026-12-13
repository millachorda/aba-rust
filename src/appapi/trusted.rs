//! The `Trusted` view (Go: appapi.(*Source).Trusted).

use super::Source;
use super::types::Trusted;

impl Source {
    pub fn trusted_view(&self) -> Trusted {
        Trusted {
            schema: super::SCHEMA,
            ..Default::default()
        }
    }
}
