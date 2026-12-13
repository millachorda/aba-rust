//! The `Settings` view (Go: appapi.(*Source).Settings).

use super::Source;
use super::types::Settings;

impl Source {
    pub fn settings_view(&self) -> Settings {
        Settings {
            schema: super::SCHEMA,
            ..Default::default()
        }
    }
}
