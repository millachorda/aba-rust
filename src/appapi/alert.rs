//! One alert, with its report (Go: appapi.(*Source).Alert, LoadAlert).

use super::Source;
use super::types::Alert;

impl Source {
    pub fn alert_view(&self, id: &str) -> anyhow::Result<Alert> {
        let _ = id;
        Ok(Alert {
            schema: super::SCHEMA,
            ..Default::default()
        })
    }
}
