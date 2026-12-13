//! The `Snapshot` view (Go: appapi.(*Source).Snapshot).

use super::Source;
use super::types::Snapshot;

impl Source {
    pub fn snapshot_view(&self) -> Snapshot {
        Snapshot {
            schema: super::SCHEMA,
            ..Default::default()
        }
    }
}
