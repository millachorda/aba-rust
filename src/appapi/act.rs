//! Actions (Go: appapi.Actor, Prepare, RunCLI): the window's buttons run
//! `aba.exe <command> --from-app`, which answers with a Result in JSON.

use super::types::{Progress, Result as ActResult};

pub struct Actor {
    pub aba: std::path::PathBuf,
}

impl Actor {
    pub fn act(&self, kind: &str, id: &str, arg: &str) -> ActResult {
        let _ = (kind, id, arg);
        ActResult {
            ok: false,
            message: "not ported yet".into(),
            ..Default::default()
        }
    }

    pub fn progress(&self) -> Progress {
        Progress::default()
    }
}
