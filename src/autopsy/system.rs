//! The autopsy's hooks into this operating system, and a Case from a saved alert.

use std::collections::HashSet;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::bail;

use super::{Case, Hooks, default_staging_dirs, startup_dirs};
use crate::alerts::Alert;
use crate::config::{ACTION_BLOCK_PROGRAM, Config, State};
use crate::{baits, paths, procinfo};

/// SystemHooks are the autopsy's hooks into this operating system, without
/// the flight recorder (which only the service has).
pub fn system_hooks(memory_image: bool) -> Hooks {
    Hooks {
        started_at: Some(Arc::new(procinfo::started_at)),
        open_files: Some(Arc::new(procinfo::open_files)),
        read_memory: Some(Arc::new(|pid, limit, f| {
            procinfo::read_memory(pid, limit, f)
        })),
        working_dir: Some(Arc::new(procinfo::working_dir)),
        code_files: Some(Arc::new(procinfo::code_files)),
        staging_dirs: Some(Arc::new(default_staging_dirs)),
        startup_dirs: Some(Arc::new(startup_dirs)),
        evidence_dir: paths::evidence_dir(),
        memory_image,
        ..Default::default()
    }
}

/// CaseFrom rebuilds an autopsy's Case from a saved alert (for an autopsy the
/// CLI runs itself: `aba autopsy --now`, or `aba kill` saving the evidence).
pub fn case_from(a: &Alert, cfg: Option<&Config>, st: Option<&State>) -> anyhow::Result<Case> {
    let Some(p) = a.process.as_ref().filter(|p| p.pid != 0) else {
        bail!("this alert isn't about a program");
    };
    let mut c = Case {
        alert_id: a.id.clone(),
        test: a.test,
        pid: p.pid,
        image: p.image.clone(),
        tree: p.tree_pids.clone(),
        conns: p.connections.clone(),
        blocked: a.did(&ACTION_BLOCK_PROGRAM),
        ..Default::default()
    };
    c.bait_at = a.baits.first().and_then(|b| b.time).or(a.time);
    for r in &a.verdict.reasons {
        if let Some(w) = r.strip_prefix("the address it swapped in (the attacker's): ") {
            c.wallet = w.to_string();
        }
    }
    let mut planted = HashSet::new();
    if let Some(st) = st {
        for f in &st.frozen {
            if f.alert_id == a.id && procinfo::alive(f.pid, f.create_time) {
                c.frozen.push(f.pid);
            }
        }
        for (id, bs) in &st.baits {
            if bs.status != "retired" {
                planted.insert(id.clone());
            }
            for f in &bs.files {
                c.bait_files.insert(f.path.clone(), bs.name.clone());
            }
        }
    }
    if let Some(cfg) = cfg {
        c.user = cfg.user.clone();
        c.stores = baits::real_stores(&cfg.user, &planted);
    }
    Ok(c)
}

/// Wait waits (at most for d) for the service to finish the autopsy of the
/// alert with the given ID, and returns the alert as it is then.
pub fn wait(
    id: &str,
    d: Duration,
    load: impl Fn(&str) -> anyhow::Result<Alert>,
) -> anyhow::Result<Alert> {
    let deadline = Instant::now() + d;
    loop {
        let a = load(id)?;
        if a.autopsy.as_ref().is_some_and(|ap| ap.finished.is_some()) || Instant::now() > deadline {
            return Ok(a);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
}
