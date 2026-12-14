//! The `History` view (Go: appapi.(*Source).History).

use super::Source;
use super::types::History;
use super::views_rows::caught;

impl Source {
    pub fn history_view(&self) -> History {
        let mut h = History {
            schema: super::SCHEMA,
            ..Default::default()
        };
        for a in &self.alerts {
            let r = self.row(a);
            let c = &mut h.counts;
            c.total += 1;
            if a.test {
                c.tests += 1;
            } else if r.outcome == "noted" {
                c.quiet += 1;
            } else if r.outcome == "trusted" {
                c.trusted += 1;
            }
            match r.outcome.as_str() {
                "killed" => c.killed += 1,
                "frozen" => c.frozen += 1,
                _ => {}
            }
            if !a.test && a.process.is_some() && caught(&r.outcome, a.tier.as_str()) {
                c.caught += 1;
            }
            h.items.push(r);
        }
        h
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::alerts::{Alert, Process};

    #[test]
    fn counts() {
        let mut s = Source {
            version: "v0.12.3".into(),
            now: chrono::Local::now(),
            cfg: Default::default(),
            state: Default::default(),
            alerts: Vec::new(),
            service_running: true,
            secrets: None,
            app_dir: Default::default(),
        };
        let p = Some(Process {
            image: r"C:\x\evil.exe".into(),
            ..Default::default()
        });
        let test = Alert {
            id: "t".into(),
            test: true,
            ..Default::default()
        };
        let noted = Alert {
            id: "n".into(),
            status: crate::alerts::STATUS_NOTED.into(),
            process: p.clone(),
            ..Default::default()
        };
        let killed = Alert {
            id: "k".into(),
            status: "resolved".into(),
            note: "killed".into(),
            process: p.clone(),
            ..Default::default()
        };
        let mut frozen = Alert {
            id: "f".into(),
            status: "open".into(),
            process: p,
            ..Default::default()
        };
        frozen.kind = "read".into();
        s.state.frozen.push(crate::config::FrozenProcess {
            alert_id: "f".into(),
            ..Default::default()
        });
        s.alerts = vec![test, noted, killed, frozen];
        let c = s.history_view().counts;
        assert_eq!(
            (
                c.total, c.tests, c.quiet, c.killed, c.frozen, c.caught, c.trusted
            ),
            (4, 1, 1, 1, 1, 2, 0)
        );
    }
}
