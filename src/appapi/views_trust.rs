//! Trust rules as the window lists them (Go: config.IgnoreRule.ID,
//! CoversBait, trust.Suggest, trust.Covered, appapi.(*Source).baitPaths).

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};

use super::Source;
use crate::alerts::Alert;
use crate::config::IgnoreRule;
use crate::{paths, trust};

/// The first 6 bytes of a SHA-256, in hex.
fn short_hash(s: &str) -> String {
    Sha256::digest(s.as_bytes())[..6]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// IgnoreRule.ID: a short, stable name for a rule (what the window removes it by).
pub(crate) fn rule_id(r: &IgnoreRule) -> String {
    let mut baits: Vec<String> = r.baits.iter().map(|b| b.to_lowercase()).collect();
    baits.sort();
    let program =
        format!("{}\0{}\0{}\0{}", r.path, r.signer, r.sha256, r.command_line).to_lowercase();
    short_hash(&format!(
        "{program}\0{}\0{}\0{}",
        r.dir,
        baits.join(","),
        r.tricks
    ))
}

/// IgnoreRule.CoversBait: a rule without baits covers them all.
pub(crate) fn covers_bait(r: &IgnoreRule, id: &str) -> bool {
    r.baits.is_empty() || r.baits.iter().any(|b| b.eq_ignore_ascii_case(id))
}

// guess: config.IgnoreRule.SameProgram wasn't decoded; this compares what
// pins a rule to a program, the way trust.Suggest groups alerts.
fn same_program(a: &IgnoreRule, b: &IgnoreRule) -> bool {
    paths::same(&a.path, &b.path)
        && a.signer.eq_ignore_ascii_case(&b.signer)
        && a.sha256.eq_ignore_ascii_case(&b.sha256)
        && a.command_line == b.command_line
        && paths::same(&a.dir, &b.dir)
}

/// trust.Covered: whether an existing rule already trusts `r` for its baits.
fn covered(ignore: &[IgnoreRule], r: &IgnoreRule) -> bool {
    ignore.iter().any(|ig| {
        same_program(ig, r)
            && (ig.baits.is_empty()
                || (!r.baits.is_empty() && r.baits.iter().all(|b| covers_bait(ig, b))))
    })
}

/// trust.Suggestion: a program the user kept being told about.
pub(crate) struct Suggestion {
    pub id: String,
    pub rule: IgnoreRule,
    pub count: i64,
    pub tier: String,
    pub last: Option<DateTime<Local>>,
    pub alerts: Vec<String>,
}

fn tier_rank(t: &str) -> u8 {
    match t {
        "info" => 1,
        "warn" => 2,
        "critical" => 3,
        _ => 0,
    }
}

/// trust.Suggest: programs that read baits and could be trusted, most alerts
/// first, leaving out those a rule already covers.
pub(crate) fn suggest(alerts: &[Alert], ignore: &[IgnoreRule]) -> Vec<Suggestion> {
    let mut found: Vec<Suggestion> = Vec::new();
    for a in alerts {
        let has_image = a.process.as_ref().is_some_and(|p| !p.image.is_empty());
        if a.test || !has_image || a.kind != "read" {
            continue;
        }
        // guess: Go calls trust.rules (not ported); trust::rule builds the same
        // rule and says why when it can't.
        let (rule, why) = trust::rule(a);
        if !why.is_empty() {
            continue;
        }
        let key = format!(
            "{}|{}|{}|{}|{}",
            rule.path, rule.signer, rule.sha256, rule.command_line, rule.dir
        )
        .to_lowercase();
        // guess: trust.shortHash taken to be the same 12-hex SHA-256 prefix as
        // IgnoreRule.ID (both match the window's ^[0-9a-f]{12}$).
        let id = short_hash(&key);
        let i = match found.iter().position(|s| s.id == id) {
            Some(i) => i,
            None => {
                found.push(Suggestion {
                    id,
                    rule: rule.clone(),
                    count: 0,
                    tier: a.tier.as_str().to_string(),
                    last: None,
                    alerts: Vec::new(),
                });
                found.len() - 1
            }
        };
        let s = &mut found[i];
        if tier_rank(a.tier.as_str()) > tier_rank(&s.tier) {
            s.tier = a.tier.as_str().to_string();
        }
        s.count += 1;
        s.alerts.push(a.id.clone());
        if a.time > s.last {
            s.last = a.time;
        }
        for b in &rule.baits {
            if !covers_bait(&s.rule, b) {
                s.rule.baits.push(b.clone());
            }
        }
    }
    found.retain(|s| !covered(ignore, &s.rule));
    found.sort_by_key(|s| std::cmp::Reverse(s.count));
    found
}

impl Source {
    /// baitPaths: a function that swaps bait files' paths for ‹the bait's
    /// name›, so a rule's command line doesn't give the baits away.
    pub(crate) fn bait_paths(&self) -> impl Fn(&str) -> String {
        let mut swaps: Vec<(String, String)> = Vec::new();
        for b in self.state.baits.values().filter(|b| b.status != "retired") {
            for f in b.files.iter().filter(|f| f.path.len() > 3) {
                swaps.push((f.path.to_lowercase(), format!("‹{}›", b.name)));
            }
        }
        // Longest first, so a file inside a baited folder isn't half-swapped.
        swaps.sort_by_key(|s| std::cmp::Reverse(s.0.len()));
        move |s: &str| {
            let mut s = s.to_string();
            for (path, name) in &swaps {
                while let Some(i) = s.to_lowercase().find(path.as_str()) {
                    if s.to_lowercase().len() != s.len() {
                        break;
                    }
                    s.replace_range(i..i + path.len(), name);
                }
            }
            s
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_ids_are_stable() {
        let r = IgnoreRule {
            path: r"C:\Tools\Backup.exe".into(),
            baits: vec!["SSH-key".into(), "aws".into()],
            ..Default::default()
        };
        let mut same = r.clone();
        same.path = same.path.to_uppercase();
        same.baits.reverse();
        assert_eq!(rule_id(&r), rule_id(&same));
        assert_eq!(rule_id(&r).len(), 12);
        let mut other = r.clone();
        other.tricks = true;
        assert_ne!(rule_id(&r), rule_id(&other));
    }

    #[test]
    fn covers_and_covered() {
        let all = IgnoreRule {
            path: r"C:\a.exe".into(),
            ..Default::default()
        };
        let some = IgnoreRule {
            baits: vec!["aws".into()],
            ..all.clone()
        };
        assert!(covers_bait(&all, "x") && covers_bait(&some, "AWS") && !covers_bait(&some, "x"));
        assert!(covered(std::slice::from_ref(&all), &some));
        assert!(covered(std::slice::from_ref(&some), &some));
        assert!(!covered(std::slice::from_ref(&some), &all));
    }
}
