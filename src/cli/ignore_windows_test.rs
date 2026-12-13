//! Go: ignore_windows_test.go.

use super::commands::tricks_rule_problem;

// A rule that allows evasion-like reads has to name a program nothing else
// can pass for: a publisher, or a folder only administrators can write to.
#[test]
fn allow_tricks_needs_a_pinned_program() {
    for (pattern, signer, tricks, ok) in [
        (
            r"C:\Users\bob\AppData\Local\Programs\SyncTool\sync.exe",
            "",
            true,
            false,
        ),
        (r"**\sync.exe", "", true, false),
        (
            r"C:\Users\bob\AppData\Local\Programs\SyncTool\sync.exe",
            "Sync Tool",
            true,
            true,
        ),
        (r"C:\Program Files\Backup\agent.exe", "", true, true),
        (r"C:\Users\bob\tools\mytool.exe", "", false, true), // an ordinary rule: as before
    ] {
        let why = tricks_rule_problem(pattern, signer, tricks);
        assert_eq!(
            why.is_empty(),
            ok,
            "{pattern} signer={signer:?} tricks={tricks}: {why:?}"
        );
    }
}
