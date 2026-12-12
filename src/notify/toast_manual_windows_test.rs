use super::desktop_windows::toast_cmd;

/// Shows a real notification. Run by hand only, on a PC without a live ABA:
/// `cargo test toast_manual -- --ignored`.
#[test]
#[ignore = "manual"]
fn toast_manual() {
    let out = toast_cmd(
        "ABA: Possible stealer: FreeRobux.exe read your bait",
        "DEMO notification from ABA's real code path. Nothing happened.",
    )
    .stdout(std::process::Stdio::piped())
    .stderr(std::process::Stdio::piped())
    .output()
    .unwrap();
    assert!(
        out.status.success(),
        "toast failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
