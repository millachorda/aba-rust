//! Go: `origin_windows_test.go`.

use super::origin_candidates;
use crate::alerts;
use crate::procinfo::Parent;

#[test]
fn origin_candidates_order() {
    let py = r"C:\Users\b\AppData\Local\Programs\Python\Python312\python.exe";
    let p = alerts::Process {
        image: py.into(),
        command_line: format!(r#""{py}" C:\Users\b\Downloads\grab.py"#),
        parents: vec![
            Parent {
                pid: 2,
                exited: true,
                ..Default::default()
            },
            Parent {
                pid: 3,
                image: r"C:\Users\b\Downloads\setup.exe".into(),
                ..Default::default()
            },
        ],
        ..Default::default()
    };
    let want = [
        r"C:\Users\b\Downloads\grab.py",
        py,
        r"C:\Users\b\Downloads\setup.exe",
    ];
    assert_eq!(origin_candidates(&p), want);
    // A program that isn't a script host: its arguments aren't what runs.
    let p = alerts::Process {
        image: r"C:\Temp\x.exe".into(),
        command_line: r"C:\Temp\x.exe C:\Users\b\Downloads\a.txt".into(),
        ..Default::default()
    };
    assert_eq!(origin_candidates(&p), [r"C:\Temp\x.exe"]);
}
