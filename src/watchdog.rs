//! Go: closed package `internal/watchdog` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! The "ABA isn't running" check: a scheduled task that runs Windows' own
//! script host as the signed-in user (no admin rights), at sign-in, every hour
//! and when the service stops unexpectedly. The script only reads the
//! service's state and shows a message; it changes nothing.

use std::process::Command;

use anyhow::{Result, anyhow};

use crate::paths;

/// The task's name in Task Scheduler.
const TASK_NAME: &str = "File Access Monitor check";

/// Bumped when the script changes, so `ensure` rewrites old copies.
const TASK_VERSION: i64 = 2;

/// How long the script waits before looking again (a restart in progress).
const RECHECK_MS: i64 = 90000;

/// Install writes the script and (re)creates the task. Returns what it set up,
/// in words.
pub fn install() -> Result<String> {
    std::fs::create_dir_all(paths::install_dir())?;
    write_if_changed(&script_file(), script().as_bytes())?;
    let xml = paths::join(&[&paths::data_dir(), "watchdog-task.xml"]);
    std::fs::create_dir_all(paths::data_dir())?;
    std::fs::write(&xml, utf16_file(&task_xml()))?;
    let out = schtasks(&["/Create", "/TN", TASK_NAME, "/XML", &xml, "/F"]);
    let _ = std::fs::remove_file(&xml);
    out?;
    Ok("Task Scheduler checks ABA at sign-in and every hour, and says if it isn't running".into())
}

/// Ensure reinstalls the check if its task or script is missing or out of
/// date. True when it did.
pub fn ensure() -> Result<bool> {
    if status().0 && current() {
        return Ok(false);
    }
    install().map(|_| true)
}

/// Remove deletes the task and the script. A task that is already gone is
/// not an error.
pub fn remove() -> Result<()> {
    let mut err = schtasks(&["/Delete", "/TN", TASK_NAME, "/F"]).err();
    if err.is_some() && schtasks(&["/Query", "/TN", TASK_NAME]).is_err() {
        err = None;
    }
    let _ = std::fs::remove_file(script_file());
    err.map_or(Ok(()), Err)
}

/// Status says whether the check is in place, and how, in words.
pub fn status() -> (bool, String) {
    if std::fs::metadata(script_file()).is_err() {
        return (false, format!("its script is missing ({})", script_file()));
    }
    if schtasks(&["/Query", "/TN", TASK_NAME]).is_err() {
        return (
            false,
            format!("its task is missing from Task Scheduler (\"{TASK_NAME}\")"),
        );
    }
    (
        true,
        format!("Task Scheduler checks ABA at sign-in and every hour (task \"{TASK_NAME}\")"),
    )
}

/// current: the script on disk is this version's.
fn current() -> bool {
    std::fs::read(script_file()).is_ok_and(|b| b == script().as_bytes())
}

fn script_file() -> String {
    paths::join(&[&paths::install_dir(), "famcheck.js"])
}

/// A program in Windows' System32.
// guess: the Go reads SystemRoot through sysenv.Machine().Defaults() (the
// machine's value, not the process's); crate::sysenv isn't ported yet.
fn system32(name: &str) -> String {
    let root = std::env::var("SystemRoot")
        .ok()
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| r"C:\Windows".into());
    paths::join(&[&root, "System32", name])
}

/// A JScript string literal.
fn js_string(s: &str) -> String {
    let mut b = String::from("\"");
    for c in s.chars() {
        match c {
            '\\' => b.push_str("\\\\"),
            '"' => b.push_str("\\\""),
            '\n' => b.push_str("\\n"),
            '\r' => {}
            c => b.push(c),
        }
    }
    b.push('"');
    b
}

/// The script Task Scheduler runs (famcheck.js).
fn script() -> String {
    [
        "// A Better Antivirus: the \"ABA isn't running\" check.\n// Task Scheduler runs this as you (no administrator rights) when you sign\n// in, every hour, and when ABA's service stops unexpectedly, with Windows'\n// own script host, so it works even if ABA's programs are gone. It only\n// reads the service's state and shows a message: it changes nothing.\n// Made by ABA's setup; `aba uninstall` removes it. (Task version ",
        &TASK_VERSION.to_string(),
        ".)\nvar SERVICE = ",
        &js_string(paths::SERVICE_NAME),
        ";\nvar NAME = ",
        &js_string(paths::SERVICE_DISPLAY_NAME),
        ";\nvar PROGRAM = ",
        &js_string(&paths::installed_service()),
        ";\n\nfunction problem() {\n\ttry {\n\t\tvar wmi = GetObject(\"winmgmts:{impersonationLevel=impersonate}!\\\\\\\\.\\\\root\\\\cimv2\");\n\t\tvar found = new Enumerator(wmi.ExecQuery(\"SELECT State, StartMode FROM Win32_Service WHERE Name='\" + SERVICE + \"'\"));\n\t\tif (found.atEnd()) return \"isn't installed any more\";\n\t\tvar svc = found.item();\n\t\tif (!new ActiveXObject(\"Scripting.FileSystemObject\").FileExists(PROGRAM))\n\t\t\treturn \"can't run: its program is gone (\" + PROGRAM + \"). Another antivirus may have quarantined it\";\n\t\tif (svc.StartMode == \"Disabled\") return \"is switched off\";\n\t\tif (svc.State != \"Running\") return \"isn't running (\" + String(svc.State).toLowerCase() + \")\";\n\t\treturn \"\";\n\t} catch (e) {\n\t\treturn \"\"; // can't tell: say nothing rather than something wrong\n\t}\n}\n\nvar p = problem();\nif (p) {\n\tWScript.Sleep(",
        &RECHECK_MS.to_string(),
        ");\n\tp = problem();\n}\n// (Taken away meanwhile by uninstalling: nothing to say.)\nif (p && !new ActiveXObject(\"Scripting.FileSystemObject\").FileExists(WScript.ScriptFullName)) p = \"\";\nif (p) {\n\tnew ActiveXObject(\"WScript.Shell\").Popup(",
        &js_string("A Better Antivirus isn't protecting this PC."),
        " + \"\\n\\n\" +\n\t\t\"Its background service (\" + NAME + \") \" + p + \".\\n\\n\" +\n\t\t\"If you didn't do this on purpose, run ABA Setup again: it repairs ABA and keeps your settings. \" +\n\t\t\"If you can't, ask whoever looks after this PC.\\n\\n\" +\n\t\t\"(This message comes from Windows' Task Scheduler, task \\\"\" + ",
        &js_string(TASK_NAME),
        " + \"\\\": it checks ABA every hour.)\",\n\t\t0, \"A Better Antivirus\", 48 + 4096);\n}\n",
    ]
    .concat()
}

/// XML text escaping (Go: a strings.Replacer).
fn xml_escape(s: &str) -> String {
    let mut b = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => b.push_str("&amp;"),
            '<' => b.push_str("&lt;"),
            '>' => b.push_str("&gt;"),
            '"' => b.push_str("&quot;"),
            '\'' => b.push_str("&apos;"),
            c => b.push(c),
        }
    }
    b
}

/// The task definition, for `schtasks /Create /XML`.
fn task_xml() -> String {
    [
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\n<Task version=\"1.3\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\n  <RegistrationInfo>\n    <Author>A Better Antivirus</Author>\n    <Description>",
        &xml_escape("Tells you when A Better Antivirus (its service, File Access Monitor) isn't running. Runs Windows' own script host as you, at sign-in and every hour; it changes nothing. Made by ABA's setup; `aba uninstall` removes it."),
        "</Description>\n    <URI>\\",
        &xml_escape(TASK_NAME),
        "</URI>\n  </RegistrationInfo>\n  <Triggers>\n    <LogonTrigger>\n      <Enabled>true</Enabled>\n      <Delay>PT3M</Delay>\n    </LogonTrigger>\n    <TimeTrigger>\n      <Repetition>\n        <Interval>PT1H</Interval>\n        <StopAtDurationEnd>false</StopAtDurationEnd>\n      </Repetition>\n      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\n      <Enabled>true</Enabled>\n    </TimeTrigger>\n    <EventTrigger>\n      <Enabled>true</Enabled>\n      <Subscription>",
        &xml_escape("<QueryList><Query Id=\"0\" Path=\"System\"><Select Path=\"System\">*[System[Provider[@Name='Service Control Manager'] and (EventID=7031 or EventID=7034)]] and *[EventData[Data[@Name='param1']='File Access Monitor']]</Select></Query></QueryList>"),
        "</Subscription>\n    </EventTrigger>\n  </Triggers>\n  <Principals>\n    <Principal id=\"Users\">\n      <GroupId>S-1-5-32-545</GroupId>\n      <RunLevel>LeastPrivilege</RunLevel>\n    </Principal>\n  </Principals>\n  <Settings>\n    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\n    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\n    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\n    <AllowHardTerminate>true</AllowHardTerminate>\n    <StartWhenAvailable>false</StartWhenAvailable>\n    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\n    <IdleSettings>\n      <StopOnIdleEnd>false</StopOnIdleEnd>\n      <RestartOnIdle>false</RestartOnIdle>\n    </IdleSettings>\n    <AllowStartOnDemand>true</AllowStartOnDemand>\n    <Enabled>true</Enabled>\n    <Hidden>false</Hidden>\n    <RunOnlyIfIdle>false</RunOnlyIfIdle>\n    <ExecutionTimeLimit>PT23H</ExecutionTimeLimit>\n    <Priority>7</Priority>\n  </Settings>\n  <Actions Context=\"Users\">\n    <Exec>\n      <Command>",
        &xml_escape(&system32("wscript.exe")),
        "</Command>\n      <Arguments>",
        &xml_escape(&format!("//NoLogo //E:jscript \"{}\"", script_file())),
        "</Arguments>\n    </Exec>\n  </Actions>\n</Task>\n",
    ]
    .concat()
}

/// UTF-16LE with a BOM, as the task XML declares.
fn utf16_file(s: &str) -> Vec<u8> {
    let mut b = vec![0xff, 0xfe];
    for u in s.encode_utf16() {
        b.extend_from_slice(&u.to_le_bytes());
    }
    b
}

/// Runs schtasks.exe; its output (stdout then stderr: Go combines them).
fn schtasks(args: &[&str]) -> Result<String> {
    let o = Command::new(system32("schtasks.exe")).args(args).output();
    let o = match o {
        Ok(o) => o,
        Err(e) => return Err(anyhow!("schtasks {}: {e}: ", args[0])),
    };
    let mut out = o.stdout;
    out.extend_from_slice(&o.stderr);
    let out = String::from_utf8_lossy(&out).into_owned();
    if !o.status.success() {
        let status = o
            .status
            .code()
            .map_or_else(|| o.status.to_string(), |c| format!("exit status {c}"));
        return Err(anyhow!("schtasks {}: {status}: {}", args[0], out.trim()));
    }
    Ok(out)
}

/// Writes data to path unless it already holds it, through path+".new".
fn write_if_changed(path: &str, data: &[u8]) -> Result<()> {
    if std::fs::read(path).is_ok_and(|b| b == data) {
        return Ok(());
    }
    let tmp = format!("{path}.new");
    std::fs::write(&tmp, data)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_string_escapes() {
        assert_eq!(js_string("a\\b\"c\r\nd"), r#""a\\b\"c\nd""#);
        assert_eq!(
            js_string(r"C:\Program Files\x"),
            r#""C:\\Program Files\\x""#
        );
    }

    #[test]
    fn script_has_the_values() {
        let s = script();
        assert!(s.contains("(Task version 2.)\nvar SERVICE = \"FileAccessMonitor\";\nvar NAME = \"File Access Monitor\";\nvar PROGRAM = \""));
        assert!(s.contains("WScript.Sleep(90000);"));
        assert!(
            s.contains("Popup(\"A Better Antivirus isn't protecting this PC.\" + \"\\n\\n\" +")
        );
        assert!(s.contains(
            "task \\\"\" + \"File Access Monitor check\" + \"\\\": it checks ABA every hour.)\""
        ));
        assert!(s.ends_with("48 + 4096);\n}\n"));
    }

    #[test]
    fn task_xml_escapes() {
        let x = task_xml();
        assert!(x.contains("<URI>\\File Access Monitor check</URI>"));
        assert!(x.contains("isn&apos;t running"));
        assert!(x.contains("&lt;QueryList&gt;&lt;Query Id=&quot;0&quot;"));
        assert!(x.contains("<Arguments>//NoLogo //E:jscript &quot;"));
        assert!(x.contains("wscript.exe</Command>"));
        assert!(x.ends_with("</Task>\n"));
        // The Go replacer leaves the result parseable.
        roxmltree::Document::parse(&x).unwrap();
    }

    #[test]
    fn utf16_has_bom() {
        assert_eq!(utf16_file("Aé"), vec![0xff, 0xfe, 0x41, 0, 0xe9, 0]);
    }

    #[test]
    fn write_if_changed_skips_same() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f").to_string_lossy().into_owned();
        write_if_changed(&p, b"x").unwrap();
        write_if_changed(&p, b"x").unwrap();
        assert_eq!(std::fs::read(&p).unwrap(), b"x");
        assert!(std::fs::metadata(format!("{p}.new")).is_err());
    }

    #[test]
    #[ignore = "VM only"]
    fn install_status_remove() {
        install().unwrap();
        assert!(status().0);
        assert!(!ensure().unwrap());
        remove().unwrap();
        assert!(!status().0);
    }
}
