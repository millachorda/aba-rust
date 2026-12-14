//! Go: closed package `internal/elevtrap` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! The UAC-bypass trap: the per-user registry keys that auto-elevating Windows
//! programs read (`ms-settings\Shell\Open\command`, `%windir%` in
//! `Environment`...), the scheduled tasks born while ABA watches, and a
//! "mock trusted folder" (`C:\Windows \System32`, trailing space) owned by
//! SYSTEM so nobody else can make it.

use std::collections::{BTreeMap, HashMap};
use std::sync::Mutex;

use chrono::{DateTime, Local, TimeDelta};
use serde::{Deserialize, Serialize};

// ---- Hijack points (Go: classify.HijackPoint / classify's table) ----
//
// guess: these live in the closed `classify` package of the shipped binary
// (`classify.HijackPoint`, a static slice read by `classify.hijackedBy` and
// here); src/classify.rs is the public version without them, so they are
// defined here until classify is extended.

/// A registry value an auto-elevating program reads (Go: `classify.HijackPoint`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HijackPoint {
    pub id: &'static str,
    /// Under `HKCU\Software\Classes` when `classes`, else under `HKCU`.
    pub key: &'static str,
    pub classes: bool,
    /// The value name; "" is the default value.
    pub value: &'static str,
    /// Who reads it.
    pub hosts: &'static [&'static str],
    /// `Folder\shell\open\command`: Windows itself writes a DelegateExecute there.
    pub folder: bool,
}

const fn point(
    id: &'static str,
    key: &'static str,
    classes: bool,
    value: &'static str,
    hosts: &'static [&'static str],
    folder: bool,
) -> HijackPoint {
    HijackPoint {
        id,
        key,
        classes,
        value,
        hosts,
        folder,
    }
}

/// guess: Go name `classify.HijackPoints` (a static slice; data symbols have no names).
pub static HIJACK_POINTS: [HijackPoint; 9] = [
    point(
        "ms-settings",
        r"ms-settings\Shell\Open\command",
        true,
        "",
        &["fodhelper.exe", "ComputerDefaults.exe"],
        false,
    ),
    point(
        "launcher.systemsettings",
        r"Launcher.SystemSettings\Shell\Open\command",
        true,
        "",
        &["slui.exe", "changepk.exe"],
        false,
    ),
    point(
        "exefile",
        r"exefile\shell\open\command",
        true,
        "",
        &["sdclt.exe", "slui.exe"],
        false,
    ),
    point(
        "exefile-runas",
        r"exefile\shell\runas\command",
        true,
        "",
        &["sdclt.exe"],
        false,
    ),
    point(
        "mscfile",
        r"mscfile\shell\open\command",
        true,
        "",
        &["eventvwr.exe", "CompMgmtLauncher.exe"],
        false,
    ),
    point(
        "folder",
        r"Folder\shell\open\command",
        true,
        "",
        &["sdclt.exe"],
        true,
    ),
    point(
        "wsreset",
        r"AppX82a6gwre4fdg3bt635tn5ctqjf8msdd2\Shell\open\command",
        true,
        "",
        &["WSReset.exe"],
        false,
    ),
    point(
        "windir",
        "Environment",
        false,
        "windir",
        &["the SilentCleanup task"],
        false,
    ),
    point(
        "systemroot",
        "Environment",
        false,
        "systemroot",
        &["Windows' scheduled tasks"],
        false,
    ),
];

// ---- Registry hits ----

/// A write to a hijack point, from a registry audit event.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hit {
    pub sid: String,
    pub point: HijackPoint,
    /// The key under the user's hive (`S-1-5-21-...\` stripped).
    pub key: String,
    pub value: String,
    pub data: String,
    pub deleted: bool,
}

/// The hijack point a registry write (`\REGISTRY\USER\<sid>[_Classes]\...`)
/// lands on, if any. Only real users' hives count.
pub fn from_registry(key: &str, value: &str, data: &str) -> Option<Hit> {
    const USER: &str = r"\registry\user\";
    let k = key.trim_end_matches('\\');
    if !k.to_lowercase().starts_with(USER) {
        return None;
    }
    let rest = &k[USER.len()..];
    let (sid, sub) = rest.split_once('\\').unwrap_or((rest, ""));
    let lsid = sid.to_lowercase();
    let lsub = sub.to_lowercase();
    // The path under the user's Classes root, or "" when it isn't under it.
    let (sid, csub) = if lsid.ends_with("_classes") {
        (&sid[..sid.len() - 8], lsub.as_str())
    } else if let Some(c) = lsub.strip_prefix(r"software\classes\") {
        (sid, c)
    } else {
        (sid, "")
    };
    if !real_user(sid) {
        return None;
    }
    let p = HIJACK_POINTS.iter().find(|p| {
        if p.classes {
            !csub.is_empty() && p.key.to_lowercase() == csub
        } else {
            csub.is_empty() && p.key.to_lowercase() == lsub && p.value.eq_ignore_ascii_case(value)
        }
    })?;
    Some(Hit {
        sid: sid.to_string(),
        point: *p,
        key: rest.to_string(),
        value: value.to_string(),
        data: data.to_string(),
        deleted: false,
    })
}

/// Whether `key` is the top key (`ms-settings`, `exefile`...) of a Classes hijack point.
pub fn hijack_top(key: &str) -> bool {
    HIJACK_POINTS.iter().any(|p| {
        let top = p.key.split_once('\\').map_or(p.key, |(t, _)| t);
        p.classes && top.eq_ignore_ascii_case(key)
    })
}

/// A local or Entra ID account, not a service or well-known SID.
fn real_user(sid: &str) -> bool {
    let u = sid.to_uppercase();
    u.starts_with("S-1-5-21-") || u.starts_with("S-1-12-1-")
}

/// Splits a hive name under `HKEY_USERS` (`S-1-5-21-..._Classes`): the SID,
/// whether it is the Classes hive, and whether it belongs to a real user.
pub fn user_hive(name: &str) -> (String, bool, bool) {
    let (sid, classes) = if name.to_lowercase().ends_with("_classes") {
        (&name[..name.len() - 8], true)
    } else {
        (name, false)
    };
    (sid.to_string(), classes, real_user(sid))
}

/// The program a command line starts: the quoted part, or up to ".exe ", or
/// up to the first space.
pub fn program(cmd: &str) -> String {
    let s = cmd.trim();
    if s.is_empty() {
        return String::new();
    }
    if let Some(rest) = s.strip_prefix('"') {
        return rest.split_once('"').map_or(rest, |(p, _)| p).to_string();
    }
    if let Some(i) = s.to_lowercase().find(".exe") {
        let e = i + 4;
        if e == s.len() || s.as_bytes().get(e) == Some(&b' ') {
            return s[..e].to_string();
        }
    }
    s.split_once(' ').map_or(s, |(p, _)| p).to_string()
}

/// The DelegateExecute Windows itself writes under `Folder\shell\open\command`.
const FOLDER_DELEGATE: &str = "{11dbb47c-a525-400b-9e80-a54615a090c0}";

/// Whether a hit is harmless: a deletion, an empty Environment value, or
/// Windows' own Folder DelegateExecute.
pub fn ignored(h: &Hit) -> bool {
    if h.deleted {
        return true;
    }
    let d = h.data.trim();
    if h.point.folder {
        return d.is_empty() || d.eq_ignore_ascii_case(FOLDER_DELEGATE);
    }
    if h.point.classes {
        return false;
    }
    d.is_empty()
}

// ---- Armed: who set a hijack point, for a short while ----

#[derive(Debug, Clone)]
struct ArmedEntry {
    who: String,
    at: DateTime<Local>,
}

/// Remembers who wrote a hijack key, so the elevated launch that follows can
/// be blamed on them (Go: `elevtrap.Armed`).
#[derive(Debug, Default)]
pub struct Armed {
    m: Mutex<HashMap<String, ArmedEntry>>,
}

impl Armed {
    pub fn set(&self, key: &str, who: &str, at: DateTime<Local>) {
        let mut m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        m.insert(
            key.to_string(),
            ArmedEntry {
                who: who.to_string(),
                at,
            },
        );
    }

    /// Who armed `key`, if that was at most 2 minutes before `now` (or at most
    /// one minute after it, for clock skew between event sources).
    pub fn get(&self, key: &str, now: DateTime<Local>) -> String {
        let m = self.m.lock().unwrap_or_else(|e| e.into_inner());
        match m.get(key) {
            Some(a) if now - a.at <= TimeDelta::minutes(2) && a.at - now <= TimeDelta::minutes(1) => {
                a.who.clone()
            }
            _ => String::new(),
        }
    }
}

/// Whether `path` is the mock `Windows ` folder (trailing space) on `drive`, or under it.
pub fn in_mock(path: &str, drive: &str) -> bool {
    let root = format!(r"{}\Windows ", drive.trim_end_matches('\\')).to_lowercase();
    let p = path.strip_prefix(r"\\?\").unwrap_or(path).to_lowercase();
    p == root || p.starts_with(&format!(r"{root}\"))
}

// ---- Scheduled tasks ----

/// One `<Exec>` action of a task.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Action {
    pub command: String,
    pub args: String,
}

/// Reads a task's XML (as `schtasks /query /xml` or the 4698 event gives it):
/// its Exec actions, whether it runs at logon, at boot, with highest
/// privileges, and whether it is hidden. Go returns these as
/// `(acts, logon, boot, highest, hidden, err)`.
pub fn parse_task(xml: &str) -> anyhow::Result<(Vec<Action>, bool, bool, bool, bool)> {
    let doc = roxmltree::Document::parse(xml)?;
    let root = doc.root_element();
    let kids = |n: roxmltree::Node<'_, '_>, name: &'static str| {
        n.children()
            .filter(move |c| c.is_element() && c.tag_name().name() == name)
            .collect::<Vec<_>>()
    };
    // Go's xml: character data directly in the element; a repeated element overwrites.
    let text = |n: roxmltree::Node<'_, '_>| -> String {
        n.children()
            .filter(|c| c.is_text())
            .filter_map(|c| c.text())
            .collect()
    };
    let (mut logon, mut boot, mut highest, mut hidden_s) = (false, false, false, String::new());
    let mut run_levels = Vec::new();
    let mut execs = Vec::new();
    for t in kids(root, "Triggers") {
        logon |= !kids(t, "LogonTrigger").is_empty();
        boot |= !kids(t, "BootTrigger").is_empty();
    }
    for ps in kids(root, "Principals") {
        for p in kids(ps, "Principal") {
            run_levels.push(kids(p, "RunLevel").last().map(|r| text(*r)).unwrap_or_default());
        }
    }
    for s in kids(root, "Settings") {
        if let Some(h) = kids(s, "Hidden").last() {
            hidden_s = text(*h);
        }
    }
    for a in kids(root, "Actions") {
        for e in kids(a, "Exec") {
            let c = kids(e, "Command").last().map(|n| text(*n)).unwrap_or_default();
            let g = kids(e, "Arguments")
                .last()
                .map(|n| text(*n))
                .unwrap_or_default();
            execs.push((c, g));
        }
    }
    let hidden = hidden_s.trim().eq_ignore_ascii_case("true");
    if run_levels
        .iter()
        .any(|r| r.trim().eq_ignore_ascii_case("HighestAvailable"))
    {
        highest = true;
    }
    let acts = execs
        .into_iter()
        .filter_map(|(c, g)| {
            let c = c.trim().trim_matches('"');
            (!c.is_empty()).then(|| Action {
                command: c.to_string(),
                args: g.trim().to_string(),
            })
        })
        .collect();
    Ok((acts, logon, boot, highest, hidden))
}

/// A scheduled task created while ABA watched, and why it was suspicious.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Born {
    #[serde(rename = "task", default)]
    pub task: String,
    #[serde(rename = "command", default)]
    pub command: String,
    #[serde(rename = "args", default, skip_serializing_if = "String::is_empty")]
    pub args: String,
    #[serde(rename = "why", default)]
    pub why: String,
    #[serde(rename = "at", with = "crate::gojson::gotime", default)]
    pub at: Option<DateTime<Local>>,
}

/// What elevtrap keeps on disk.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(
        rename = "tasks",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "Vec::is_empty"
    )]
    pub tasks: Vec<Born>,
    /// The audit policy flags found before ABA changed them, by subcategory GUID.
    #[serde(
        rename = "audit",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub audit: BTreeMap<String, u32>,
    /// The keys ABA put an audit rule on.
    #[serde(
        rename = "keys",
        default,
        deserialize_with = "crate::gojson::null_default",
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub keys: BTreeMap<String, bool>,
    /// The mock folder ABA made.
    #[serde(rename = "mock", default, skip_serializing_if = "String::is_empty")]
    pub mock: String,
}

/// Most tasks kept: the newest.
const MAX_TASKS: usize = 128;

/// The state file, read once and written on each change (Go: `elevtrap.Store`).
#[derive(Debug)]
pub struct Store {
    path: String,
    st: Mutex<State>,
}

impl Store {
    /// Opens the store at `path`; a missing or broken file is an empty state.
    pub fn open(path: &str) -> Store {
        let st = std::fs::read(path)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Store {
            path: path.to_string(),
            st: Mutex::new(st),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.st.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A copy of the state.
    pub fn read(&self) -> State {
        self.lock().clone()
    }

    /// Changes the state with `f` and writes it (atomically, through a .tmp file).
    pub fn update(&self, f: impl FnOnce(&mut State)) -> anyhow::Result<()> {
        let mut st = self.lock();
        f(&mut st);
        if st.tasks.len() > MAX_TASKS {
            st.tasks.sort_by_key(|t| t.at);
            let n = st.tasks.len() - MAX_TASKS;
            st.tasks.drain(..n);
        }
        let data = crate::gojson::marshal_indent(&*st)?;
        let _ = std::fs::create_dir_all(crate::gofs::dir(&self.path));
        let tmp = format!("{}.tmp", self.path);
        let write = || -> std::io::Result<()> {
            use std::io::Write;
            let mut f = std::fs::File::create(&tmp)?;
            f.write_all(data.as_bytes())?;
            f.sync_all()
        };
        if let Err(e) = write() {
            let _ = std::fs::remove_file(&tmp);
            return Err(e.into());
        }
        std::fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    /// Records tasks, replacing earlier records of the same task (by the
    /// first one's name).
    pub fn add_task(&self, bs: &[Born]) -> anyhow::Result<()> {
        let Some(first) = bs.first() else {
            return Ok(());
        };
        self.update(|st| {
            st.tasks.retain(|t| !t.task.eq_ignore_ascii_case(&first.task));
            st.tasks.extend_from_slice(bs);
        })
    }

    /// Forgets a task; writes only if it was recorded.
    pub fn remove_task(&self, name: &str) -> anyhow::Result<()> {
        let found = self
            .lock()
            .tasks
            .iter()
            .any(|t| t.task.eq_ignore_ascii_case(name));
        if !found {
            return Ok(());
        }
        self.update(|st| st.tasks.retain(|t| !t.task.eq_ignore_ascii_case(name)))
    }

    /// The newest recorded task that starts `image` with `cmdline`.
    pub fn r#match(
        &self,
        image: &str,
        cmdline: &str,
        expand: Option<&dyn Fn(&str) -> String>,
    ) -> Option<Born> {
        let st = self.lock();
        st.tasks
            .iter()
            .rev()
            .find(|t| runs(&t.command, &t.args, image, cmdline, expand))
            .cloned()
    }
}

/// Whether a task action (`command`, `args`) is what started `image` with
/// `cmdline`. `expand` expands environment variables (none when `None`).
pub fn runs(
    command: &str,
    args: &str,
    image: &str,
    cmdline: &str,
    expand: Option<&dyn Fn(&str) -> String>,
) -> bool {
    let id = |s: &str| s.to_string();
    let expand: &dyn Fn(&str) -> String = expand.unwrap_or(&id);
    let c = expand(command).trim().trim_matches('"').to_lowercase();
    let img = image.to_lowercase();
    if c.is_empty() || img.is_empty() {
        return false;
    }
    if let Some(i) = c.rfind('%') {
        // An unexpanded variable: only what follows it can be compared.
        let suf = &c[i + 1..];
        if suf.is_empty() || !img.ends_with(suf) {
            return false;
        }
    } else if !c.contains(['\\', '/']) {
        let c = if c.ends_with(".exe") {
            c.clone()
        } else {
            format!("{c}.exe")
        };
        let base = img.rfind(['\\', '/']).map_or(img.as_str(), |j| &img[j + 1..]);
        if !base.eq_ignore_ascii_case(&c) {
            return false;
        }
    } else if !same_path(&c, &img) {
        return false;
    }
    let a = squash(&expand(args).to_lowercase());
    if a.is_empty() {
        return true;
    }
    squash(&cmdline.to_lowercase()).contains(&a)
}

fn same_path(a: &str, b: &str) -> bool {
    let norm = |p: &str| {
        let p = p.replace('/', "\\");
        let mut p = p.strip_prefix(r"\\?\").unwrap_or(&p).to_string();
        while p.contains(r"\\") {
            p = p.replace(r"\\", "\\");
        }
        p
    };
    norm(a).eq_ignore_ascii_case(&norm(b))
}

/// Without quotes, and with runs of spaces made one.
fn squash(s: &str) -> String {
    s.replace('"', "")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::TimeZone;

    #[test]
    fn registry_hits() {
        let sid = "S-1-5-21-1-2-3-1001";
        let h = from_registry(
            &format!(r"\REGISTRY\USER\{sid}_Classes\ms-settings\Shell\Open\command\"),
            "",
            "cmd.exe",
        )
        .unwrap();
        assert_eq!(h.sid, sid);
        assert_eq!(h.point.id, "ms-settings");
        assert_eq!(h.key, format!(r"{sid}_Classes\ms-settings\Shell\Open\command"));
        let h = from_registry(
            &format!(r"\REGISTRY\USER\{sid}\Software\Classes\mscfile\shell\open\command"),
            "x",
            "",
        )
        .unwrap();
        assert_eq!(h.point.id, "mscfile");
        let h = from_registry(&format!(r"\REGISTRY\USER\{sid}\Environment"), "WINDIR", "c:\\x")
            .unwrap();
        assert_eq!(h.point.id, "windir");
        assert!(from_registry(&format!(r"\REGISTRY\USER\{sid}\Environment"), "path", "").is_none());
        assert!(from_registry(r"\REGISTRY\USER\S-1-5-18\Environment", "windir", "").is_none());
        assert!(from_registry(r"\REGISTRY\MACHINE\Environment", "windir", "").is_none());
        assert!(ignored(&Hit {
            point: HIJACK_POINTS[5],
            data: FOLDER_DELEGATE.to_uppercase(),
            ..Default::default()
        }));
        assert!(!ignored(&Hit {
            point: HIJACK_POINTS[0],
            ..Default::default()
        }));
        assert!(ignored(&Hit {
            point: HIJACK_POINTS[7],
            data: " ".into(),
            ..Default::default()
        }));
        assert!(hijack_top("MS-SETTINGS") && !hijack_top("Environment"));
        assert_eq!(
            user_hive("S-1-12-1-5_CLASSES"),
            ("S-1-12-1-5".into(), true, true)
        );
        assert_eq!(user_hive(".DEFAULT"), (".DEFAULT".into(), false, false));
    }

    #[test]
    fn programs() {
        assert_eq!(program(r#" "C:\a b\x.exe" -y"#), r"C:\a b\x.exe");
        assert_eq!(program(r#""C:\a b\x.exe"#), r"C:\a b\x.exe");
        assert_eq!(program(r"C:\a b\x.EXE /c"), r"C:\a b\x.EXE");
        assert_eq!(program(r"C:\x.exe"), r"C:\x.exe");
        assert_eq!(program("cmd /c"), "cmd");
        assert_eq!(program("  "), "");
    }

    #[test]
    fn armed_window() {
        let a = Armed::default();
        let t = Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        a.set("k", "evil.exe", t);
        assert_eq!(a.get("k", t + TimeDelta::seconds(120)), "evil.exe");
        assert_eq!(a.get("k", t + TimeDelta::seconds(121)), "");
        assert_eq!(a.get("k", t - TimeDelta::seconds(60)), "evil.exe");
        assert_eq!(a.get("k", t - TimeDelta::seconds(61)), "");
        assert_eq!(a.get("x", t), "");
    }

    #[test]
    fn mock_paths() {
        assert!(in_mock(r"\\?\C:\WINDOWS \System32\x.dll", r"C:\"));
        assert!(in_mock(r"c:\windows ", "C:"));
        assert!(!in_mock(r"C:\Windows\System32", "C:"));
        assert!(!in_mock(r"C:\Windows x", "C:"));
    }

    #[test]
    fn tasks_xml() {
        let x = r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <Triggers><LogonTrigger><Enabled>true</Enabled></LogonTrigger></Triggers>
  <Principals><Principal id="Author"><RunLevel> HighestAvailable </RunLevel></Principal></Principals>
  <Settings><Hidden>TRUE</Hidden></Settings>
  <Actions Context="Author">
    <Exec><Command>"C:\x\a.exe"</Command><Arguments> -q </Arguments></Exec>
    <Exec><Command> </Command></Exec>
  </Actions>
</Task>"#;
        let (acts, logon, boot, highest, hidden) = parse_task(x).unwrap();
        assert_eq!(
            acts,
            vec![Action {
                command: r"C:\x\a.exe".into(),
                args: "-q".into()
            }]
        );
        assert!(logon && !boot && highest && hidden);
        assert!(parse_task("<Task>").is_err());
    }

    #[test]
    fn runs_rules() {
        assert!(runs("cmd", "", r"C:\Windows\System32\CMD.EXE", "", None));
        assert!(runs(
            r#""C:/x//a.exe""#,
            r#"-a  "b""#,
            r"\\?\c:\x\a.exe",
            r#"a.exe -A b -c"#,
            None
        ));
        assert!(!runs(r"C:\x\a.exe", "-z", r"C:\x\a.exe", "a.exe -a", None));
        assert!(runs(r"%windir%\x.exe", "", r"C:\Windows\x.exe", "", None));
        assert!(!runs("%windir%", "", r"C:\Windows\x.exe", "", None));
        let up = |s: &str| s.replace("%x%", r"C:\y");
        assert!(runs(r"%x%\b.exe", "", r"C:\y\b.exe", "", Some(&up)));
        assert_eq!(squash(r#" a   "b"  c "#), "a b c");
        assert!(same_path(r"C:/a\\b", r"\\?\c:\A\B"));
    }

    #[test]
    fn store_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let path = format!(r"{}\sub\elevtrap.json", dir.path().display());
        let s = Store::open(&path);
        assert_eq!(s.read(), State::default());
        let t0 = Local.with_ymd_and_hms(2026, 1, 2, 3, 4, 5).unwrap();
        let born = |task: &str, cmd: &str, min: i64| Born {
            task: task.into(),
            command: cmd.into(),
            why: "w".into(),
            at: Some(t0 + TimeDelta::minutes(min)),
            ..Default::default()
        };
        s.add_task(&[born(r"\T", "a.exe", 0), born(r"\T", "b.exe", 1)])
            .unwrap();
        s.add_task(&[born(r"\t", "c.exe", 2)]).unwrap();
        s.add_task(&[]).unwrap();
        s.update(|st| {
            st.audit.insert("{x}".into(), 1);
            st.mock = r"C:\Windows ".into();
        })
        .unwrap();
        let st = Store::open(&path).read();
        assert_eq!(st.tasks.len(), 1);
        assert_eq!(st.tasks[0].command, "c.exe");
        assert_eq!(st.audit["{x}"], 1);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.starts_with("{\n  \"tasks\": [\n"), "{text}");
        assert!(!text.contains("args") && !text.contains("keys"), "{text}");
        assert!(s.r#match(r"C:\c.exe", "c.exe", None).is_some());
        assert!(s.r#match(r"C:\d.exe", "d.exe", None).is_none());
        s.remove_task(r"\T").unwrap();
        assert!(Store::open(&path).read().tasks.is_empty());
        // Over 128 tasks: the newest 128 are kept.
        s.update(|st| {
            st.tasks = (0..130).rev().map(|i| born(&format!("t{i}"), "x", i)).collect();
        })
        .unwrap();
        let st = s.read();
        assert_eq!(st.tasks.len(), MAX_TASKS);
        assert_eq!(st.tasks[0].task, "t2");
        std::fs::write(&path, "{broken").unwrap();
        assert_eq!(Store::open(&path).read(), State::default());
    }
}
