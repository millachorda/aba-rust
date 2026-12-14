//! Go: closed package `internal/hosted` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Works out what a host process really runs: the DLL behind `rundll32`/`regsvr32`,
//! the script behind `wscript`/`cscript`/`mshta`/PowerShell, the server of a COM
//! class, or the inline code or URL it was handed.

use std::collections::{BTreeMap, HashSet};

use base64::Engine;
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_QUERY_VALUE};

use crate::regkey::Key;

/// What a host process runs (Go: `hosted.Target`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Target {
    /// "dll", "cpl", "com", "script", "file", "url" or "code".
    pub kind: String,
    pub path: String,
    /// The DLL entry point (`rundll32 x.dll,Entry`).
    pub entry: String,
    /// The Windows file that was made to load it (`mshtml.dll,RunHTMLApplication`).
    pub via: String,
    /// Inline code, clipped.
    pub code: String,
    pub clsid: String,
    /// The path is not a local drive path (UNC, device path...).
    pub remote: bool,
    /// The file was looked for and is not there.
    pub missing: bool,
    /// There was no way to look for the file.
    pub unchecked: bool,
    /// Why the file was not looked at.
    pub skip: String,
    /// A folder earlier in the DLL search order holding a file of that name that
    /// couldn't be looked at.
    pub linked_before: String,
}

/// Callback that says whether a local path is a plain file, or why it wasn't looked at.
pub type Exists = Box<dyn Fn(&str) -> (bool, String)>;
/// Callback that returns the registered server of a CLSID (`local`: LocalServer32).
pub type Registered = Box<dyn Fn(&str, bool) -> String>;

/// The machine a command line is resolved against.
// guess: the Go type is passed by value and never named in the binary; field order
// follows its layout (windir, system dir, cwd, PATH, exists, registered).
#[derive(Default)]
pub struct Env {
    /// The Windows folder (`%SystemRoot%`).
    pub windir: String,
    /// The folder the host itself loads from (System32 or SysWOW64).
    pub system: String,
    /// The host's working folder.
    pub cwd: String,
    /// The machine `PATH` folders (drive paths only).
    pub path: Vec<String>,
    pub exists: Option<Exists>,
    pub registered: Option<Registered>,
}

/// The result of resolving a file name (Go: unnamed struct returned by `file`/`library`).
#[derive(Debug, Default)]
struct FileRef {
    path: String,
    remote: bool,
    missing: bool,
    skip: String,
    linked_before: String,
}

const BLANK: [char; 2] = [' ', '\t'];
const DASHES: &str = "-/\u{2013}\u{2014}\u{2015}";
const SKIP_USER_FOLDER: &str =
    "it names a folder from the person's own settings that ABA couldn't work out";
const MSHTA_VIA: &str = "mshtml.dll,RunHTMLApplication";
const MAX_CMDLINE: usize = 0x8000;
const MAX_FIELD: usize = 1024;
const MAX_CODE: usize = 400;
const MAX_ENCODED: usize = 3200;

/// The hosts `find` knows (Go: `Host`).
pub fn host(image: &str) -> bool {
    matches!(
        base_name(image).to_lowercase().as_str(),
        "pwsh.exe"
            | "mshta.exe"
            | "cscript.exe"
            | "wscript.exe"
            | "regsvr32.exe"
            | "rundll32.exe"
            | "powershell.exe"
            | "powershell_ise.exe"
    )
}

/// A drive-letter rooted path (`C:\...`).
// guess: `hosted.Absolute` is inlined everywhere; this is the drive check `local` and
// `file` share.
pub fn absolute(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 3 && is_letter(b[0]) && b[1] == b':' && b[2] == b'\\'
}

/// Resolves what `image` run with `cmdline` really runs (Go: `Find`). None when the
/// image isn't a known host or the command line names nothing.
pub fn find(image: &str, cmdline: &str, env: &Env) -> Option<Target> {
    let cmd = if cmdline.len() > MAX_CMDLINE {
        String::from_utf8_lossy(&cmdline.as_bytes()[..MAX_CMDLINE]).into_owned()
    } else {
        cmdline.to_string()
    };
    let mut t = match base_name(image).to_lowercase().as_str() {
        "pwsh.exe" => powershell(&cmd, env, true),
        "mshta.exe" => mshta(&cmd, env),
        "cscript.exe" | "wscript.exe" => wscript(&cmd, env),
        "regsvr32.exe" => regsvr32(&cmd, env),
        "rundll32.exe" => rundll32(&cmd, env),
        "powershell.exe" | "powershell_ise.exe" => powershell(&cmd, env, false),
        _ => None,
    }?;
    if env.exists.is_none()
        && !t.path.is_empty()
        && !t.remote
        && t.kind != "url"
        && t.kind != "code"
        && t.skip.is_empty()
    {
        t.missing = false;
        t.unchecked = true;
    }
    clip(&mut t.path, MAX_FIELD);
    clip(&mut t.entry, MAX_FIELD);
    clip(&mut t.via, MAX_FIELD);
    clip(&mut t.clsid, MAX_FIELD);
    Some(t)
}

/// `find` against this machine (Go: `Machine`): its Windows folders and `PATH`, the
/// COM classes registered for `user_sid` and the machine, and (if `exists`) a look at
/// each file.
pub fn machine(
    image: &str,
    cmdline: &str,
    cwd: &str,
    user_sid: &str,
    exists: bool,
) -> Option<Target> {
    let v = crate::sysenv::machine().defaults();
    let mut env = Env {
        windir: v.system_root.clone(),
        system: join(&v.system_root, "System32"),
        cwd: cwd.to_string(),
        ..Env::default()
    };
    if exists {
        env.exists = Some(Box::new(crate::safefile::probe));
    }
    let dir = crate::gofs::dir(image);
    if in_windows(&dir, &env) {
        env.system = dir;
    }
    for p in v.path.split(';') {
        let p = p.trim().trim_end_matches('\\');
        let b = p.as_bytes();
        if b.len() >= 3 && b[1] == b':' && b[2] == b'\\' {
            env.path.push(p.to_string());
        }
    }
    let wow = crate::gofs::base(&env.system).eq_ignore_ascii_case("SysWOW64");
    let mut vars: BTreeMap<String, String> = BTreeMap::new();
    for (k, val) in [
        ("SystemRoot", &v.system_root),
        ("windir", &v.system_root),
        ("SystemDrive", &v.system_drive),
        ("ProgramData", &v.program_data),
        ("ALLUSERSPROFILE", &v.program_data),
        ("PUBLIC", &v.public),
        ("ProgramFiles", &v.program_files),
        ("ProgramW6432", &v.program_files),
        ("ProgramFiles(x86)", &v.program_files_x86),
        ("CommonProgramFiles", &v.common_files),
        ("CommonProgramW6432", &v.common_files),
        ("CommonProgramFiles(x86)", &v.common_files_x86),
    ] {
        vars.insert(k.to_string(), val.clone());
    }
    if let Some(u) = user_vars(user_sid, &vars) {
        vars.extend(u);
    }
    let sid = user_sid.to_string();
    env.registered = Some(Box::new(move |clsid: &str, local: bool| {
        registered(clsid, &sid, wow, local, &vars)
    }));
    find(image, cmdline, &env)
}

// ---- command lines ----

/// The arguments after the program name.
fn rest(cmd: &str) -> &str {
    let s = cmd.trim_start_matches(BLANK);
    if let Some(q) = s.strip_prefix('"') {
        return match q.find('"') {
            Some(i) => q[i + 1..].trim_start_matches(BLANK),
            None => "",
        };
    }
    match s.find(BLANK) {
        Some(i) => s[i..].trim_start_matches(BLANK),
        None => "",
    }
}

/// One argument the way `CommandLineToArgvW` splits it, and what follows it.
fn next_arg(s: &str) -> Option<(String, &str)> {
    let s = s.trim_start_matches(BLANK);
    if s.is_empty() {
        return None;
    }
    let b = s.as_bytes();
    let mut out: Vec<u8> = Vec::new();
    let mut quoted = false;
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' => {
                let mut n = 0;
                while i + n < b.len() && b[i + n] == b'\\' {
                    n += 1;
                }
                if i + n < b.len() && b[i + n] == b'"' {
                    out.extend(std::iter::repeat_n(b'\\', n / 2));
                    if n % 2 == 1 {
                        out.push(b'"');
                        i += n + 1;
                    } else {
                        i += n;
                    }
                } else {
                    out.extend_from_slice(&b[i..i + n]);
                    i += n;
                }
                continue;
            }
            b'"' => {
                if quoted && i + 1 < b.len() && b[i + 1] == b'"' {
                    out.push(b'"');
                    i += 1;
                } else {
                    quoted = !quoted;
                }
            }
            b' ' | b'\t' if !quoted => {
                return Some((bytes_string(out), &s[i..]));
            }
            c => out.push(c),
        }
        i += 1;
    }
    Some((bytes_string(out), ""))
}

/// Up to `max` arguments.
fn args(s: &str, max: usize) -> Vec<String> {
    let mut out = Vec::new();
    let mut s = s;
    while out.len() < max {
        let Some((a, r)) = next_arg(s) else { break };
        out.push(a);
        s = r;
    }
    out
}

fn bytes_string(b: Vec<u8>) -> String {
    String::from_utf8(b).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned())
}

/// The lower-case URL scheme `s` starts with, or "".
fn scheme(s: &str) -> String {
    let t = s.trim_start_matches([' ', '"', '\'']);
    let Some(i) = t.find(':') else {
        return String::new();
    };
    if i < 2 {
        return String::new();
    }
    let sc = t[..i].to_lowercase();
    if sc
        .chars()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '+' | '-' | '.'))
    {
        sc
    } else {
        String::new()
    }
}

/// Script schemes that carry the code itself (Go: `codeScheme`).
fn code_scheme(sc: &str) -> bool {
    matches!(
        sc,
        "javascript" | "vbscript" | "jscript" | "about" | "mocha" | "livescript"
    )
}

fn url_scheme(sc: &str) -> bool {
    matches!(sc, "http" | "https" | "ftp")
}

/// Inline code, trimmed and clipped to 400 characters.
fn inline(s: &str) -> String {
    let t = s.trim();
    if t.chars().count() <= MAX_CODE || t.len() <= MAX_CODE {
        return t.to_string();
    }
    let mut n = MAX_CODE;
    while n > 0 && !t.is_char_boundary(n) {
        n -= 1;
    }
    format!("{}…", &t[..n])
}

/// Clips `s` to `max` bytes on a character boundary.
fn clip(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut n = max;
    while n > 0 && !s.is_char_boundary(n) {
        n -= 1;
    }
    s.truncate(n);
}

fn is_letter(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn base_name(p: &str) -> &str {
    match p.rfind(['\\', '/']) {
        Some(i) => &p[i + 1..],
        None => p,
    }
}

/// `dir\name` (Go: `join`): "name" when dir is empty.
fn join(dir: &str, name: &str) -> String {
    if dir.is_empty() {
        name.to_string()
    } else {
        format!("{}\\{name}", dir.trim_end_matches('\\'))
    }
}

/// `p` is under the Windows folder.
fn in_windows(p: &str, env: &Env) -> bool {
    if env.windir.is_empty() {
        return false;
    }
    let w = format!("{}\\", env.windir.trim_end_matches('\\').to_lowercase());
    p.to_lowercase().starts_with(&w)
}

// ---- files ----

/// Drops `.` and `..` from a drive path, and the dots and spaces Windows ignores at
/// the end of its last element.
fn clean(p: &str) -> String {
    let b = p.as_bytes();
    if b.len() < 3 || b[1] != b':' {
        return p.to_string();
    }
    let Some(tail) = p.get(3..) else {
        return p.to_string();
    };
    let parts: Vec<&str> = tail.split('\\').collect();
    let last = parts.len() - 1;
    let mut keep: Vec<&str> = Vec::new();
    for (i, seg) in parts.into_iter().enumerate() {
        match seg {
            "" | "." => continue,
            ".." => {
                keep.pop();
                continue;
            }
            _ => {}
        }
        let seg = if i == last {
            seg.trim_end_matches(['.', ' '])
        } else {
            seg
        };
        if !seg.is_empty() {
            keep.push(seg);
        }
    }
    format!("{}\\{}", &p[..2], keep.join("\\"))
}

/// A local drive path, cleaned, or `p` and true when it isn't one.
fn local(p: &str) -> (String, bool) {
    for pre in [r"\\?\", r"\\.\", r"\??\"] {
        if let Some(r) = p.strip_prefix(pre) {
            return if absolute(r) {
                (clean(r), false)
            } else {
                (p.to_string(), true)
            };
        }
    }
    if p.starts_with(r"\\") || !absolute(p) {
        return (p.to_string(), true);
    }
    (clean(p), false)
}

/// A file named on a command line, resolved against the working folder.
fn file(p: &str, env: &Env) -> FileRef {
    let mut p = p.replace('/', "\\").trim().to_string();
    if p.is_empty() {
        return FileRef {
            missing: true,
            ..FileRef::default()
        };
    }
    let b = p.as_bytes();
    let cwd = &env.cwd;
    if b.starts_with(br"\\") {
        // UNC or device path: as it is.
    } else if b.len() >= 2 && b[1] == b':' && is_letter(b[0]) {
        if b.len() == 2 || b[2] != b'\\' {
            // Drive-relative ("C:x").
            let same = cwd
                .get(..2)
                .is_some_and(|d| d.eq_ignore_ascii_case(&p[..2]));
            p = if same {
                format!("{}\\{}", cwd.trim_end_matches('\\'), &p[2..])
            } else {
                format!("{}\\{}", &p[..2], &p[2..])
            };
        }
    } else if b[0] == b'\\' {
        let cb = cwd.as_bytes();
        if cb.len() >= 2 && cb[1] == b':' {
            p = format!("{}{p}", &cwd[..2]);
        } else {
            return FileRef {
                path: p,
                missing: true,
                ..FileRef::default()
            };
        }
    } else {
        if cwd.is_empty() {
            return FileRef {
                missing: true,
                ..FileRef::default()
            };
        }
        p = format!("{}\\{p}", cwd.trim_end_matches('\\'));
    }
    let (lp, remote) = local(&p);
    if remote {
        return FileRef {
            path: clean(&p),
            remote: true,
            ..FileRef::default()
        };
    }
    match &env.exists {
        Some(ex) => {
            let (ok, skip) = ex(&lp);
            FileRef {
                path: lp,
                missing: !ok && skip.is_empty(),
                skip: if ok { String::new() } else { skip },
                ..FileRef::default()
            }
        }
        None => FileRef {
            path: lp,
            ..FileRef::default()
        },
    }
}

/// A DLL found the way `LoadLibrary` looks for it: the host's folder, System32,
/// System, Windows, the working folder, then `PATH`.
fn library(name: &str, env: &Env) -> FileRef {
    let mut name = name.replace('/', "\\").trim().to_string();
    if name.is_empty() {
        return FileRef {
            missing: true,
            ..FileRef::default()
        };
    }
    if name.ends_with('.') {
        // A trailing dot means "no extension".
        name.pop();
    } else if !base_name(&name).contains('.') {
        name.push_str(".dll");
    }
    if name.contains(['\\', ':']) {
        return file(&name, env);
    }
    let mut dirs: Vec<String> = vec![
        env.system.clone(),
        join(&env.windir, "System32"),
        join(&env.windir, "System"),
        env.windir.clone(),
        env.cwd.clone(),
    ];
    dirs.extend(env.path.iter().cloned());
    let mut seen = HashSet::new();
    let mut held: Option<FileRef> = None;
    for (i, d) in dirs.iter().enumerate() {
        if d.is_empty() || !seen.insert(d.to_lowercase()) {
            continue;
        }
        let (p, remote) = local(&join(d, &name));
        if remote {
            continue;
        }
        let Some(ex) = &env.exists else { continue };
        let (ok, skip) = ex(&p);
        if ok {
            let linked_before = held
                .map(|h| match h.path.rfind(['\\', '/']) {
                    Some(k) => h.path[..k].to_string(),
                    None => h.path,
                })
                .unwrap_or_default();
            return FileRef {
                path: p,
                linked_before,
                ..FileRef::default()
            };
        }
        if skip.is_empty() {
            continue;
        }
        if i < 5 {
            return FileRef {
                path: p,
                skip,
                ..FileRef::default()
            };
        }
        if held.is_none() {
            held = Some(FileRef {
                path: p,
                skip,
                ..FileRef::default()
            });
        }
    }
    held.unwrap_or(FileRef {
        path: name,
        missing: env.exists.is_some(),
        ..FileRef::default()
    })
}

/// A target of `kind` for a resolved file.
fn with_file(kind: &str, r: FileRef) -> Target {
    Target {
        kind: kind.to_string(),
        path: r.path,
        remote: r.remote,
        missing: r.missing,
        skip: r.skip,
        linked_before: r.linked_before,
        ..Target::default()
    }
}

fn code(code: String, via: String) -> Target {
    Target {
        kind: "code".into(),
        code,
        via,
        ..Target::default()
    }
}

fn url(path: &str, via: String) -> Target {
    Target {
        kind: "url".into(),
        path: path.to_string(),
        via,
        ..Target::default()
    }
}

// ---- COM ----

/// `{8-4-4-4-12}` hex.
fn clsid_like(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 38 || b[0] != b'{' || b[37] != b'}' {
        return false;
    }
    b[1..37].iter().enumerate().all(|(i, &c)| match i {
        8 | 13 | 18 | 23 => c == b'-',
        _ => c.is_ascii_hexdigit(),
    })
}

/// The server registered for a COM class.
fn com(s: &str, local: bool, env: &Env) -> Option<Target> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    let mut t = Target {
        kind: "com".into(),
        clsid: s.to_string(),
        ..Target::default()
    };
    let Some(reg) = env.registered.as_ref().filter(|_| clsid_like(s)) else {
        return Some(t);
    };
    let v = reg(s, local);
    let v = v.trim();
    let v = if local {
        next_arg(v).map(|(a, _)| a).unwrap_or_default()
    } else {
        v.trim_matches('"').to_string()
    };
    if v.is_empty() {
        return Some(t);
    }
    if v.contains('%') {
        t.path = v;
        t.skip = SKIP_USER_FOLDER.into();
        return Some(t);
    }
    let r = library(&v, env);
    t.path = r.path;
    t.remote = r.remote;
    t.missing = r.missing;
    t.linked_before = r.linked_before;
    if !r.skip.is_empty() {
        t.skip = r.skip;
    }
    Some(t)
}

/// The InprocServer32 (or LocalServer32) of `clsid`: the user's classes first, then
/// the 32-bit view when the host is 32-bit, then the machine's.
fn registered(
    clsid: &str,
    user_sid: &str,
    wow: bool,
    local: bool,
    vars: &BTreeMap<String, String>,
) -> String {
    let sub = if local {
        r"\LocalServer32"
    } else {
        r"\InprocServer32"
    };
    let mut places: Vec<(HKEY, String)> = Vec::new();
    if !user_sid.is_empty() && !user_sid.contains(['\\', '/']) {
        places.push((
            HKEY_USERS,
            format!(r"{user_sid}_Classes\CLSID\{clsid}{sub}"),
        ));
        places.push((
            HKEY_USERS,
            format!(r"{user_sid}\Software\Classes\CLSID\{clsid}{sub}"),
        ));
    }
    if wow {
        places.push((
            HKEY_LOCAL_MACHINE,
            format!(r"SOFTWARE\WOW6432Node\Classes\CLSID\{clsid}{sub}"),
        ));
    }
    places.push((
        HKEY_LOCAL_MACHINE,
        format!(r"SOFTWARE\Classes\CLSID\{clsid}{sub}"),
    ));
    for (root, path) in places {
        let Ok(k) = Key::open(root, &path, KEY_QUERY_VALUE) else {
            continue;
        };
        let Ok((v, _)) = k.get_string_value("") else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        return crate::sysenv::expand(v, vars).unwrap_or_else(|| v.to_string());
    }
    String::new()
}

// ---- hosts ----

fn rundll32(cmd: &str, env: &Env) -> Option<Target> {
    let r = rest(cmd);
    if r.is_empty() {
        return None;
    }
    let (first, after_first) = next_arg(r).unwrap_or_default();
    if ["-sta", "-localserver", "/sta", "/localserver"]
        .iter()
        .any(|f| first.eq_ignore_ascii_case(f))
    {
        let c = next_arg(after_first).map(|(a, _)| a).unwrap_or_default();
        let local = first.to_lowercase().ends_with("localserver");
        return com(c.trim_matches(','), local, env);
    }
    let (dll, after) = if let Some(q) = r.strip_prefix('"') {
        match q.find('"') {
            Some(j) => (&q[..j], &q[j + 1..]),
            None => (q, ""),
        }
    } else {
        match r.find([',', ' ', '\t']) {
            Some(i) => (&r[..i], &r[i..]),
            None => (r, ""),
        }
    };
    if dll.trim().is_empty() {
        return None;
    }
    let mut after = after.trim_start_matches(BLANK);
    if let Some(a) = after.strip_prefix(',') {
        after = a.trim_start_matches(BLANK);
    }
    let (entry, entry_args) = match after.find(BLANK) {
        Some(i) => (&after[..i], after[i..].trim_start_matches(BLANK)),
        None => (after, ""),
    };
    let entry = entry.trim_matches(['"', ',']);
    let lentry = entry.to_lowercase();
    if lentry == "runhtmlapplication" || code_scheme(&scheme(dll)) {
        let s = match cmd.to_lowercase().find("runhtmlapplication") {
            Some(k) => cmd.get(k + 18..).unwrap_or(""),
            None => cmd,
        };
        return Some(code(
            inline(s.trim_start_matches([' ', '"'])),
            MSHTA_VIA.into(),
        ));
    }
    let mut t = with_file("dll", library(dll, env));
    t.entry = entry.to_string();
    if t.remote || t.missing || !t.skip.is_empty() || !in_windows(&t.path, env) {
        return Some(t);
    }
    // A Windows DLL made to load or open something else.
    let via = format!("{},{entry}", base_name(&t.path));
    let a1 = next_arg(entry_args).map(|(a, _)| a).unwrap_or_default();
    let a1 = a1.trim_matches(',');
    match lentry.as_str() {
        "control_rundll" | "control_rundllasuser" | "control_rundllnofallback" => {
            let cpl = a1.split(',').next().unwrap_or("");
            if cpl.is_empty() {
                return Some(t);
            }
            let mut c = with_file("cpl", library(cpl, env));
            c.via = via;
            return Some(c);
        }
        "registerocx"
            if ["advpack.dll", "ieadvpack.dll"]
                .iter()
                .any(|d| base_name(&t.path).eq_ignore_ascii_case(d)) =>
        {
            if a1.is_empty() {
                return Some(t);
            }
            let mut d = with_file("dll", library(a1, env));
            d.via = via;
            return Some(d);
        }
        "shellexec_rundll"
        | "shellexec_rundllw"
        | "fileprotocolhandler"
        | "openurl"
        | "openurla"
        | "routethecall"
        | "launchapplication"
        | "launchinfsection"
        | "launchinfsectionex"
        | "installhinfsection"
        | "installscreensaver" => {}
        _ => return Some(t),
    }
    if a1.is_empty() {
        return Some(t);
    }
    if url_scheme(&scheme(a1)) {
        return Some(url(a1, via));
    }
    let mut f = with_file("file", file(a1, env));
    f.via = via;
    Some(f)
}

fn regsvr32(cmd: &str, env: &Env) -> Option<Target> {
    let mut dll = String::new();
    let mut inst = String::new();
    for a in args(rest(cmd), 64) {
        if a.is_empty() {
            continue;
        }
        if a.starts_with(['/', '-']) {
            if a[1..].to_lowercase().starts_with("i:") {
                inst = a[3..].to_string();
            }
        } else if dll.is_empty() {
            dll = a;
        }
    }
    if dll.is_empty() {
        return None;
    }
    let t = with_file("dll", library(&dll, env));
    if inst.is_empty() || t.remote || t.missing || !t.skip.is_empty() || !in_windows(&t.path, env) {
        return Some(t);
    }
    // `regsvr32 /i:<x> scrobj.dll`: the Windows DLL runs what /i: names.
    let via = base_name(&t.path).to_string();
    let sc = scheme(&inst);
    if url_scheme(&sc) {
        return Some(url(&inst, via));
    }
    if code_scheme(&sc) {
        return Some(code(inline(&inst), via));
    }
    let mut s = with_file("script", file(&inst, env));
    s.via = via;
    Some(s)
}

fn mshta(cmd: &str, env: &Env) -> Option<Target> {
    let r = rest(cmd);
    let (a, _) = next_arg(r)?;
    if a.is_empty() {
        return None;
    }
    let sc = scheme(&a);
    if code_scheme(&sc) {
        return Some(code(
            inline(r.trim_start_matches([' ', '"'])),
            String::new(),
        ));
    }
    if url_scheme(&sc) {
        return Some(url(&a, String::new()));
    }
    if a.starts_with('{') {
        return com(&a, false, env);
    }
    let mut p = a.as_str();
    p = p.strip_prefix("file:///").unwrap_or(p);
    p = p.strip_prefix("file://").unwrap_or(p);
    Some(with_file("script", file(p, env)))
}

fn wscript(cmd: &str, env: &Env) -> Option<Target> {
    let a = args(rest(cmd), 64)
        .into_iter()
        .find(|a| !a.is_empty() && !a.starts_with("//"))?;
    Some(with_file("script", file(&a, env)))
}

fn powershell(cmd: &str, env: &Env, pwsh: bool) -> Option<Target> {
    let a = args(rest(cmd), 128);
    let mut i = 0;
    while i < a.len() {
        let x = &a[i];
        if x.is_empty() {
            i += 1;
            continue;
        }
        if !DASHES.chars().any(|d| x.starts_with(d)) {
            // The first positional argument.
            if pwsh {
                return ps_file(x, env);
            }
            let mut x = x.as_str();
            if (x == "&" || x == ".") && i + 1 < a.len() {
                x = &a[i + 1];
            }
            let s = x.trim_matches(['\'', '"']);
            if s.to_lowercase().ends_with(".ps1") {
                return ps_file(s, env);
            }
            return None;
        }
        let p = x.trim_start_matches(|c| DASHES.contains(c)).to_lowercase();
        let p = match p.find(':') {
            Some(k) => p[..k].to_string(),
            None => p,
        };
        if p.is_empty() {
            i += 1;
            continue;
        }
        if p == "f" || ps_param(&p, "file") {
            return a.get(i + 1).and_then(|v| ps_file(v, env));
        }
        if p == "e" || p == "ec" || ps_param(&p, "encodedcommand") {
            let v = a.get(i + 1)?;
            return Some(code(inline(&decode_ps(v)), String::new()));
        }
        if p == "c" || ps_param(&p, "command") || p == "cwa" || ps_param(&p, "commandwithargs") {
            // The code is right there on the command line.
            return None;
        }
        if ps_takes_value(&p) {
            i += 1;
        }
        i += 1;
    }
    None
}

/// `p` abbreviates `name` (at least 2 characters).
fn ps_param(p: &str, name: &str) -> bool {
    p.len() >= 2 && name.starts_with(p)
}

fn ps_file(s: &str, env: &Env) -> Option<Target> {
    if s.is_empty() || s == "-" {
        return None;
    }
    Some(with_file("script", file(s, env)))
}

/// PowerShell parameters that take a value, with the shortest prefix each accepts.
const PS_VALUE: [(&str, usize); 12] = [
    ("executionpolicy", 2),
    ("windowstyle", 1),
    ("version", 1),
    ("psconsolefile", 2),
    ("outputformat", 1),
    ("inputformat", 2),
    ("configurationname", 4),
    ("workingdirectory", 2),
    ("settingsfile", 2),
    ("custompipename", 2),
    ("configurationfile", 14),
    ("encodedarguments", 8),
];

fn ps_takes_value(p: &str) -> bool {
    PS_VALUE
        .iter()
        .any(|(name, min)| *min <= p.len() && name.starts_with(p))
        || matches!(p, "ep" | "ex" | "wd" | "of" | "if")
}

/// `-EncodedCommand`'s base64 UTF-16LE, or `s` when it isn't that.
fn decode_ps(s: &str) -> String {
    use base64::engine::DecodePaddingMode;
    use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
    let mut n = s.len().min(MAX_ENCODED);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    let s = &s[..n];
    // Go's StdEncoding/RawStdEncoding accept non-zero trailing bits.
    let cfg = GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true);
    let std = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        cfg.with_decode_padding_mode(DecodePaddingMode::RequireCanonical),
    );
    let raw = GeneralPurpose::new(
        &base64::alphabet::STANDARD,
        cfg.with_decode_padding_mode(DecodePaddingMode::RequireNone),
    );
    // shortcut: Go also skips \r and \n inside the base64; rare on a command line.
    let b = match std.decode(s) {
        Ok(b) => b,
        Err(_) => match raw.decode(s.trim_end_matches('=')) {
            Ok(b) => b,
            Err(_) => return s.to_string(),
        },
    };
    let u: Vec<u16> = b
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    String::from_utf16_lossy(&u)
}

// ---- the machine ----

/// The folders of `user_sid`'s profile, from its ProfileList entry.
fn user_vars(user_sid: &str, vars: &BTreeMap<String, String>) -> Option<BTreeMap<String, String>> {
    if user_sid.is_empty() || user_sid.contains(['\\', '/']) {
        return None;
    }
    let k = Key::open(
        HKEY_LOCAL_MACHINE,
        &format!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{user_sid}"),
        KEY_QUERY_VALUE,
    )
    .ok()?;
    let (v, _) = k.get_string_value("ProfileImagePath").ok()?;
    let p = crate::sysenv::expand(&v, vars)?;
    if p.len() < 3 || p.as_bytes()[1] != b':' {
        return None;
    }
    let local = crate::paths::join(&[&p, r"AppData\Local"]);
    let temp = crate::paths::join(&[&local, "Temp"]);
    Some(BTreeMap::from([
        (
            "APPDATA".into(),
            crate::paths::join(&[&p, r"AppData\Roaming"]),
        ),
        ("TEMP".into(), temp.clone()),
        ("TMP".into(), temp),
        ("LOCALAPPDATA".into(), local),
        ("HOMEPATH".into(), p[2..].to_string()),
        ("HOMEDRIVE".into(), p[..2].to_string()),
        ("USERPROFILE".into(), p),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(files: &'static [&'static str]) -> Env {
        Env {
            windir: r"C:\Windows".into(),
            system: r"C:\Windows\System32".into(),
            cwd: r"C:\Users\u\Downloads".into(),
            path: vec![r"C:\Tools".into()],
            exists: Some(Box::new(move |p: &str| {
                (
                    files.iter().any(|f| f.eq_ignore_ascii_case(p)),
                    String::new(),
                )
            })),
            registered: None,
        }
    }

    #[test]
    fn next_arg_follows_windows_rules() {
        assert_eq!(next_arg(r#"  "a b" c"#), Some(("a b".into(), " c")));
        assert_eq!(next_arg(r#"a\\\"b"#), Some((r#"a\"b"#.into(), "")));
        assert_eq!(next_arg(r#"a\\"b c""#), Some((r"a\b c".into(), "")));
        assert_eq!(next_arg(r"a\b"), Some((r"a\b".into(), "")));
        assert_eq!(next_arg(r#""a""b""#), Some((r#"a"b"#.into(), "")));
        assert_eq!(next_arg("   "), None);
        assert_eq!(args("a b c", 2), vec!["a", "b"]);
    }

    #[test]
    fn rest_and_scheme() {
        assert_eq!(rest(r#""C:\x y\r.exe"  a b"#), "a b");
        assert_eq!(rest("rundll32 a,b"), "a,b");
        assert_eq!(rest("rundll32"), "");
        assert_eq!(scheme(r#" "JavaScript:alert(1)"#), "javascript");
        assert_eq!(scheme(r"C:\x"), "");
        assert_eq!(scheme("ht tp://x"), "");
    }

    #[test]
    fn clean_and_local() {
        assert_eq!(clean(r"C:\a\.\b\..\c\x.dll. "), r"C:\a\c\x.dll");
        assert_eq!(local(r"\\?\C:\a\b"), (r"C:\a\b".into(), false));
        assert_eq!(local(r"\\srv\share\x"), (r"\\srv\share\x".into(), true));
        assert_eq!(local(r"\\?\UNC\srv\x"), (r"\\?\UNC\srv\x".into(), true));
    }

    #[test]
    fn rundll32_dll_and_entry() {
        let e = env(&[r"C:\Users\u\Downloads\evil.dll"]);
        let t = find(
            r"C:\Windows\System32\rundll32.exe",
            "rundll32.exe evil,Start x",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "dll");
        assert_eq!(t.path, r"C:\Users\u\Downloads\evil.dll");
        assert_eq!(t.entry, "Start");
        assert!(!t.missing && !t.unchecked);

        let t = find("rundll32.exe", r#"rundll32 "C:\nope\x.dll",#1"#, &e).unwrap();
        assert!(t.missing);
        assert_eq!(t.entry, "#1");
    }

    #[test]
    fn rundll32_launchers() {
        let e = env(&[
            r"C:\Windows\System32\shell32.dll",
            r"C:\Windows\System32\url.dll",
            r"C:\Users\u\Downloads\a.exe",
        ]);
        let t = find(
            "rundll32.exe",
            "rundll32.exe url.dll,FileProtocolHandler a.exe",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "file");
        assert_eq!(t.path, r"C:\Users\u\Downloads\a.exe");
        assert_eq!(t.via, "url.dll,FileProtocolHandler");

        let t = find(
            "rundll32.exe",
            "rundll32 shell32.dll,ShellExec_RunDLL https://x.test/a",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "url");
        assert_eq!(t.path, "https://x.test/a");

        let t = find(
            "rundll32.exe",
            r#"rundll32.exe javascript:"\..\mshtml,RunHTMLApplication ";alert(1)"#,
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "code");
        assert_eq!(t.via, MSHTA_VIA);
        assert_eq!(t.code, ";alert(1)");
    }

    #[test]
    fn rundll32_com() {
        let mut e = env(&[r"C:\Tools\srv.dll"]);
        e.registered = Some(Box::new(|c: &str, local: bool| {
            assert!(!local);
            assert_eq!(c, "{00000000-0000-0000-0000-000000000001}");
            r#""srv.dll""#.into()
        }));
        let t = find(
            "rundll32.exe",
            "rundll32.exe -sta {00000000-0000-0000-0000-000000000001}",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "com");
        assert_eq!(t.path, r"C:\Tools\srv.dll");
        assert_eq!(t.clsid, "{00000000-0000-0000-0000-000000000001}");

        e.registered = Some(Box::new(|_: &str, _: bool| r"%APPDATA%\x.dll".into()));
        let t = com("{00000000-0000-0000-0000-000000000001}", false, &e).unwrap();
        assert_eq!(t.skip, SKIP_USER_FOLDER);
        assert!(clsid_like("{0123abcd-0000-0000-0000-00000000000F}"));
        assert!(!clsid_like("{0123abcd-0000-0000-0000_00000000000F}"));
    }

    #[test]
    fn library_order_and_linked_before() {
        let skipper = Env {
            exists: Some(Box::new(|p: &str| {
                if p.starts_with(r"C:\Tools") {
                    (false, "busy".into())
                } else {
                    (p.eq_ignore_ascii_case(r"C:\More\x.dll"), String::new())
                }
            })),
            path: vec![r"C:\Tools".into(), r"C:\More".into()],
            ..env(&[])
        };
        let r = library("x", &skipper);
        assert_eq!(r.path, r"C:\More\x.dll");
        assert_eq!(r.linked_before, r"C:\Tools");

        let r = library("nothere", &env(&[]));
        assert_eq!(r.path, "nothere.dll");
        assert!(r.missing);
        let r = library("x.", &env(&[]));
        assert_eq!(r.path, "x");
    }

    #[test]
    fn regsvr32_squiblydoo() {
        let e = env(&[r"C:\Windows\System32\scrobj.dll"]);
        let t = find(
            "regsvr32.exe",
            "regsvr32 /s /n /u /i:http://x.test/a.sct scrobj.dll",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "url");
        assert_eq!(t.path, "http://x.test/a.sct");
        assert_eq!(t.via, "scrobj.dll");

        let t = find("regsvr32.exe", "regsvr32 /s mine.dll", &e).unwrap();
        assert_eq!(t.kind, "dll");
        assert!(t.missing);
    }

    #[test]
    fn powershell_forms() {
        let e = env(&[r"C:\Users\u\Downloads\a.ps1"]);
        let t = find(
            "powershell.exe",
            "powershell -NoP -ep Bypass -File a.ps1",
            &e,
        )
        .unwrap();
        assert_eq!(t.kind, "script");
        assert_eq!(t.path, r"C:\Users\u\Downloads\a.ps1");

        let enc = base64::engine::general_purpose::STANDARD.encode(
            "echo hi"
                .encode_utf16()
                .flat_map(u16::to_le_bytes)
                .collect::<Vec<u8>>(),
        );
        let t = find("powershell.exe", &format!("powershell -enc {enc}"), &e).unwrap();
        assert_eq!((t.kind.as_str(), t.code.as_str()), ("code", "echo hi"));

        assert!(find("powershell.exe", "powershell -c whoami", &e).is_none());
        let t = find("powershell.exe", "powershell & 'a.ps1'", &e).unwrap();
        assert_eq!(t.path, r"C:\Users\u\Downloads\a.ps1");
        let t = find("pwsh.exe", "pwsh a.ps1", &e).unwrap();
        assert_eq!(t.kind, "script");
    }

    #[test]
    fn mshta_and_wscript() {
        let e = env(&[]);
        let t = find("mshta.exe", "mshta https://x.test/a.hta", &e).unwrap();
        assert_eq!(
            (t.kind.as_str(), t.path.as_str()),
            ("url", "https://x.test/a.hta")
        );
        let t = find("mshta.exe", r#"mshta "vbscript:Execute(x)""#, &e).unwrap();
        assert_eq!(t.code, r#"vbscript:Execute(x)""#);
        let t = find("mshta.exe", "mshta file:///C:/a/b.hta", &e).unwrap();
        assert_eq!(t.path, r"C:\a\b.hta");
        let t = find("wscript.exe", "wscript //B //nologo s.vbs", &e).unwrap();
        assert_eq!(t.path, r"C:\Users\u\Downloads\s.vbs");
        assert!(find("notepad.exe", "notepad x", &e).is_none());
    }

    #[test]
    fn unchecked_without_exists_and_clipping() {
        let e = Env {
            exists: None,
            ..env(&[])
        };
        let t = find("wscript.exe", "wscript s.js", &e).unwrap();
        assert!(t.unchecked && !t.missing);
        assert_eq!(inline(&"é".repeat(500)).chars().count(), 201);
        let mut s = "x".repeat(2000);
        clip(&mut s, MAX_FIELD);
        assert_eq!(s.len(), MAX_FIELD);
    }

    #[test]
    fn file_resolution() {
        let e = Env {
            exists: None,
            ..env(&[])
        };
        assert_eq!(file(r"\x\y", &e).path, r"C:\x\y");
        assert_eq!(file(r"C:y", &e).path, r"C:\Users\u\Downloads\y");
        assert_eq!(file(r"D:y", &e).path, r"D:\y");
        let r = file(r"\\srv\s\x", &e);
        assert!(r.remote);
        assert!(file("  ", &e).missing);
    }

    #[test]
    fn host_names() {
        assert!(host(r"C:\Windows\SysWOW64\RUNDLL32.EXE"));
        assert!(!host("cmd.exe"));
    }
}
