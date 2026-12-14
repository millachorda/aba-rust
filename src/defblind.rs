//! Go: closed package `internal/defblind` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Watches for programs that blind Microsoft Defender (exclusions, switched-off
//! protections, policy values) or that plant a program in a Chromium browser's
//! install folder to get past App-Bound Encryption, names the program that did
//! it from the Security log or the WMI activity log, and can undo the change.

use std::collections::{BTreeMap, HashMap};
use std::ffi::c_void;
use std::fmt;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::Duration;

use anyhow::{Result, anyhow, bail};
use chrono::{DateTime, Local};
use windows::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_OLD_NAME, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE, FILE_NOTIFY_INFORMATION, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW, OPEN_EXISTING,
    ReadDirectoryChangesW,
};
use windows::Win32::System::IO::CancelIoEx;
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{
    HKEY_LOCAL_MACHINE, KEY_NOTIFY, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY,
    REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME, REG_NOTIFY_THREAD_AGNOSTIC, RegEnumValueW,
    RegNotifyChangeKeyValue,
};
use windows::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows::core::{HSTRING, PCSTR, PCWSTR, PWSTR};

use crate::provenance::{self, Provenance};
use crate::regkey::{self, Key};
use crate::{evtlog, gofs, paths};

/// Go's `type Kind string`.
pub type Kind = &'static str;

pub const KIND_BROWSER_FILE: Kind = "browser-file";
pub const KIND_EXCLUSION: Kind = "exclusion";
pub const KIND_PROTECTION: Kind = "protection";
pub const KIND_ABE: Kind = "abe";

/// One change that blinds Defender or a browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub kind: Kind,
    pub at: DateTime<Local>,
    /// Identifies the change, so the same one isn't reported twice.
    pub key: String,
    pub target: String,
    pub what: String,
    pub setting: String,
    pub blocked: bool,
    pub policy: bool,
    pub exclusion_type: String,
    pub browser: String,
    pub signature: String,
}

impl Change {
    fn new(kind: Kind, at: DateTime<Local>) -> Change {
        Change {
            kind,
            at,
            key: String::new(),
            target: String::new(),
            what: String::new(),
            setting: String::new(),
            blocked: false,
            policy: false,
            exclusion_type: String::new(),
            browser: String::new(),
            signature: String::new(),
        }
    }

    /// Only a stealer has a reason to do these.
    pub fn strong(&self) -> bool {
        self.kind == KIND_ABE || self.kind == KIND_BROWSER_FILE
    }
}

/// A program a log names as having written something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Writer {
    pub at: DateTime<Local>,
    pub pid: u32,
    pub created: i64,
    pub image: String,
    pub object: String,
    pub how: String,
}

/// Recent writers, newest last.
#[derive(Default)]
pub struct Writers {
    list: Mutex<Vec<Writer>>,
}

/// Go's `func() (string, error)`.
pub type UndoFn = Arc<dyn Fn() -> Result<String> + Send + Sync>;

/// A change and who made it.
#[derive(Clone)]
pub struct Found {
    pub change: Change,
    pub writer: Writer,
    pub known: bool,
    pub undo: Option<UndoFn>,
}

impl fmt::Debug for Found {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Found")
            .field("change", &self.change)
            .field("writer", &self.writer)
            .field("known", &self.known)
            .field("undo", &self.undo.is_some())
            .finish()
    }
}

/// A Chromium browser with App-Bound Encryption.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    pub name: &'static str,
    pub policy: &'static str,
    pub signer: &'static str,
    pub also: &'static [&'static str],
    pub dirs: &'static [&'static str],
}

pub static BROWSERS: [Browser; 3] = [
    Browser {
        name: "Chrome",
        policy: r"SOFTWARE\Policies\Google\Chrome",
        signer: "Google LLC",
        also: &[],
        dirs: &[
            r"%ProgramFiles%\Google\Chrome\Application",
            r"%ProgramFiles(x86)%\Google\Chrome\Application",
        ],
    },
    Browser {
        name: "Edge",
        policy: r"SOFTWARE\Policies\Microsoft\Edge",
        signer: "Microsoft Corporation",
        also: &["Google LLC"],
        dirs: &[
            r"%ProgramFiles(x86)%\Microsoft\Edge\Application",
            r"%ProgramFiles%\Microsoft\Edge\Application",
        ],
    },
    Browser {
        name: "Brave",
        policy: r"SOFTWARE\Policies\BraveSoftware\Brave",
        signer: "Brave Software, Inc.",
        also: &[],
        dirs: &[
            r"%ProgramFiles%\BraveSoftware\Brave-Browser\Application",
            r"%ProgramFiles(x86)%\BraveSoftware\Brave-Browser\Application",
        ],
    },
];

/// The Defender policy keys watched (under HKLM).
pub static WATCHED: [&str; 7] = [
    r"SOFTWARE\Policies\Microsoft\Windows Defender",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Spynet",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Processes",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Extensions",
    r"SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\IpAddresses",
];

const ABE_VALUE: &str = "ApplicationBoundEncryptionEnabled";
const LOG_PREFIX: &str = "defender watch: ";

fn excl_what(t: &str) -> Option<&'static str> {
    Some(match t {
        "paths" => "the folder or file",
        "processes" => "the program",
        "extensions" => "files ending in",
        "ipaddresses" => "the network address",
        _ => return None,
    })
}

fn excl_type(t: &str) -> &'static str {
    match t {
        "paths" => "Path",
        "processes" => "Process",
        "extensions" => "Extension",
        "ipaddresses" => "IpAddress",
        _ => "",
    }
}

/// A protection setting: what it guards, and the value that switches it off.
fn setting(name: &str) -> Option<(&'static str, i64)> {
    Some(match name {
        "disablerealtimemonitoring" => ("real-time protection", 1),
        "disablebehaviormonitoring" => ("behaviour monitoring", 1),
        "disableioavprotection" => ("the scanning of downloads and attachments", 1),
        "disableonaccessprotection" => ("on-access scanning", 1),
        "disablescanonrealtimeenable" => ("the scan of files as they open", 1),
        "disablescriptscanning" => ("script scanning", 1),
        "disableantispyware" | "disableantivirus" => ("Microsoft Defender Antivirus", 1),
        "spynetreporting" | "mapsreporting" => ("cloud-delivered protection", 0),
        _ => return None,
    })
}

fn has_prefix_fold(s: &str, prefix: &str) -> bool {
    s.len() >= prefix.len()
        && s.is_char_boundary(prefix.len())
        && s[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// Starts with "MZ".
pub fn is_program(path: &str) -> bool {
    let Ok(mut f) = std::fs::File::open(path) else {
        return false;
    };
    let mut b = [0u8; 2];
    f.read_exact(&mut b).is_ok() && &b == b"MZ"
}

impl Browser {
    /// Signed by the browser's maker (or Microsoft, or one it also ships).
    pub fn vouched(&self, p: &Provenance) -> bool {
        if !p.valid {
            return false;
        }
        let s = p.signer.to_lowercase();
        std::iter::once(self.signer)
            .chain(std::iter::once("microsoft"))
            .chain(self.also.iter().copied())
            .any(|n| s.contains(&n.to_lowercase()))
    }
}

/// A program that isn't the browser's own, in the browser's install folder.
pub fn browser_file(path: &str, at: DateTime<Local>, b: &Browser, p: &Provenance) -> Change {
    let n = b.name;
    let mut c = Change::new(KIND_BROWSER_FILE, at);
    c.key = format!("file {}", path.to_lowercase());
    c.target = path.to_string();
    c.what = format!(
        "put a program that isn't {n}'s into {n}'s install folder ({}): that's how stealers get past {n}'s App-Bound Encryption, which lets only programs in that folder decrypt its saved passwords and cookies",
        gofs::base(path)
    );
    c.setting = path.to_string();
    c.browser = n.to_string();
    c.signature = p.to_string();
    c
}

/// The browser whose install folder `path` is in, and that folder.
pub fn browser_of(path: &str, expand: impl Fn(&str) -> String) -> Option<(Browser, String)> {
    let p = paths::clean_lexical(path).to_lowercase();
    for b in &BROWSERS {
        for d in b.dirs {
            let e = paths::clean_lexical(&expand(d)).to_lowercase();
            if e.is_empty() || e == "." {
                continue;
            }
            if p.starts_with(&format!("{e}\\")) || p.starts_with(&format!("{e}/")) {
                return Some((b.clone(), expand(d)));
            }
        }
    }
    None
}

fn exclusion_change(
    typ: &str,
    value: &str,
    key: &str,
    policy: bool,
    at: DateTime<Local>,
) -> Option<Change> {
    let t = typ.to_lowercase();
    let what = excl_what(&t)?;
    if value.trim().is_empty() {
        return None;
    }
    let mut desc = format!("added a Defender exclusion for {what} {value}");
    if t == "extensions" {
        desc = format!(
            "added a Defender exclusion for {what} .{}",
            value.strip_prefix('.').unwrap_or(value)
        );
    }
    if policy {
        desc.push_str(" (as a policy)");
    }
    let mut c = Change::new(KIND_EXCLUSION, at);
    c.key = format!("exclusion {t} {}", value.to_lowercase());
    c.target = value.to_string();
    c.what = desc;
    c.setting = key.to_string();
    c.policy = policy;
    c.exclusion_type = excl_type(&t).to_string();
    Some(c)
}

fn protection_change(
    name: &str,
    value: i64,
    setting_path: &str,
    policy: bool,
    blocked: bool,
    at: DateTime<Local>,
) -> Option<Change> {
    let (what, off) = setting(&name.to_lowercase())?;
    if !blocked && value >= 0 && value != off {
        return None;
    }
    let whose = if what.starts_with("Microsoft") {
        String::new()
    } else {
        "Defender's ".to_string()
    };
    let mut desc = format!("switched off {whose}{what}");
    if policy {
        desc.push_str(" (as a policy)");
    }
    if blocked {
        desc = format!("tried to switch off {whose}{what}; Tamper Protection blocked it");
    }
    let mut c = Change::new(KIND_PROTECTION, at);
    c.key = if policy {
        format!("policy {}", setting_path.to_lowercase())
    } else {
        format!("protection {}", name.to_lowercase())
    };
    c.target = what.to_string();
    c.what = desc;
    c.setting = setting_path.to_string();
    c.blocked = blocked;
    c.policy = policy;
    Some(c)
}

/// Reads a Defender 5007 (setting changed) or 5013 (Tamper Protection blocked
/// a change) event.
pub fn parse_defender(xml: &str) -> Vec<Change> {
    let Ok(doc) = roxmltree::Document::parse(xml) else {
        return Vec::new();
    };
    let root = doc.root_element();
    fn kid<'a, 'i>(n: roxmltree::Node<'a, 'i>, name: &str) -> Option<roxmltree::Node<'a, 'i>> {
        n.children()
            .find(|c| c.is_element() && c.tag_name().name() == name)
    }
    let sys = kid(root, "System");
    let id: i64 = sys
        .and_then(|s| kid(s, "EventID"))
        .and_then(|e| e.text())
        .and_then(|t| t.trim().parse().ok())
        .unwrap_or(0);
    let at = sys
        .and_then(|s| kid(s, "TimeCreated"))
        .and_then(|t| t.attribute("SystemTime"))
        .and_then(|t| DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.with_timezone(&Local))
        .unwrap_or_else(Local::now);
    let mut data = HashMap::new();
    if let Some(ed) = kid(root, "EventData") {
        for d in ed
            .children()
            .filter(|c| c.is_element() && c.tag_name().name() == "Data")
        {
            let v: String = d
                .descendants()
                .filter(|n| n.is_text())
                .filter_map(|n| n.text())
                .collect();
            data.insert(
                d.attribute("Name").unwrap_or("").to_string(),
                v.trim().to_string(),
            );
        }
    }
    let get = |k: &str| data.get(k).map(String::as_str).unwrap_or("");
    let c = match id {
        5013 => split_setting(get("Value")).and_then(|(k, v)| setting_change(&k, &v, true, at)),
        5007 => {
            let Some((nk, nv)) = split_setting(get("New Value")) else {
                return Vec::new();
            };
            if let Some((ok, ov)) = split_setting(get("Old Value"))
                && ok.eq_ignore_ascii_case(&nk)
                && ov == nv
            {
                return Vec::new();
            }
            setting_change(&nk, &nv, false, at)
        }
        _ => None,
    };
    c.into_iter().collect()
}

fn split_setting(s: &str) -> Option<(String, String)> {
    let i = s.rfind(" = ").filter(|&i| i > 0)?;
    Some((s[..i].trim().to_string(), s[i + 3..].trim().to_string()))
}

fn setting_change(key: &str, val: &str, blocked: bool, at: DateTime<Local>) -> Option<Change> {
    let lk = key.to_lowercase();
    let pol = lk.contains(r"\policies\");
    if let Some(ex) = lk.find(r"\exclusions\") {
        if blocked {
            return None;
        }
        let (typ, name) = key.get(ex + 12..)?.split_once('\\')?;
        return exclusion_change(typ, name, key, pol, at);
    }
    let name = key.rsplit('\\').next().unwrap_or(key);
    let fixed = val.replace('(', " (");
    let mut v = -1i64;
    if let Some(f) = fixed.split_whitespace().next() {
        let s = f.to_lowercase();
        let s = s.strip_prefix("0x").unwrap_or(&s);
        if let Ok(n) = i64::from_str_radix(s, 16) {
            v = n;
        }
    }
    if blocked {
        if val.to_lowercase().contains("not applicable") && v >= 0 {
            let mut c = protection_change(name, v, key, pol, false, at)?;
            c.blocked = true;
            c.what = format!(
                "{}; Tamper Protection ignored it",
                c.what.replacen("switched off", "tried to switch off", 1)
            );
            return Some(c);
        }
        return protection_change(name, v, key, pol, true, at);
    }
    protection_change(name, v, key, pol, false, at)
}

/// Go's `hr`: a failed HRESULT as an error.
fn hr(what: &str, h: i32) -> Result<()> {
    if h >= 0 {
        Ok(())
    } else {
        bail!("{what}: 0x{:08X}", h as u32)
    }
}

/// One `MSFT_MpPreference` method parameter.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MpValue {
    Strings(Vec<String>),
    Boolean(bool),
    Byte(u8),
}

const RPC_E_CHANGED_MODE: i32 = 0x8001_0106_u32 as i32;
const VT_BOOL: u16 = 0xb;
const VT_UI1: u16 = 0x11;
const VT_BSTR: u16 = 8;
const VT_ARRAY_BSTR: u16 = 0x2008;
const MP_CLASS: &str = "MSFT_MpPreference";

type Hr = i32;

/// The ole32/oleaut32 calls, found at run time like Go's `LazyDLL`.
struct Ole {
    co_initialize_ex: unsafe extern "system" fn(*const c_void, u32) -> Hr,
    co_uninitialize: unsafe extern "system" fn(),
    co_create_instance: unsafe extern "system" fn(
        *const windows::core::GUID,
        *mut c_void,
        u32,
        *const windows::core::GUID,
        *mut *mut c_void,
    ) -> Hr,
    co_set_proxy_blanket: unsafe extern "system" fn(
        *mut c_void,
        u32,
        u32,
        *const u16,
        u32,
        u32,
        *const c_void,
        u32,
    ) -> Hr,
    sys_alloc_string: unsafe extern "system" fn(*const u16) -> *mut u16,
    sys_free_string: unsafe extern "system" fn(*mut u16),
    safe_array_create_vector: unsafe extern "system" fn(u16, i32, u32) -> *mut c_void,
    safe_array_put_element: unsafe extern "system" fn(*mut c_void, *const i32, *mut c_void) -> Hr,
    variant_clear: unsafe extern "system" fn(*mut Variant) -> Hr,
}

fn ole() -> Result<&'static Ole> {
    static OLE: OnceLock<std::result::Result<Ole, String>> = OnceLock::new();
    OLE.get_or_init(|| load_ole().map_err(|e| e.to_string()))
        .as_ref()
        .map_err(|e| anyhow!("{e}"))
}

fn load_ole() -> Result<Ole> {
    fn proc(dll: &str, name: &str) -> Result<usize> {
        // SAFETY: a system DLL by name; the handle is kept for the process' life.
        let h = unsafe { LoadLibraryW(&HSTRING::from(dll)) }?;
        let c = format!("{name}\0");
        // SAFETY: c is NUL-terminated.
        let p = unsafe { GetProcAddress(h, PCSTR(c.as_ptr())) }
            .ok_or_else(|| anyhow!("{dll}: no {name}"))?;
        Ok(p as usize)
    }
    // SAFETY: each address is the named export, whose signature the field spells.
    unsafe {
        Ok(Ole {
            co_initialize_ex: fnp(proc("ole32.dll", "CoInitializeEx")?),
            co_uninitialize: fnp(proc("ole32.dll", "CoUninitialize")?),
            co_create_instance: fnp(proc("ole32.dll", "CoCreateInstance")?),
            co_set_proxy_blanket: fnp(proc("ole32.dll", "CoSetProxyBlanket")?),
            sys_alloc_string: fnp(proc("oleaut32.dll", "SysAllocString")?),
            sys_free_string: fnp(proc("oleaut32.dll", "SysFreeString")?),
            safe_array_create_vector: fnp(proc("oleaut32.dll", "SafeArrayCreateVector")?),
            safe_array_put_element: fnp(proc("oleaut32.dll", "SafeArrayPutElement")?),
            variant_clear: fnp(proc("oleaut32.dll", "VariantClear")?),
        })
    }
}

/// A function pointer from its address.
///
/// # Safety
/// `p` must be a function of type `T` (a function pointer type).
unsafe fn fnp<T: Copy>(p: usize) -> T {
    // SAFETY: the caller guarantees p is a T.
    unsafe { std::mem::transmute_copy(&p) }
}

/// Go's `variant`: a VARIANT laid out by hand.
#[repr(C)]
#[derive(Default)]
struct Variant {
    vt: u16,
    r1: u16,
    r2: u16,
    r3: u16,
    val: usize,
    val2: usize,
}

/// Go's `comObject`: a raw interface pointer, released when dropped.
struct ComObject(*mut *const usize);

impl ComObject {
    /// The `i`th vtable slot.
    unsafe fn slot(&self, i: usize) -> usize {
        // SAFETY: the caller knows the interface has slot i.
        unsafe { *(*self.0).add(i) }
    }
    fn ptr(&self) -> *mut c_void {
        self.0.cast()
    }
}

impl Drop for ComObject {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: slot 2 is IUnknown::Release.
            unsafe {
                let f: unsafe extern "system" fn(*mut c_void) -> u32 = fnp(self.slot(2));
                f(self.ptr());
            }
        }
    }
}

/// A BSTR, freed when dropped.
struct Bstr<'a>(&'a Ole, *mut u16);

impl<'a> Bstr<'a> {
    fn new(o: &'a Ole, s: &str) -> Bstr<'a> {
        let w = wide(s);
        // SAFETY: w is NUL-terminated.
        Bstr(o, unsafe { (o.sys_alloc_string)(w.as_ptr()) })
    }
}

impl Drop for Bstr<'_> {
    fn drop(&mut self) {
        if !self.1.is_null() {
            // SAFETY: allocated by SysAllocString.
            unsafe { (self.0.sys_free_string)(self.1) }
        }
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

/// Calls `MSFT_MpPreference.<method>` (Defender's settings, through WMI) on a
/// thread of its own, as Go does on a locked OS thread.
pub fn mp_call(method: &str, args: BTreeMap<String, MpValue>) -> Result<()> {
    let m = method.to_string();
    std::thread::spawn(move || mp_call_on_thread(&m, &args))
        .join()
        .map_err(|_| anyhow!("{MP_CLASS}.{method}: the call panicked"))?
}

fn mp_call_on_thread(method: &str, args: &BTreeMap<String, MpValue>) -> Result<()> {
    let o = ole()?;
    // SAFETY: every call below is a COM call on interfaces obtained here, with
    // the slot numbers and signatures of IWbemLocator, IWbemServices and
    // IWbemClassObject.
    unsafe {
        let h = (o.co_initialize_ex)(std::ptr::null(), 0);
        let _uninit = if h != RPC_E_CHANGED_MODE {
            hr("CoInitializeEx", h)?;
            Some(Defer(|| (o.co_uninitialize)()))
        } else {
            None
        };

        let clsid = windows::core::GUID::from_u128(0x4590f811_1d3a_11d0_891f_00aa004b2e24);
        let iid = windows::core::GUID::from_u128(0xdc12a687_737f_11cf_884d_00aa004b2e24);
        let mut p = std::ptr::null_mut();
        hr(
            "CoCreateInstance(WbemLocator)",
            (o.co_create_instance)(&clsid, std::ptr::null_mut(), 1, &iid, &mut p),
        )?;
        let loc = ComObject(p.cast());

        let ns = Bstr::new(o, r"ROOT\Microsoft\Windows\Defender");
        let mut p = std::ptr::null_mut();
        type Connect = unsafe extern "system" fn(
            *mut c_void,
            *mut u16,
            *mut u16,
            *mut u16,
            *mut u16,
            i32,
            *mut u16,
            *mut c_void,
            *mut *mut c_void,
        ) -> Hr;
        let connect: Connect = fnp(loc.slot(3));
        let n = std::ptr::null_mut();
        hr(
            "ConnectServer",
            connect(loc.ptr(), ns.1, n, n, n, 0, n, std::ptr::null_mut(), &mut p),
        )?;
        let svc = ComObject(p.cast());
        hr(
            "CoSetProxyBlanket",
            (o.co_set_proxy_blanket)(
                svc.ptr(),
                10,
                0,
                std::ptr::null(),
                3,
                3,
                std::ptr::null(),
                0,
            ),
        )?;

        let class = Bstr::new(o, MP_CLASS);
        let mut p = std::ptr::null_mut();
        type GetObject = unsafe extern "system" fn(
            *mut c_void,
            *mut u16,
            i32,
            *mut c_void,
            *mut *mut c_void,
            *mut c_void,
        ) -> Hr;
        let get_object: GetObject = fnp(svc.slot(6));
        hr(
            &format!("GetObject({MP_CLASS})"),
            get_object(
                svc.ptr(),
                class.1,
                0,
                std::ptr::null_mut(),
                &mut p,
                std::ptr::null_mut(),
            ),
        )?;
        let cls = ComObject(p.cast());

        let wm = wide(method);
        let mut p = std::ptr::null_mut();
        type GetMethod = unsafe extern "system" fn(
            *mut c_void,
            *const u16,
            i32,
            *mut *mut c_void,
            *mut c_void,
        ) -> Hr;
        let get_method: GetMethod = fnp(cls.slot(19));
        hr(
            &format!("GetMethod({method})"),
            get_method(cls.ptr(), wm.as_ptr(), 0, &mut p, std::ptr::null_mut()),
        )?;
        let in_sig = (!p.is_null()).then(|| ComObject(p.cast()));

        let mut inst = None;
        if let Some(sig) = &in_sig {
            let mut p = std::ptr::null_mut();
            type Spawn = unsafe extern "system" fn(*mut c_void, i32, *mut *mut c_void) -> Hr;
            let spawn: Spawn = fnp(sig.slot(15));
            hr("SpawnInstance", spawn(sig.ptr(), 0, &mut p))?;
            let i = ComObject(p.cast());
            for (name, v) in args {
                let mut var = Variant::default();
                match v {
                    MpValue::Boolean(b) => {
                        var.vt = VT_BOOL;
                        var.val = if *b { 0xffff } else { 0 };
                    }
                    MpValue::Byte(b) => {
                        var.vt = VT_UI1;
                        var.val = usize::from(*b);
                    }
                    MpValue::Strings(list) => {
                        let sa = (o.safe_array_create_vector)(VT_BSTR, 0, list.len() as u32);
                        if sa.is_null() {
                            bail!("SafeArrayCreateVector failed");
                        }
                        var.vt = VT_ARRAY_BSTR;
                        var.val = sa as usize;
                        for (k, s) in list.iter().enumerate() {
                            let b = Bstr::new(o, s);
                            let idx = k as i32;
                            let r = (o.safe_array_put_element)(sa, &idx, b.1.cast());
                            drop(b);
                            if let Err(e) = hr("SafeArrayPutElement", r) {
                                (o.variant_clear)(&mut var);
                                return Err(e);
                            }
                        }
                    }
                }
                let wn = wide(name);
                type Put = unsafe extern "system" fn(
                    *mut c_void,
                    *const u16,
                    i32,
                    *mut Variant,
                    i32,
                ) -> Hr;
                let put: Put = fnp(i.slot(5));
                let r = put(i.ptr(), wn.as_ptr(), 0, &mut var, 0);
                (o.variant_clear)(&mut var);
                hr(&format!("Put({name})"), r)?;
            }
            inst = Some(i);
        } else if !args.is_empty() {
            bail!("{MP_CLASS}.{method} takes no parameters");
        }

        let bm = Bstr::new(o, method);
        let mut p = std::ptr::null_mut();
        type ExecMethod = unsafe extern "system" fn(
            *mut c_void,
            *mut u16,
            *mut u16,
            i32,
            *mut c_void,
            *mut c_void,
            *mut *mut c_void,
            *mut c_void,
        ) -> Hr;
        let exec: ExecMethod = fnp(svc.slot(24));
        hr(
            &format!("{MP_CLASS}.{method}"),
            exec(
                svc.ptr(),
                class.1,
                bm.1,
                0,
                std::ptr::null_mut(),
                inst.as_ref().map_or(std::ptr::null_mut(), ComObject::ptr),
                &mut p,
                std::ptr::null_mut(),
            ),
        )?;
        if !p.is_null() {
            let out = ComObject(p.cast());
            let rv = wide("ReturnValue");
            let mut var = Variant::default();
            type Get = unsafe extern "system" fn(
                *mut c_void,
                *const u16,
                i32,
                *mut Variant,
                *mut i32,
                *mut i32,
            ) -> Hr;
            let get: Get = fnp(out.slot(4));
            let r = get(
                out.ptr(),
                rv.as_ptr(),
                0,
                &mut var,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            );
            let code = var.val as u32;
            let bad = r >= 0 && (var.vt | 0x10) == 0x13 && code != 0;
            (o.variant_clear)(&mut var);
            if bad {
                bail!("{MP_CLASS}.{method} returned {}", code as i32);
            }
        }
        Ok(())
    }
}

/// Runs a closure when dropped (Go's `defer`).
struct Defer<F: FnMut()>(F);

impl<F: FnMut()> Drop for Defer<F> {
    fn drop(&mut self) {
        (self.0)()
    }
}

/// Switches a protection back on through Defender's own settings.
pub fn protection_on(name: &str) -> Result<()> {
    let (k, v) = match name.to_lowercase().as_str() {
        "spynetreporting" | "mapsreporting" => ("MAPSReporting", MpValue::Byte(2)),
        "disablebehaviormonitoring" => ("DisableBehaviorMonitoring", MpValue::Boolean(false)),
        "disablerealtimemonitoring" => ("DisableRealtimeMonitoring", MpValue::Boolean(false)),
        "disableioavprotection" => ("DisableIOAVProtection", MpValue::Boolean(false)),
        "disablescriptscanning" => ("DisableScriptScanning", MpValue::Boolean(false)),
        _ => bail!("ABA can't switch that back on by itself ({name})"),
    };
    mp_call("Set", BTreeMap::from([(k.to_string(), v)]))
}

/// Reports whether a registry path (`HKLM\...\value`) is one this watches.
pub fn watched(path: &str) -> bool {
    let (key, val) = split_path(path);
    if val.is_empty() {
        return false;
    }
    WATCHED
        .iter()
        .any(|w| key.eq_ignore_ascii_case(&format!("HKLM\\{w}")))
        || BROWSERS.iter().any(|b| {
            key.eq_ignore_ascii_case(&format!("HKLM\\{}", b.policy))
                && val.eq_ignore_ascii_case(ABE_VALUE)
        })
}

/// Splits a registry path into its key and value name, matching the watched
/// keys first since value names may hold backslashes.
fn split_path(path: &str) -> (&str, &str) {
    let lp = path.to_lowercase();
    let mut best = 0;
    for c in WATCHED
        .iter()
        .copied()
        .chain(BROWSERS.iter().map(|b| b.policy))
    {
        let k = format!("HKLM\\{c}");
        if k.len() > best && lp.starts_with(&format!("{}\\", k.to_lowercase())) {
            best = k.len();
        }
    }
    if best > 0 && path.is_char_boundary(best) {
        return (&path[..best], &path[best + 1..]);
    }
    match path.rfind('\\') {
        Some(i) => (&path[..i], &path[i + 1..]),
        None => (path, ""),
    }
}

/// The changes between two readings of the policy values.
pub fn diff(
    old: &BTreeMap<String, String>,
    cur: &BTreeMap<String, String>,
    at: DateTime<Local>,
) -> Vec<Change> {
    let mut out = Vec::new();
    for (k, nv) in cur {
        let ov = old.get(k);
        if ov == Some(nv) {
            continue;
        }
        let Some(c) = policy_change(k, nv, at) else {
            continue;
        };
        // guess: an old value that was already bad in the same way isn't news;
        // the compared field is taken to be Kind.
        if let Some(ov) = ov
            && policy_change(k, ov, at).is_some_and(|c2| c2.kind == c.kind)
        {
            continue;
        }
        out.push(c);
    }
    out
}

/// Every bad policy value in `m`.
pub fn bad(m: &BTreeMap<String, String>) -> Vec<Change> {
    diff(&BTreeMap::new(), m, Local::now())
}

fn policy_change(path: &str, value: &str, at: DateTime<Local>) -> Option<Change> {
    let (key, name) = split_path(path);
    let pref = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\";
    if has_prefix_fold(key, pref) {
        let typ = &key[pref.len()..];
        if typ.contains('\\') {
            return None;
        }
        return exclusion_change(typ, name, path, true, at);
    }
    for b in &BROWSERS {
        if key.eq_ignore_ascii_case(&format!("HKLM\\{}", b.policy))
            && name.eq_ignore_ascii_case(ABE_VALUE)
        {
            if value.trim() != "0" {
                return None;
            }
            let n = b.name;
            let mut c = Change::new(KIND_ABE, at);
            c.key = format!("policy {}", path.to_lowercase());
            c.target = n.to_string();
            c.what = format!(
                "switched off {n}'s App-Bound Encryption (a browser policy), which keeps other programs from decrypting its saved passwords and cookies"
            );
            c.setting = path.to_string();
            c.browser = n.to_string();
            return Some(c);
        }
    }
    for w in &WATCHED {
        if key.eq_ignore_ascii_case(&format!("HKLM\\{w}")) {
            let mut n = parse_num(value);
            if n == 0 && value.trim() != "0" {
                n = -1;
            }
            return protection_change(name, n, path, true, false, at);
        }
    }
    None
}

/// Expands `%ProgramFiles%` and `%ProgramFiles(x86)%`; empty when one is used
/// but not set.
fn expand(s: &str) -> String {
    let mut s = s.to_string();
    for k in ["ProgramFiles", "ProgramFiles(x86)"] {
        let mut v = std::env::var(k).unwrap_or_default();
        if k == "ProgramFiles" && v.is_empty() {
            v = r"C:\Program Files".to_string();
        }
        let pat = format!("%{k}%");
        if v.is_empty() {
            if s.contains(&pat) {
                return String::new();
            }
            continue;
        }
        s = s.replace(&pat, &v);
    }
    s
}

fn baseline_file() -> String {
    gofs::j(&[&paths::data_dir(), "defender-watch.json"])
}

fn load_baseline() -> Option<BTreeMap<String, String>> {
    let b = std::fs::read(baseline_file()).ok()?;
    serde_json::from_slice(&b).ok()
}

fn save_baseline(m: &BTreeMap<String, String>) -> Result<()> {
    let b = crate::gojson::marshal(m)?;
    let f = baseline_file();
    let part = format!("{f}.part");
    std::fs::write(&part, b)?;
    std::fs::rename(&part, &f)?;
    Ok(())
}

fn value_names(k: &Key) -> Vec<String> {
    let mut out = Vec::new();
    let mut buf = vec![0u16; 16384]; // value names are at most 16383 characters
    for i in 0.. {
        let mut n = buf.len() as u32;
        // SAFETY: buf holds n characters.
        let r = unsafe {
            RegEnumValueW(
                k.0,
                i,
                Some(PWSTR(buf.as_mut_ptr())),
                &mut n,
                None,
                None,
                None,
                None,
            )
        };
        if r.is_err() {
            break;
        }
        out.push(String::from_utf16_lossy(&buf[..n as usize]));
    }
    out
}

/// The current values of the watched policy keys, by `HKLM\key\value`.
pub fn read_policies() -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let keys = WATCHED
        .iter()
        .copied()
        .chain(BROWSERS.iter().map(|b| b.policy));
    for k in keys {
        let Ok(key) = Key::open(HKEY_LOCAL_MACHINE, k, KEY_QUERY_VALUE | KEY_WOW64_64KEY) else {
            continue;
        };
        for name in value_names(&key) {
            let path = format!("HKLM\\{k}\\{name}");
            if !watched(&path) {
                continue;
            }
            if let Ok((s, _)) = key.get_string_value(&name) {
                m.insert(path, s);
            } else if let Ok(n) = key.get_integer(&name) {
                m.insert(path, n.to_string());
            }
        }
    }
    m
}

/// Go's `context.Context` for the loops: set to stop them.
pub type Ctx = Arc<AtomicBool>;

/// Waits `d`, or less if `ctx` is cancelled; false if it was.
fn sleep(ctx: &AtomicBool, d: Duration) -> bool {
    let end = std::time::Instant::now() + d;
    while !ctx.load(Ordering::SeqCst) {
        let left = end.saturating_duration_since(std::time::Instant::now());
        if left.is_zero() {
            return true;
        }
        std::thread::sleep(left.min(Duration::from_millis(250)));
    }
    false
}

/// Waits for `ev`, a second at a time so `ctx` is seen; false if cancelled or
/// the wait failed.
fn wait_event(ctx: &AtomicBool, ev: HANDLE) -> bool {
    loop {
        if ctx.load(Ordering::SeqCst) {
            return false;
        }
        // SAFETY: ev is an event handle the caller owns.
        let r = unsafe { WaitForSingleObject(ev, 1000) };
        if r == WAIT_OBJECT_0 {
            return true;
        }
        if r.0 != 0x102 {
            return false; // not WAIT_TIMEOUT
        }
    }
}

#[derive(Clone)]
struct PendingFile {
    browser: Browser,
    seen: DateTime<Local>,
    last: DateTime<Local>,
    tries: i64,
    swept: bool,
}

/// Go's `func(Found)`.
pub type FoundFn = Arc<dyn Fn(Found) + Send + Sync>;
/// Go's `func(string) provenance.Result`.
pub type VerifyFn = Arc<dyn Fn(&str) -> Provenance + Send + Sync>;
/// Go's `Logf func(string, ...any)`.
pub type LogFn = Arc<dyn Fn(fmt::Arguments<'_>) + Send + Sync>;

#[derive(Default)]
struct State {
    watched: HashMap<String, Ctx>,
    pending: HashMap<String, PendingFile>,
    checked: HashMap<String, std::time::SystemTime>,
    status: HashMap<String, String>,
    started: Option<DateTime<Local>>,
}

/// Watches Defender's log, the policy keys and the browsers' install folders.
#[derive(Default)]
pub struct Watcher {
    pub on_found: Option<FoundFn>,
    pub verify: Option<VerifyFn>,
    pub logf: Option<LogFn>,
    writers: Writers,
    mu: Mutex<State>,
}

impl Watcher {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.mu.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn log(&self, a: fmt::Arguments<'_>) {
        if let Some(l) = &self.logf {
            l(a);
        }
    }

    /// A WMI activity record: a program calling Defender's settings.
    pub fn note_wmi(&self, at: DateTime<Local>, data: &[u8]) {
        if let Some(w) = parse_wmi_call(at, data) {
            self.writers.add(w);
        }
    }

    /// A Security-log registry write (event 4657); true if it was a policy.
    pub fn note_registry(&self, at: DateTime<Local>, data: &HashMap<String, String>) -> bool {
        let Some(w) = registry_write(at, data) else {
            return false;
        };
        if !has_prefix_fold(&w.object, r"HKLM\SOFTWARE\Policies\") {
            return false;
        }
        self.writers.add(w);
        true
    }

    /// A Security-log file write (event 4663); true if it was in a browser's
    /// install folder.
    pub fn note_file(
        &self,
        at: DateTime<Local>,
        object: &str,
        image: &str,
        pid: u32,
        mask: u32,
    ) -> bool {
        if browser_of(&format!("{object}\\x"), expand).is_none() {
            return false;
        }
        if pid == 0 || mask & 6 == 0 {
            return false;
        }
        self.writers.add(Writer {
            at,
            pid,
            created: 0,
            image: image.to_string(),
            object: object.to_string(),
            how: format!("Windows' Security log names it as the program that wrote to {object}"),
        });
        true
    }

    fn set_status(&self, name: &str, value: &str) {
        self.lock()
            .status
            .insert(name.to_string(), value.to_string());
    }

    /// What isn't working, by part ("defender", "policies", "folders").
    pub fn status(&self) -> HashMap<String, String> {
        self.lock().status.clone()
    }

    /// Starts the watches; they stop when `ctx` is set.
    pub fn run(self: &Arc<Self>, ctx: Ctx) {
        {
            let mut s = self.lock();
            s.watched = HashMap::new();
            s.pending = HashMap::new();
            s.checked = HashMap::new();
            s.started = Some(Local::now());
        }
        let (w, c) = (self.clone(), ctx.clone());
        std::thread::spawn(move || w.defender_loop(&c));
        let (w, c) = (self.clone(), ctx.clone());
        std::thread::spawn(move || w.policy_loop(&c));
        let w = self.clone();
        std::thread::spawn(move || w.folder_loop(&ctx));
    }

    fn go_resolve(self: &Arc<Self>, c: Change) {
        let w = self.clone();
        std::thread::spawn(move || w.resolve(c));
    }

    fn defender_loop(self: &Arc<Self>, ctx: &Ctx) {
        while !ctx.load(Ordering::SeqCst) {
            let sub = match evtlog::subscribe(
                "Microsoft-Windows-Windows Defender/Operational",
                "*[System[(EventID=5007 or EventID=5013)]]",
                "",
            ) {
                Ok(s) => Arc::new(s),
                Err(e) => {
                    self.log(format_args!(
                        "{LOG_PREFIX}can't read Defender's log: {e:#} (trying again)"
                    ));
                    self.set_status("defender", &format!("can't read Defender's log: {e:#}"));
                    if !sleep(ctx, Duration::from_secs(30)) {
                        return;
                    }
                    continue;
                }
            };
            self.set_status("defender", "");
            let done = Arc::new(AtomicBool::new(false));
            {
                // Go passes ctx to Run; here a helper cancels the subscription.
                let (sub, done, ctx) = (sub.clone(), done.clone(), ctx.clone());
                std::thread::spawn(move || {
                    while !done.load(Ordering::SeqCst) && !ctx.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    sub.cancel();
                });
            }
            let r = sub.run(|xml| {
                for c in parse_defender(xml) {
                    self.go_resolve(c);
                }
            });
            done.store(true, Ordering::SeqCst);
            if let Err(e) = r {
                self.log(format_args!(
                    "{LOG_PREFIX}Defender's log: {e:#} (reading it again)"
                ));
            }
            if !sleep(ctx, Duration::from_secs(2)) {
                return;
            }
        }
    }

    fn policy_loop(self: &Arc<Self>, ctx: &Ctx) {
        let base = load_baseline();
        let mut old = read_policies();
        match base {
            Some(b) => {
                for c in diff(&b, &old, Local::now()) {
                    self.go_resolve(c);
                }
            }
            None => {
                for c in bad(&old) {
                    // guess: the two strings logged are What and Setting.
                    self.log(format_args!(
                        "{LOG_PREFIX}already in place when the watch began: {} ({})",
                        c.what, c.setting
                    ));
                }
            }
        }
        let _ = save_baseline(&old);
        let cant = |e: &dyn fmt::Display| format!("can't watch the policies: {e}");
        while !ctx.load(Ordering::SeqCst) {
            let key = match Key::open(
                HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Policies",
                KEY_NOTIFY | KEY_WOW64_64KEY,
            ) {
                Ok(k) => k,
                Err(e) => {
                    self.set_status("policies", &cant(&e));
                    if !sleep(ctx, Duration::from_secs(60)) {
                        return;
                    }
                    continue;
                }
            };
            // SAFETY: a fresh unnamed auto-reset event.
            let Ok(ev) = (unsafe { CreateEventW(None, false, false, PCWSTR::null()) }) else {
                drop(key);
                if !sleep(ctx, Duration::from_secs(60)) {
                    return;
                }
                continue;
            };
            let _close = Defer(|| {
                // SAFETY: ev is ours.
                let _ = unsafe { CloseHandle(ev) };
            });
            self.set_status("policies", "");
            loop {
                // SAFETY: key and ev are open.
                let r = unsafe {
                    RegNotifyChangeKeyValue(
                        key.0,
                        true,
                        REG_NOTIFY_CHANGE_NAME
                            | REG_NOTIFY_CHANGE_LAST_SET
                            | REG_NOTIFY_THREAD_AGNOSTIC,
                        Some(ev),
                        true,
                    )
                };
                if r.is_err() {
                    self.set_status("policies", &cant(&windows::core::Error::from(r)));
                    break;
                }
                if !wait_event(ctx, ev) {
                    return;
                }
                if !sleep(ctx, Duration::from_millis(300)) {
                    return;
                }
                let cur = read_policies();
                for c in diff(&old, &cur, Local::now()) {
                    self.go_resolve(c);
                }
                old = cur;
                let _ = save_baseline(&old);
            }
        }
    }

    fn folder_loop(self: &Arc<Self>, ctx: &Ctx) {
        self.rewatch(ctx);
        let mut last = Local::now();
        while sleep(ctx, Duration::from_secs(1)) {
            let now = Local::now();
            self.settled(now);
            if (now - last).num_seconds() > 300 {
                self.rewatch(ctx);
                last = now;
            }
        }
    }

    fn rewatch(self: &Arc<Self>, ctx: &Ctx) {
        let mut n = 0;
        for b in &BROWSERS {
            for d in b.dirs {
                let dir = expand(d);
                if dir.is_empty() || !std::fs::metadata(&dir).is_ok_and(|m| m.is_dir()) {
                    continue;
                }
                n += 1;
                if self.lock().watched.contains_key(&dir.to_lowercase()) {
                    continue;
                }
                let (w, b, ctx) = (self.clone(), b.clone(), ctx.clone());
                std::thread::spawn(move || w.watch_dir(&ctx, &b, &dir));
            }
        }
        if n == 0 {
            self.set_status("folders", "");
        }
    }

    fn watch_dir(self: &Arc<Self>, parent: &Ctx, b: &Browser, dir: &str) {
        let key = dir.to_lowercase();
        let ctx: Ctx = Arc::new(AtomicBool::new(false));
        {
            let mut s = self.lock();
            if s.watched.contains_key(&key) {
                return;
            }
            s.watched.insert(key.clone(), ctx.clone());
        }
        let _forget = Defer(|| {
            self.lock().watched.remove(&key);
        });
        // SAFETY: plain CreateFileW on a folder, for ReadDirectoryChangesW.
        let h = match unsafe {
            CreateFileW(
                &HSTRING::from(dir),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        } {
            Ok(h) => h,
            Err(e) => {
                self.set_status("folders", &format!("can't watch {dir}: {e}"));
                return;
            }
        };
        let done = Arc::new(AtomicBool::new(false));
        let _close = Defer(|| {
            done.store(true, Ordering::SeqCst);
            // SAFETY: h is ours.
            let _ = unsafe { CloseHandle(h) };
        });
        {
            // Go's watchDir.func2: cancels the blocking read when ctx ends.
            let (done, ctx, parent, hv) = (done.clone(), ctx.clone(), parent.clone(), h.0 as usize);
            std::thread::spawn(move || {
                while !done.load(Ordering::SeqCst) {
                    if ctx.load(Ordering::SeqCst) || parent.load(Ordering::SeqCst) {
                        // SAFETY: the handle is still open (done is unset).
                        let _ = unsafe { CancelIoEx(HANDLE(hv as *mut c_void), None) };
                        return;
                    }
                    std::thread::sleep(Duration::from_millis(250));
                }
            });
        }
        self.set_status("folders", "");
        self.log(format_args!(
            "{LOG_PREFIX}watching {}'s install folder {dir}",
            b.name
        ));
        let sweep = || {
            gofs::walk(dir, &mut |p, md| {
                if !md.is_dir() {
                    self.touched(p, b, true);
                }
            })
        };
        // guess: a first sweep, so files planted before the watch are seen too.
        sweep();
        let mut buf = vec![0u64; 0x2000]; // 64 KiB, 8-byte aligned
        loop {
            if ctx.load(Ordering::SeqCst) || parent.load(Ordering::SeqCst) {
                return;
            }
            let mut n = 0u32;
            // SAFETY: buf holds 0x10000 bytes; synchronous call.
            let r = unsafe {
                ReadDirectoryChangesW(
                    h,
                    buf.as_mut_ptr().cast(),
                    0x10000,
                    true,
                    FILE_NOTIFY_CHANGE(0x19),
                    Some(&mut n),
                    None,
                    None,
                )
            };
            if let Err(e) = r {
                if ctx.load(Ordering::SeqCst) || parent.load(Ordering::SeqCst) {
                    return;
                }
                self.log(format_args!(
                    "{LOG_PREFIX}watching {dir}: {e} (watching it again in a while)"
                ));
                return;
            }
            if n == 0 {
                sweep(); // the buffer overflowed
                continue;
            }
            let bytes = buf.as_ptr().cast::<u8>();
            let mut off = 0usize;
            while off + std::mem::size_of::<FILE_NOTIFY_INFORMATION>() <= n as usize {
                // SAFETY: off is inside the n bytes written, DWORD-aligned.
                let fi = unsafe { &*bytes.add(off).cast::<FILE_NOTIFY_INFORMATION>() };
                let len = fi.FileNameLength as usize / 2;
                // SAFETY: FileName holds FileNameLength bytes.
                let name = unsafe { std::slice::from_raw_parts(fi.FileName.as_ptr(), len) };
                let name = String::from_utf16_lossy(name);
                // guess: removals and the old half of a rename aren't files to check.
                if fi.Action != FILE_ACTION_REMOVED && fi.Action != FILE_ACTION_RENAMED_OLD_NAME {
                    self.touched(&gofs::j(&[dir, &name]), b, false);
                }
                if fi.NextEntryOffset == 0 {
                    break;
                }
                off += fi.NextEntryOffset as usize;
            }
        }
    }

    /// Notes that a file in a browser's folder was written (or found by a sweep).
    fn touched(&self, path: &str, b: &Browser, swept: bool) {
        let now = Local::now();
        let mut s = self.lock();
        let p = s
            .pending
            .entry(path.to_string())
            .or_insert_with(|| PendingFile {
                browser: b.clone(),
                seen: now,
                last: now,
                tries: 0,
                swept,
            });
        // guess: a real write makes it a live file even if a sweep found it first.
        if !swept {
            p.swept = false;
        }
        p.last = now;
    }

    /// Checks the files that haven't been written for two seconds.
    fn settled(self: &Arc<Self>, now: DateTime<Local>) {
        let mut items: Vec<(String, PendingFile)> = {
            let mut s = self.lock();
            let ready: Vec<String> = s
                .pending
                .iter()
                .filter(|(_, p)| (now - p.last).num_milliseconds() >= 2000)
                .map(|(k, _)| k.clone())
                .collect();
            ready
                .into_iter()
                .filter_map(|k| s.pending.remove(&k).map(|p| (k, p)))
                .collect()
        };
        // guess: settled.func1 sorts by path.
        items.sort_by(|a, b| a.0.cmp(&b.0));
        for (path, mut p) in items {
            let Ok(md) = std::fs::metadata(&path) else {
                continue;
            };
            if md.is_dir() {
                continue;
            }
            let Ok(mt) = md.modified() else {
                continue;
            };
            let lk = path.to_lowercase();
            if self.lock().checked.get(&lk) == Some(&mt) {
                continue;
            }
            let started = self.lock().started;
            if p.swept && started.is_some_and(|s| DateTime::<Local>::from(mt) < s) {
                self.lock().checked.insert(lk, mt);
                continue;
            }
            if !is_program(&path) {
                continue;
            }
            let prov = match &self.verify {
                Some(v) => v(&path),
                None => provenance::verify(&path),
            };
            // Go retries up to 5 times while provenance says "busy", "slow"
            // or "error" (its Result.Unchecked); this port's Provenance has no
            // such field, so a failed check is retried on its error instead.
            if !prov.error.is_empty() && !prov.signed && p.tries < 5 {
                p.tries += 1;
                self.lock().pending.insert(path, p);
                continue;
            }
            {
                let mut s = self.lock();
                if s.checked.len() > 20000 {
                    s.checked = HashMap::new();
                }
                s.checked.insert(lk, mt);
            }
            if p.browser.vouched(&prov) {
                continue;
            }
            let at = if p.swept {
                DateTime::<Local>::from(mt)
            } else {
                p.seen
            };
            self.go_resolve(browser_file(&path, at, &p.browser, &prov));
        }
    }

    /// Finds who made a change, logs it and reports it.
    fn resolve(&self, c: Change) {
        let (w, known) = if c.kind == KIND_BROWSER_FILE {
            let dir = gofs::dir(&c.target).to_lowercase();
            self.writers.wait(
                c.at,
                Duration::from_secs(600),
                Duration::from_secs(60),
                Duration::from_secs(4),
                |w| {
                    let o = w.object.to_lowercase();
                    o == c.target.to_lowercase() || o.starts_with(&format!("{dir}\\"))
                },
            )
        } else if c.policy {
            self.writers.wait(
                c.at,
                Duration::from_secs(30),
                Duration::from_secs(10),
                Duration::from_secs(4),
                |w| w.object.eq_ignore_ascii_case(&c.setting),
            )
        } else {
            self.writers.wait(
                c.at,
                Duration::from_secs(30),
                Duration::from_secs(5),
                Duration::from_secs(4),
                |w| {
                    let o = w.object.to_lowercase();
                    o.contains("msft_mppreference::set") || o.contains("msft_mppreference::add")
                },
            )
        }
        .map_or((None, false), |w| (Some(w), true));
        let undo = undo_for(&c);
        let w = w.unwrap_or(Writer {
            at: c.at,
            pid: 0,
            created: 0,
            image: String::new(),
            object: String::new(),
            how: String::new(),
        });
        let who = if known {
            format!("pid {} {}", w.pid, w.image)
        } else {
            "a program ABA couldn't name".to_string()
        };
        // guess: the third logged field is the writer's How.
        self.log(format_args!("{LOG_PREFIX}{who} {} ({})", c.what, w.how));
        if let Some(f) = &self.on_found {
            f(Found {
                change: c,
                writer: w,
                known,
                undo,
            });
        }
    }
}

/// How to take a change back, if ABA can.
fn undo_for(c: &Change) -> Option<UndoFn> {
    if c.blocked {
        return None; // guess: Tamper Protection already stopped it.
    }
    let c = c.clone();
    if c.kind == KIND_BROWSER_FILE {
        return Some(Arc::new(move || quarantine(&c.target)));
    }
    if c.policy || c.kind == KIND_ABE {
        // guess: an App-Bound Encryption policy is undone like any policy value.
        return Some(Arc::new(move || {
            delete_policy_value(&c.setting)?;
            Ok(format!("deleted the policy value it set ({})", c.setting))
        }));
    }
    match c.kind {
        KIND_EXCLUSION => Some(Arc::new(move || {
            mp_call(
                "Remove",
                BTreeMap::from([(
                    format!("Exclusion{}", c.exclusion_type),
                    MpValue::Strings(vec![c.target.clone()]),
                )]),
            )?;
            Ok(format!(
                "took the exclusion for {} off Defender's list",
                c.target
            ))
        })),
        KIND_PROTECTION => Some(Arc::new(move || {
            let name = c.setting.rsplit('\\').next().unwrap_or(&c.setting);
            protection_on(name)?;
            Ok(format!("switched Defender's {} back on", c.target))
        })),
        _ => None,
    }
}

fn delete_policy_value(path: &str) -> Result<()> {
    let (key, name) = split_path(path);
    let rest = key
        .strip_prefix(r"HKLM\")
        .filter(|r| has_prefix_fold(r, r"SOFTWARE\Policies\"))
        .ok_or_else(|| anyhow!("not a policy value: {path}"))?;
    let k = Key::open(HKEY_LOCAL_MACHINE, rest, KEY_SET_VALUE | KEY_WOW64_64KEY)
        .map_err(|e| regkey::win_err(e, rest))?;
    match k.delete_value(name) {
        Err(e) if !regkey::not_exist(&e) => Err(regkey::win_err(e, name)),
        _ => Ok(()),
    }
}

/// Where planted programs are moved.
pub fn quarantine_dir() -> String {
    gofs::j(&[&paths::evidence_dir(), "moved"])
}

fn quarantine(path: &str) -> Result<String> {
    let dir = quarantine_dir();
    let base = gofs::base(path);
    if std::fs::create_dir_all(&dir).is_ok() {
        let dest = gofs::j(&[
            &dir,
            &format!("{}-{base}.removed", Local::now().format("%Y%m%d-%H%M%S")),
        ]);
        if std::fs::rename(path, &dest).is_ok() {
            return Ok(format!(
                "moved {base} out of the browser's folder, to {dest}"
            ));
        }
    }
    // SAFETY: plain MoveFileExW with no destination.
    match unsafe {
        MoveFileExW(
            &HSTRING::from(path),
            PCWSTR::null(),
            MOVEFILE_DELAY_UNTIL_REBOOT,
        )
    } {
        Ok(()) => Ok(format!(
            "{base} is in use: Windows deletes it at the next restart"
        )),
        Err(e) => Err(anyhow!(
            "couldn't move it, nor have Windows delete it at the next restart: {e}"
        )),
    }
}

/// The browsers' install folders that exist here.
pub fn browser_dirs() -> Vec<String> {
    BROWSERS
        .iter()
        .flat_map(|b| b.dirs.iter())
        .map(|d| expand(d))
        .filter(|d| !d.is_empty() && std::fs::metadata(d).is_ok_and(|m| m.is_dir()))
        .collect()
}

/// Reads a Security-log registry write (event 4657).
pub fn registry_write(at: DateTime<Local>, data: &HashMap<String, String>) -> Option<Writer> {
    let get = |k: &str| data.get(k).map(String::as_str).unwrap_or("");
    let key = native_key(get("ObjectName"));
    let pid = parse_num(get("ProcessId"));
    if key.is_empty() || pid == 0 {
        return None;
    }
    if get("OperationType") == "%%1906" {
        return None; // a value was deleted
    }
    let obj = format!("{key}\\{}", get("ObjectValueName"));
    Some(Writer {
        at,
        pid: pid as u32,
        created: 0,
        image: get("ProcessName").to_string(),
        how: format!("Windows' Security log names it as the program that wrote {obj}"),
        object: obj,
    })
}

/// `\REGISTRY\MACHINE\...` as `HKLM\...`.
pub fn native_key(k: &str) -> String {
    if has_prefix_fold(k, r"\registry\machine\") {
        return format!("HKLM\\{}", &k[18..]);
    }
    if has_prefix_fold(k, r"\registry\user\") {
        return format!("HKU\\{}", &k[15..]);
    }
    k.to_string()
}

/// A decimal or `0x` hex number; 0 if it isn't one.
fn parse_num(s: &str) -> i64 {
    let s = s.trim().to_lowercase();
    let (digits, base) = match s.strip_prefix("0x") {
        Some(h) => (h.to_string(), 16),
        None => (s, 10),
    };
    let mut n: i64 = 0;
    for c in digits.chars() {
        let Some(d) = c.to_digit(base) else {
            return 0;
        };
        n = n.wrapping_mul(i64::from(base)).wrapping_add(i64::from(d));
    }
    n
}

struct Reader<'a> {
    b: &'a [u8],
    bad: bool,
}

impl Reader<'_> {
    fn take(&mut self, n: usize) -> &[u8] {
        if self.b.len() < n {
            self.bad = true;
            self.b = &[];
            return &[];
        }
        let (h, t) = self.b.split_at(n);
        self.b = t;
        h
    }
    fn u32(&mut self) -> u32 {
        self.take(4).try_into().map_or(0, u32::from_le_bytes)
    }
    fn u64(&mut self) -> u64 {
        self.take(8).try_into().map_or(0, u64::from_le_bytes)
    }
    fn str(&mut self) -> String {
        let mut w = Vec::new();
        loop {
            if self.b.len() < 2 {
                self.bad = true;
                return String::new();
            }
            let c = u16::from_le_bytes([self.b[0], self.b[1]]);
            self.b = &self.b[2..];
            if c == 0 {
                return String::from_utf16_lossy(&w);
            }
            w.push(c);
        }
    }
}

/// Reads a WMI-Activity event's user data: a program calling Defender's
/// settings through WMI.
pub fn parse_wmi_call(at: DateTime<Local>, data: &[u8]) -> Option<Writer> {
    let mut r = Reader {
        b: data,
        bad: false,
    };
    let _correlation = r.str();
    r.u32();
    r.u32();
    let op = r.str();
    let _machine = r.str();
    let _fqdn = r.str();
    let user = r.str();
    let pid = r.u32();
    let created = r.u64();
    if r.bad {
        return None;
    }
    let method = mp_method(&op)?;
    if pid == 0 {
        return None;
    }
    let mut how = format!("it called Defender's settings ({method}) through WMI");
    if !user.is_empty() {
        how.push_str(&format!(" as {user}"));
    }
    Some(Writer {
        at,
        pid,
        created: created as i64,
        image: String::new(),
        object: method,
        how,
    })
}

/// `MSFT_MpPreference::Add` or `::Set` from an ExecMethod operation.
fn mp_method(op: &str) -> Option<String> {
    let l = op.to_lowercase();
    if !l.contains("execmethod") {
        return None;
    }
    let i = l.find("msft_mppreference::")?;
    let m = l.get(i + 19..)?;
    if m != "add" && m != "set" {
        return None;
    }
    op.get(i..).map(str::to_string)
}

impl Writers {
    /// Remembers a writer: two minutes' worth, at most 512.
    pub fn add(&self, w: Writer) {
        let mut l = self.list.lock().unwrap_or_else(|e| e.into_inner());
        let now = Local::now();
        let mut i = 0;
        while i < l.len() && ((now - l[i].at).num_seconds() > 120 || l.len() - i >= 512) {
            i += 1;
        }
        l.drain(..i);
        l.push(w);
    }

    /// The newest writer from `before` before `at` to `after` after it that
    /// `matches`.
    pub fn find(
        &self,
        at: DateTime<Local>,
        before: Duration,
        after: Duration,
        matches: impl Fn(&Writer) -> bool,
    ) -> Option<Writer> {
        let from = at - chrono::Duration::from_std(before).unwrap_or_default();
        let to = at + chrono::Duration::from_std(after).unwrap_or_default();
        let l = self.list.lock().unwrap_or_else(|e| e.into_inner());
        l.iter()
            .rev()
            .filter(|w| w.at >= from && w.at <= to)
            .find(|w| matches(w))
            .cloned()
    }

    /// `find`, retrying for up to `wait` since logs arrive late.
    pub fn wait(
        &self,
        at: DateTime<Local>,
        before: Duration,
        after: Duration,
        wait: Duration,
        matches: impl Fn(&Writer) -> bool,
    ) -> Option<Writer> {
        let deadline = std::time::Instant::now() + wait;
        loop {
            if let Some(w) = self.find(at, before, after, &matches) {
                return Some(w);
            }
            if std::time::Instant::now() > deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> DateTime<Local> {
        Local::now()
    }

    #[test]
    fn protection_and_exclusion_changes() {
        let c =
            protection_change("DisableRealtimeMonitoring", 1, "k", false, false, now()).unwrap();
        assert_eq!(c.what, "switched off Defender's real-time protection");
        assert_eq!(c.key, "protection disablerealtimemonitoring");
        assert!(
            protection_change("DisableRealtimeMonitoring", 0, "k", false, false, now()).is_none()
        );
        let c = protection_change("DisableAntiSpyware", 1, r"P\X", true, false, now()).unwrap();
        assert_eq!(
            c.what,
            "switched off Microsoft Defender Antivirus (as a policy)"
        );
        assert_eq!(c.key, r"policy p\x");
        let c = exclusion_change("Extensions", ".exe", "k", false, now()).unwrap();
        assert_eq!(
            c.what,
            "added a Defender exclusion for files ending in .exe"
        );
        assert_eq!(c.exclusion_type, "Extension");
        assert!(exclusion_change("Paths", "  ", "k", false, now()).is_none());
    }

    #[test]
    fn defender_events() {
        let ev = |id: u32, data: &str| {
            format!(
                "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>{id}</EventID><TimeCreated SystemTime='2026-11-16T22:12:53.5145880Z'/></System><EventData>{data}</EventData></Event>"
            )
        };
        let x = ev(
            5007,
            r"<Data Name='Old Value'></Data><Data Name='New Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\evil = 0x0</Data>",
        );
        let c = parse_defender(&x);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].kind, KIND_EXCLUSION);
        assert_eq!(c[0].target, r"C:\evil");
        let x = ev(
            5013,
            r"<Data Name='Value'>HKLM\SOFTWARE\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring = 0x1</Data>",
        );
        let c = parse_defender(&x);
        assert_eq!(c.len(), 1);
        assert!(c[0].blocked);
        assert!(c[0].what.ends_with("Tamper Protection blocked it"));
        let same = ev(
            5007,
            r"<Data Name='Old Value'>HKLM\X\DisableRealtimeMonitoring = 0x1</Data><Data Name='New Value'>HKLM\X\DisableRealtimeMonitoring = 0x1</Data>",
        );
        assert!(parse_defender(&same).is_empty());
    }

    #[test]
    fn policy_diff() {
        let rt = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection\DisableRealtimeMonitoring";
        let abe = r"HKLM\SOFTWARE\Policies\Google\Chrome\ApplicationBoundEncryptionEnabled";
        let ex = r"HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions\Paths\C:\x\y";
        assert!(watched(rt) && watched(abe) && watched(ex));
        assert!(!watched(r"HKLM\SOFTWARE\Policies\Google\Chrome\Other"));
        assert_eq!(split_path(ex).1, r"C:\x\y");
        let m = BTreeMap::from([
            (rt.to_string(), "1".to_string()),
            (abe.to_string(), "0".to_string()),
            (ex.to_string(), "0".to_string()),
        ]);
        let b = bad(&m);
        assert_eq!(b.len(), 3);
        assert!(b.iter().any(|c| c.kind == KIND_ABE && c.strong()));
        assert!(diff(&m, &m, now()).is_empty());
    }

    #[test]
    fn numbers_keys_and_wmi() {
        assert_eq!(parse_num(" 0x1F "), 31);
        assert_eq!(parse_num("12"), 12);
        assert_eq!(parse_num("1z"), 0);
        assert_eq!(
            native_key(r"\REGISTRY\MACHINE\SOFTWARE\X"),
            r"HKLM\SOFTWARE\X"
        );
        let mut d = Vec::new();
        let put = |d: &mut Vec<u8>, s: &str| {
            for c in s.encode_utf16().chain([0]) {
                d.extend_from_slice(&c.to_le_bytes());
            }
        };
        put(&mut d, "{id}");
        d.extend_from_slice(&[0; 8]);
        put(
            &mut d,
            "Start IWbemServices::ExecMethod - ROOT\\Microsoft\\Windows\\Defender : MSFT_MpPreference::Add",
        );
        put(&mut d, "PC");
        put(&mut d, "PC.local");
        put(&mut d, "PC\\bob");
        d.extend_from_slice(&42u32.to_le_bytes());
        d.extend_from_slice(&7u64.to_le_bytes());
        let w = parse_wmi_call(now(), &d).unwrap();
        assert_eq!((w.pid, w.object.as_str()), (42, "MSFT_MpPreference::Add"));
        assert!(w.how.ends_with(" as PC\\bob"));
        assert!(parse_wmi_call(now(), &d[..d.len() - 1]).is_none());
    }

    #[test]
    fn writers_and_browsers() {
        let ws = Writers::default();
        let w = |pid| Writer {
            at: now(),
            pid,
            created: 0,
            image: String::new(),
            object: "o".into(),
            how: String::new(),
        };
        ws.add(w(1));
        ws.add(w(2));
        let f = ws.find(
            now(),
            Duration::from_secs(5),
            Duration::from_secs(5),
            |_| true,
        );
        assert_eq!(f.unwrap().pid, 2);
        let exp = |d: &str| {
            d.replace("%ProgramFiles%", r"C:\PF")
                .replace("%ProgramFiles(x86)%", "")
        };
        let (b, d) = browser_of(r"c:\pf\google\chrome\application\x.dll", exp).unwrap();
        assert_eq!(
            (b.name, d.as_str()),
            ("Chrome", r"C:\PF\Google\Chrome\Application")
        );
        let p = Provenance {
            valid: true,
            signer: "Google LLC".into(),
            ..Default::default()
        };
        assert!(BROWSERS[1].vouched(&p));
        assert!(!BROWSERS[2].vouched(&p));
        assert!(mp_method("MSFT_MpPreference::Set").is_none());
    }

    #[test]
    #[ignore = "VM only"]
    fn reads_policies() {
        let _ = read_policies();
    }
}
