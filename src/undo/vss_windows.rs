//! Windows' Volume Shadow Copy service (Go: undo.sysWindows). The backup
//! components interface isn't in the windows crate, so (as Go does) it's
//! called through its vtable; slots are from vsbackup.h.

use std::ffi::c_void;
use std::sync::Once;

use anyhow::{Result, anyhow};
use chrono::{DateTime, Duration, Local, TimeZone};
use windows::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, HMODULE};
use windows::Win32::Storage::FileSystem::{
    GetDiskFreeSpaceExW, GetFileAttributesW, GetVolumeNameForVolumeMountPointW, GetVolumePathNameW,
    GetVolumePathNamesForVolumeNameW, INVALID_FILE_ATTRIBUTES,
};
use windows::Win32::Storage::Vss::{
    IVssAsync, IVssDifferentialSoftwareSnapshotMgmt, IVssEnumMgmtObject, IVssEnumObject,
    IVssSnapshotMgmt, VSS_MGMT_OBJECT_DIFF_AREA, VSS_MGMT_OBJECT_PROP, VSS_OBJECT_PROP,
    VSS_SNAPSHOT_PROP, VssSnapshotMgmt,
};
use windows::Win32::System::Com::{
    CLSCTX_ALL, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoInitializeSecurity,
    CoTaskMemFree, CoUninitialize, EOAC_NONE, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    RPC_C_IMP_LEVEL_IDENTIFY,
};
use windows::Win32::System::EventLog::{EvtClose, EvtNext, EvtQuery};
use windows::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
use windows::Win32::System::Registry::{HKEY_LOCAL_MACHINE, RRF_RT_REG_DWORD, RegGetValueW};
use windows::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW,
    SC_MANAGER_CONNECT, SERVICE_DISABLED, SERVICE_QUERY_CONFIG,
};
use windows::core::{GUID, HRESULT, HSTRING, Interface, PCWSTR, s};

use super::{Copy, KIND_ABA, KIND_OTHER, Reader, Space, System};

pub struct Vss;

const VSS_CTX_ALL: i32 = -1;
const VSS_CTX_CLIENT_ACCESSIBLE: i32 = 0x1d;
const VSS_BT_COPY: i32 = 5;
const VSS_OBJECT_NONE: i32 = 1;
const VSS_OBJECT_SNAPSHOT: i32 = 3;
const VSS_S_ASYNC_FINISHED: i32 = 0x4230a;
const VSS_E_OBJECT_NOT_FOUND: i32 = 0x80042308u32 as i32;
/// Microsoft's software shadow copy provider.
const SOFTWARE_PROVIDER: GUID = GUID::from_u128(0xb5946137_7b9f_4925_af80_51abd60b20d5);

/// The human message for a VSS error (Go: hresult.Error).
fn hr_text(hr: i32) -> String {
    match hr as u32 {
        0x80042308 => "Windows has no such copy (VSS_E_OBJECT_NOT_FOUND)".into(),
        0x80042302 => "the Volume Shadow Copy service had an error (VSS_E_UNEXPECTED); see the Application event log".into(),
        0x80042316 => "another shadow copy is being made right now (VSS_E_SNAPSHOT_SET_IN_PROGRESS)".into(),
        0x8004230c => "this disk can't have shadow copies (VSS_E_VOLUME_NOT_SUPPORTED)".into(),
        0x8004231f => "not enough room for the copy's storage (VSS_E_INSUFFICIENT_STORAGE)".into(),
        0x80042317 => "this disk has as many shadow copies as Windows allows (VSS_E_MAXIMUM_NUMBER_OF_SNAPSHOTS_REACHED)".into(),
        0x80070005 => "access denied (run as administrator)".into(),
        0x80070422 => "the Volume Shadow Copy service is disabled".into(),
        x => format!("Volume Shadow Copy error 0x{x:08X}"),
    }
}

fn check(hr: i32) -> Result<()> {
    if hr < 0 {
        Err(anyhow!(hr_text(hr)))
    } else {
        Ok(())
    }
}

fn win(e: windows::core::Error) -> anyhow::Error {
    anyhow!(hr_text(e.code().0))
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    unsafe { PCWSTR(p).to_string().unwrap_or_default() }
}

/// Go's windows.GUID.String: "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}", as
/// state.json and the journal hold the IDs.
pub(super) fn guid_text(g: &GUID) -> String {
    let d = g.data4;
    format!(
        "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
        g.data1, g.data2, g.data3, d[0], d[1], d[2], d[3], d[4], d[5], d[6], d[7]
    )
}

fn filetime(t: i64) -> Option<DateTime<Local>> {
    if t <= 0 {
        return None;
    }
    // 100 ns since 1601 -> Unix
    let unix = t / 10_000_000 - 11_644_473_600;
    let ns = (t % 10_000_000) * 100;
    Local.timestamp_opt(unix, ns as u32).single()
}

fn vssapi() -> Option<HMODULE> {
    unsafe { LoadLibraryW(windows::core::w!("vssapi.dll")).ok() }
}

fn proc(name: windows::core::PCSTR) -> Option<unsafe extern "system" fn() -> isize> {
    unsafe { GetProcAddress(vssapi()?, name) }
}

/// COM runs on its own thread (Go: withCOM, on a locked OS thread).
fn with_com<T: Send>(f: impl FnOnce() -> Result<T> + Send) -> Result<T> {
    static SECURITY: Once = Once::new();
    std::thread::scope(|sc| {
        sc.spawn(|| {
            let hr = unsafe { CoInitializeEx(None, COINIT_MULTITHREADED) };
            if hr.is_err() {
                return Err(anyhow!("COM: {}", hr_text(hr.0)));
            }
            SECURITY.call_once(|| unsafe {
                let _ = CoInitializeSecurity(
                    None,
                    -1,
                    None,
                    None,
                    RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
                    RPC_C_IMP_LEVEL_IDENTIFY,
                    None,
                    EOAC_NONE,
                    None,
                );
            });
            let r = f();
            unsafe { CoUninitialize() };
            r
        })
        .join()
        .unwrap_or_else(|_| Err(anyhow!("COM: panic")))
    })
}

/// IVssBackupComponents through its vtable.
struct Backup(*mut *const usize);

impl Drop for Backup {
    fn drop(&mut self) {
        let f: unsafe extern "system" fn(*mut c_void) -> u32 =
            unsafe { std::mem::transmute(self.slot(2)) };
        unsafe { f(self.0.cast()) };
    }
}

impl Backup {
    fn slot(&self, i: usize) -> usize {
        unsafe { *(*self.0).add(i) }
    }
    fn this(&self) -> *mut c_void {
        self.0.cast()
    }

    /// backupComponents: made, initialised for backup, in context ctx.
    fn new(ctx: i32) -> Result<Backup> {
        let create = proc(s!("CreateVssBackupComponentsInternal"))
            .ok_or_else(|| anyhow!(super::UNAVAILABLE))?;
        let create: unsafe extern "system" fn(*mut *mut *const usize) -> i32 =
            unsafe { std::mem::transmute(create) };
        let mut p = std::ptr::null_mut();
        check(unsafe { create(&mut p) })
            .map_err(|e| anyhow!("no Volume Shadow Copy on this system: {e}"))?;
        let b = Backup(p);
        let init: unsafe extern "system" fn(*mut c_void, *const u16) -> i32 =
            unsafe { std::mem::transmute(b.slot(5)) };
        check(unsafe { init(b.this(), std::ptr::null()) })?;
        let set: unsafe extern "system" fn(*mut c_void, i32) -> i32 =
            unsafe { std::mem::transmute(b.slot(35)) };
        check(unsafe { set(b.this(), ctx) })?;
        Ok(b)
    }
}

fn wait_async(p: *mut c_void, ms: u32) -> Result<()> {
    let a = unsafe { IVssAsync::from_raw(p) };
    unsafe { a.Wait(ms) }.map_err(win)?;
    let mut hr = HRESULT(0);
    unsafe { a.QueryStatus(&mut hr, std::ptr::null_mut()) }.map_err(win)?;
    if hr.0 != VSS_S_ASYNC_FINISHED {
        check(hr.0)?;
        return Err(anyhow!("Windows didn't finish the copy in time"));
    }
    Ok(())
}

fn snapshot_prop(p: &VSS_SNAPSHOT_PROP) -> Copy {
    Copy {
        id: guid_text(&p.m_SnapshotId),
        device: from_wide(p.m_pwszSnapshotDeviceObject),
        volume: from_wide(p.m_pwszOriginalVolumeName),
        created: filetime(p.m_tsCreationTimestamp),
        ours: false,
        kind: KIND_OTHER.into(),
    }
}

fn free_prop(p: &mut VSS_SNAPSHOT_PROP) {
    if let Some(f) = proc(s!("VssFreeSnapshotPropertiesInternal")) {
        let f: unsafe extern "system" fn(*mut VSS_SNAPSHOT_PROP) =
            unsafe { std::mem::transmute(f) };
        unsafe { f(p) };
    }
}

pub(super) fn parse_guid(id: &str) -> Option<GUID> {
    let h: String = id.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    if h.len() != 32 {
        return None;
    }
    u128::from_str_radix(&h, 16).ok().map(GUID::from_u128)
}

fn diff_mgmt() -> Result<IVssDifferentialSoftwareSnapshotMgmt> {
    unsafe {
        let m: IVssSnapshotMgmt =
            CoCreateInstance(&VssSnapshotMgmt, None, CLSCTX_ALL).map_err(win)?;
        let u = m
            .GetProviderMgmtInterface(
                SOFTWARE_PROVIDER,
                &IVssDifferentialSoftwareSnapshotMgmt::IID,
            )
            .map_err(win)?;
        u.cast().map_err(win)
    }
}

fn volume_path(p: &str) -> Result<String> {
    let mut b = [0u16; 1024];
    unsafe { GetVolumePathNameW(&HSTRING::from(p), &mut b) }.map_err(win)?;
    Ok(from_wide(b.as_ptr()))
}

fn volume_name(mount: &str) -> Result<String> {
    let mut b = [0u16; 128];
    unsafe { GetVolumeNameForVolumeMountPointW(&HSTRING::from(mount), &mut b) }.map_err(win)?;
    Ok(from_wide(b.as_ptr()))
}

impl System for Vss {
    fn supported(&self) -> bool {
        proc(s!("CreateVssBackupComponentsInternal")).is_some()
    }

    fn volume_of(&self, path: &str) -> Result<String> {
        volume_name(&volume_path(path)?)
    }

    fn disk_name(&self, vol: &str) -> String {
        let mut b = vec![0u16; 1024];
        let mut n = 0u32;
        let ok =
            unsafe { GetVolumePathNamesForVolumeNameW(&HSTRING::from(vol), Some(&mut b), &mut n) };
        let first = if ok.is_ok() {
            from_wide(b.as_ptr())
        } else {
            String::new()
        };
        if first.is_empty() {
            vol.to_string()
        } else {
            first.trim_end_matches('\\').to_string()
        }
    }

    fn create(&self, vol: &str) -> Result<Copy> {
        let vol = vol.to_string();
        with_com(move || {
            let b = Backup::new(VSS_CTX_CLIENT_ACCESSIBLE)?;
            unsafe {
                let set_state: unsafe extern "system" fn(
                    *mut c_void,
                    bool,
                    bool,
                    i32,
                    bool,
                ) -> i32 = std::mem::transmute(b.slot(6));
                check(set_state(b.this(), false, false, VSS_BT_COPY, false))?;
                let w = wide(&vol);
                let supported: unsafe extern "system" fn(
                    *mut c_void,
                    GUID,
                    *const u16,
                    *mut i32,
                ) -> i32 = std::mem::transmute(b.slot(44));
                let mut ok = 0;
                check(supported(b.this(), GUID::zeroed(), w.as_ptr(), &mut ok))?;
                if ok == 0 {
                    return Err(anyhow!(hr_text(0x8004230cu32 as i32)));
                }
                let start: unsafe extern "system" fn(*mut c_void, *mut GUID) -> i32 =
                    std::mem::transmute(b.slot(36));
                let mut set = GUID::zeroed();
                check(start(b.this(), &mut set))?;
                let add: unsafe extern "system" fn(
                    *mut c_void,
                    *const u16,
                    GUID,
                    *mut GUID,
                ) -> i32 = std::mem::transmute(b.slot(37));
                let mut id = GUID::zeroed();
                check(add(b.this(), w.as_ptr(), GUID::zeroed(), &mut id))?;
                let do_set: unsafe extern "system" fn(*mut c_void, *mut *mut c_void) -> i32 =
                    std::mem::transmute(b.slot(38));
                let mut a = std::ptr::null_mut();
                check(do_set(b.this(), &mut a))?;
                wait_async(a, 5 * 60 * 1000)?;
                let get: unsafe extern "system" fn(
                    *mut c_void,
                    GUID,
                    *mut VSS_SNAPSHOT_PROP,
                ) -> i32 = std::mem::transmute(b.slot(42));
                let mut prop = VSS_SNAPSHOT_PROP::default();
                let mut c = if get(b.this(), id, &mut prop) >= 0 {
                    let c = snapshot_prop(&prop);
                    free_prop(&mut prop);
                    c
                } else {
                    Copy {
                        id: guid_text(&id),
                        volume: vol.clone(),
                        created: Some(Local::now()),
                        ..Default::default()
                    }
                };
                c.ours = true;
                c.kind = KIND_ABA.into();
                Ok(c)
            }
        })
    }

    fn list_all(&self) -> Result<Vec<Copy>> {
        with_com(|| {
            let b = Backup::new(VSS_CTX_ALL)?;
            let query: unsafe extern "system" fn(
                *mut c_void,
                GUID,
                i32,
                i32,
                *mut *mut c_void,
            ) -> i32 = unsafe { std::mem::transmute(b.slot(43)) };
            let mut e = std::ptr::null_mut();
            check(unsafe {
                query(
                    b.this(),
                    GUID::zeroed(),
                    VSS_OBJECT_NONE,
                    VSS_OBJECT_SNAPSHOT,
                    &mut e,
                )
            })?;
            if e.is_null() {
                return Ok(Vec::new());
            }
            let e = unsafe { IVssEnumObject::from_raw(e) };
            let mut out = Vec::new();
            loop {
                let mut prop = [VSS_OBJECT_PROP::default()];
                let mut n = 0u32;
                if unsafe { e.Next(&mut prop, &mut n) }.is_err() || n == 0 {
                    break;
                }
                let snap = unsafe { &mut prop[0].Obj.Snap };
                let c = snapshot_prop(snap);
                free_prop(snap);
                if !c.volume.is_empty() {
                    out.push(c);
                }
            }
            Ok(out)
        })
    }

    fn delete(&self, id: &str) -> Result<()> {
        let g = parse_guid(id).ok_or_else(|| anyhow!("not a copy's ID: {id:?}"))?;
        with_com(move || {
            let b = Backup::new(VSS_CTX_ALL)?;
            let del: unsafe extern "system" fn(
                *mut c_void,
                GUID,
                i32,
                i32,
                *mut i32,
                *mut GUID,
            ) -> i32 = unsafe { std::mem::transmute(b.slot(39)) };
            let (mut n, mut nd) = (0, GUID::zeroed());
            let hr = unsafe { del(b.this(), g, VSS_OBJECT_SNAPSHOT, 1, &mut n, &mut nd) };
            // guess: a copy already gone counts as deleted.
            if hr == VSS_E_OBJECT_NOT_FOUND {
                return Ok(());
            }
            check(hr)
        })
    }

    fn gone(&self, device: &str) -> bool {
        let a = unsafe { GetFileAttributesW(&HSTRING::from(format!("{device}\\"))) };
        if a != INVALID_FILE_ATTRIBUTES {
            return false;
        }
        let e = std::io::Error::last_os_error().raw_os_error().unwrap_or(0);
        matches!(e, 2 | 3 | 123 | 161 | 21)
    }

    fn open(&self, c: &Copy) -> Result<Box<dyn Reader>> {
        if c.device.is_empty() {
            return Err(anyhow!("Windows didn't say where this copy is"));
        }
        if self.gone(&c.device) {
            return Err(anyhow!("this copy no longer exists"));
        }
        Ok(Box::new(WinReader { c: c.clone() }))
    }

    fn space(&self, vol: &str) -> Result<Space> {
        let (mut free, mut total) = (0u64, 0u64);
        unsafe {
            GetDiskFreeSpaceExW(&HSTRING::from(vol), Some(&mut free), Some(&mut total), None)
        }
        .map_err(win)?;
        let v = vol.to_string();
        let (known, used, max) = with_com(move || {
            let m = diff_mgmt()?;
            let w = wide(&v);
            let e: IVssEnumMgmtObject =
                unsafe { m.QueryDiffAreasForVolume(w.as_ptr()) }.map_err(win)?;
            let (mut found, mut used, mut max) = (false, 0i64, 0i64);
            loop {
                let mut prop = [VSS_MGMT_OBJECT_PROP::default()];
                let mut n = 0u32;
                if unsafe { e.Next(&mut prop, &mut n) }.is_err() || n == 0 {
                    break;
                }
                if prop[0].Type == VSS_MGMT_OBJECT_DIFF_AREA {
                    let d = unsafe { prop[0].Obj.DiffArea };
                    used += d.m_llUsedDiffSpace;
                    if !found {
                        max = d.m_llMaximumDiffSpace;
                    }
                    found = true;
                    unsafe {
                        CoTaskMemFree(Some(d.m_pwszVolumeName as *const c_void));
                        CoTaskMemFree(Some(d.m_pwszDiffAreaVolumeName as *const c_void));
                    }
                }
            }
            Ok((found, used, max))
        })
        .unwrap_or((false, 0, 0));
        Ok(Space {
            total: total as i64,
            free: free as i64,
            known,
            used,
            max,
            others: 0,
        })
    }

    fn resize(&self, vol: &str, size: i64) -> Result<()> {
        let v = vol.to_string();
        with_com(move || {
            let m = diff_mgmt()?;
            let w = wide(&v);
            match unsafe { m.ChangeDiffAreaMaximumSize(w.as_ptr(), w.as_ptr(), size) } {
                // guess: a disk with no shadow storage yet gets one.
                Err(e) if e.code().0 == VSS_E_OBJECT_NOT_FOUND => {
                    unsafe { m.AddDiffArea(w.as_ptr(), w.as_ptr(), size) }.map_err(win)
                }
                r => r.map_err(win),
            }
        })
    }

    fn evicted(&self, since: DateTime<Local>) -> bool {
        let t = (since - Duration::minutes(1))
            .with_timezone(&chrono::Utc)
            .format("%Y-%m-%dT%H:%M:%S%.3fZ");
        let q = format!(
            "*[System[Provider[@Name='volsnap'] and (EventID=25 or EventID=33 or EventID=35 or EventID=36) and TimeCreated[@SystemTime>='{t}']]]"
        );
        unsafe {
            // EvtQueryChannelPath | EvtQueryReverseDirection
            if let Ok(h) = EvtQuery(
                None,
                &HSTRING::from("System"),
                &HSTRING::from(q),
                0x1 | 0x200,
            ) {
                let mut ev = [0isize; 1];
                let mut n = 0u32;
                let found = EvtNext(h, &mut ev, 1000, 0, &mut n).is_ok() && n > 0;
                if n > 0 {
                    let _ = EvtClose(windows::Win32::System::EventLog::EVT_HANDLE(ev[0]));
                }
                let _ = EvtClose(h);
                if found {
                    return true;
                }
            }
            // A feature update installs Windows anew and drops every copy.
            let mut d = 0u32;
            let mut sz = 4u32;
            let r = RegGetValueW(
                HKEY_LOCAL_MACHINE,
                windows::core::w!(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"),
                windows::core::w!("InstallDate"),
                RRF_RT_REG_DWORD,
                None,
                Some(&mut d as *mut u32 as *mut c_void),
                Some(&mut sz),
            );
            r.is_ok() && d as i64 >= since.timestamp()
        }
    }

    fn service_problem(&self) -> String {
        unsafe {
            let Ok(m) = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_CONNECT) else {
                return String::new();
            };
            let out = match OpenServiceW(m, windows::core::w!("VSS"), SERVICE_QUERY_CONFIG) {
                Err(e) if e.code() == ERROR_SERVICE_DOES_NOT_EXIST.to_hresult() => {
                    "Windows' Volume Shadow Copy service is missing".to_string()
                }
                Err(_) => String::new(),
                Ok(s) => {
                    let mut buf = vec![0u64; 1024];
                    let mut need = 0u32;
                    let p = buf.as_mut_ptr() as *mut QUERY_SERVICE_CONFIGW;
                    let r = QueryServiceConfigW(s, Some(p), (buf.len() * 8) as u32, &mut need);
                    let _ = CloseServiceHandle(s);
                    if r.is_ok() && (*p).dwStartType == SERVICE_DISABLED {
                        "Windows' Volume Shadow Copy service is disabled (Services, \"Volume Shadow Copy\": set it to Manual)".to_string()
                    } else {
                        String::new()
                    }
                }
            };
            let _ = CloseServiceHandle(m);
            out
        }
    }
}

/// Reads live paths from inside a copy (Go: undo.winReader).
struct WinReader {
    c: Copy,
}

impl Reader for WinReader {
    fn path(&mut self, p: &str) -> Result<String> {
        let mount = volume_path(p).map_err(|e| anyhow!("the disk of {p}: {e}"))?;
        let vol = volume_name(&mount).map_err(|e| anyhow!("the disk of {p}: {e}"))?;
        if !vol.eq_ignore_ascii_case(&self.c.volume) {
            return Err(anyhow!("the disk of {p}: not the copy's disk"));
        }
        let rel = p.get(mount.len()..).unwrap_or("").trim_start_matches('\\');
        Ok(format!("{}\\{rel}", self.c.device))
    }
}
