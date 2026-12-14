//! Go: closed package `internal/safefile` (re-implemented from ABA 0.12.3's aba.exe).
//!
//! Looks at files a suspicious program touched without being tricked by them:
//! every path is opened component by component from the drive's root with
//! `OBJ_DONT_REPARSE` / `FILE_OPEN_REPARSE_POINT` (links are never followed),
//! oplocked files are not waited for (`FILE_COMPLETE_IF_OPLOCKED`), only local
//! drive letters are accepted and every look is bounded in time and in number.

use std::fs::File;
use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicI32, AtomicI64, Ordering};
use std::sync::{Arc, mpsc};
use std::time::{Duration, Instant};

use chrono::{DateTime, Local};
use sha2::{Digest, Sha256};
use windows::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows::Wdk::Storage::FileSystem::{FILE_OPEN, NTCREATEFILE_CREATE_OPTIONS, NtCreateFile};
use windows::Win32::Foundation::{
    CloseHandle, HANDLE, NTSTATUS, OBJECT_ATTRIBUTE_FLAGS, UNICODE_STRING,
};
use windows::Win32::Security::{SECURITY_QUALITY_OF_SERVICE, SecurityIdentification};
use windows::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_ACCESS_RIGHTS, FILE_ATTRIBUTE_TAG_INFO,
    FILE_BASIC_INFO, FILE_BEGIN, FILE_FLAGS_AND_ATTRIBUTES, FILE_ID_INFO, FILE_SHARE_MODE,
    FILE_TYPE_DISK, FileAttributeTagInfo, FileBasicInfo, FileIdInfo, GetDriveTypeW,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType,
    GetFinalPathNameByHandleW, OPEN_EXISTING, ReadFile, SetFilePointerEx, VOLUME_NAME_NT,
};
use windows::Win32::System::IO::DeviceIoControl;
use windows::core::{HSTRING, PWSTR};

use crate::provenance::{self, Provenance};

// Why a file wasn't looked at. These texts reach alerts and reports.
const STREAM: &str = "a hidden part (a stream) of another file, so ABA didn't look at it";
const REMOTE: &str = "on another computer (or not a plain file): ABA didn't look at it";
const NOT_DRIVE: &str = "not on a drive letter, so ABA didn't look at it";
const CLOUD: &str = "stored in the cloud, not downloaded, so ABA didn't read it";
const NOT_PLAIN: &str = "not a plain file";
const LINK: &str = "it's reached through a link, so ABA didn't follow it";
const COULDNT_OPEN: &str = "ABA couldn't open it";
const HELD: &str = "another program is holding it, so ABA didn't wait for it";
const OLD_WINDOWS: &str = "ABA can't look at it safely on this version of Windows";
const NOT_THERE: &str = "it isn't there";
const TOO_BIG: &str = "too big to fingerprint";
const TOO_LONG: &str = "reading it took too long";
const TOO_MANY: &str = "ABA had too many other files to look at just then";
const OWN_FAILED: &str = "ABA's own look at it failed";

// NTSTATUS values the opens react to.
const STATUS_INVALID_PARAMETER: u32 = 0xC000_000D;
const STATUS_REPARSE_POINT_ENCOUNTERED: u32 = 0xC000_050B;
const STATUS_OPLOCK_BREAK_IN_PROGRESS: u32 = 0x108;
const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xC000_0034;
const STATUS_OBJECT_PATH_NOT_FOUND: u32 = 0xC000_003A;
const STATUS_FILE_IS_A_DIRECTORY: u32 = 0xC000_00BA;

// Access rights, create options and object attributes.
const FILE_READ_DATA: u32 = 0x1;
const FILE_READ_ATTRIBUTES: u32 = 0x80;
const SYNCHRONIZE: u32 = 0x0010_0000;
const FILE_DIRECTORY_FILE: u32 = 0x1;
const FILE_NON_DIRECTORY_FILE: u32 = 0x40;
const FILE_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
const FILE_SYNCHRONOUS_IO_NONALERT: u32 = 0x20;
const FILE_COMPLETE_IF_OPLOCKED: u32 = 0x100;
const OBJ_CASE_INSENSITIVE: u32 = 0x40;
const OBJ_DONT_REPARSE: u32 = 0x1000;

const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
const FILE_ATTRIBUTE_RECALL_ON_OPEN: u32 = 0x40000;
const FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS: u32 = 0x40_0000;

const FSCTL_GET_REPARSE_POINT: u32 = 0x900a8;
const FSCTL_READ_FILE_USN_DATA: u32 = 0x900eb;
const IO_REPARSE_TAG_MOUNT_POINT: u32 = 0xA000_0003;
const IO_REPARSE_TAG_SYMLINK: u32 = 0xA000_000C;

/// At most this many looks run at once (Go: a counter around `go`).
const MAX_LOOKS: i32 = 32;

/// What identifies one version of a file: if any of it changes, the file did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Stamp {
    pub id: String,
    pub size: i64,
    /// The change time, as a raw FILETIME.
    pub changed: i64,
    pub usn: i64,
}

impl Stamp {
    /// `ID|Size|Changed|USN`, or "" when the file has no ID.
    pub fn ident(&self) -> String {
        if self.id.is_empty() {
            return String::new();
        }
        format!("{}|{}|{}|{}", self.id, self.size, self.changed, self.usn)
    }

    /// Like [`Stamp::ident`], but "" when the volume keeps no change journal
    /// (without a USN a stamp can't prove the file is unchanged).
    pub fn key(&self) -> String {
        if self.usn == 0 {
            return String::new();
        }
        self.ident()
    }
}

/// What a look at a file found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    pub id: String,
    pub size: i64,
    pub changed: i64,
    pub usn: i64,
    /// Set (and nothing read) when the file is a bait: `Options::bait` named it.
    pub bait: String,
    pub sha256: String,
    pub signature: Option<Provenance>,
    /// Why the file wasn't (fully) looked at.
    pub skip: String,
    pub missing: bool,
    /// Its `Zone.Identifier` stream (where it was downloaded from).
    pub zone: Vec<u8>,
}

impl Facts {
    pub fn stamp(&self) -> Stamp {
        Stamp {
            id: self.id.clone(),
            size: self.size,
            changed: self.changed,
            usn: self.usn,
        }
    }
}

/// Bait lookup by file ID; returns the bait's name or "".
pub type BaitFn = Arc<dyn Fn(&str) -> String + Send + Sync>;

/// How far a [`look`] goes.
#[derive(Clone, Default)]
pub struct Options {
    /// Files bigger than this aren't hashed (0: no limit).
    pub max_hash: i64,
    /// Reading stops after this (Go: a zero `time.Time` is `None`).
    pub deadline: Option<Instant>,
    pub bait: Option<BaitFn>,
    pub no_hash: bool,
    pub no_signature: bool,
    pub zone_only: bool,
}

/// Go's `FileAttrs` result. guess: the Go type is unnamed in the binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attrs {
    pub id: String,
    pub size: i64,
    pub modified: DateTime<Local>,
    pub created: DateTime<Local>,
}

static LOGF: OnceLock<fn(&str)> = OnceLock::new();

/// Where safefile reports trouble (Go: a package-level logger hook). guess: the name.
pub fn set_logf(f: fn(&str)) {
    let _ = LOGF.set(f);
}

fn logf(msg: &str) {
    if let Some(f) = LOGF.get() {
        f(msg);
    }
}

static RUNNING: AtomicI32 = AtomicI32::new(0);
static LAST_WARN: AtomicI64 = AtomicI64::new(0);

/// Runs f on its own thread unless [`MAX_LOOKS`] looks are already under way
/// (some may be stuck on a file that never answers); then it refuses and
/// returns false.
pub fn go(f: impl FnOnce() + Send + 'static) -> bool {
    if RUNNING.fetch_add(1, Ordering::SeqCst) + 1 > MAX_LOOKS {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        let now = chrono::Utc::now().timestamp();
        let last = LAST_WARN.load(Ordering::SeqCst);
        if now - last >= 60
            && LAST_WARN
                .compare_exchange(last, now, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
        {
            logf(&format!(
                "ABA's file looks are all taken ({MAX_LOOKS} under way, some stuck: a file that never answers): new ones are refused until they end"
            ));
        }
        return false;
    }
    let spawned = std::thread::Builder::new().spawn(move || {
        if let Err(p) = std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
            let msg = p
                .downcast_ref::<&str>()
                .map(|s| s.to_string())
                .or_else(|| p.downcast_ref::<String>().cloned())
                .unwrap_or_default();
            logf(&format!("PANIC in a file look: {msg}"));
        }
        RUNNING.fetch_sub(1, Ordering::SeqCst);
    });
    if spawned.is_err() {
        RUNNING.fetch_sub(1, Ordering::SeqCst);
        return false;
    }
    true
}

/// Runs f through [`go`] and waits at most d for it. Go returns `(T, why)`;
/// here the why is the error.
pub fn bounded_why<T: Send + 'static>(
    d: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, &'static str> {
    let (tx, rx) = mpsc::sync_channel(1);
    if !go(move || {
        let _ = tx.send(f());
    }) {
        return Err(TOO_MANY);
    }
    rx.recv_timeout(d).map_err(|_| TOO_LONG)
}

/// Whether path names another computer (a UNC path, also in its NT spellings).
pub fn remote(path: &str) -> bool {
    let p = path.to_lowercase();
    if p.starts_with(r"\\?\unc\") || p.starts_with(r"\device\mup\") || p.starts_with(r"\??\unc\") {
        return true;
    }
    if [r"\\?\", r"\\.\", r"\??\", r"\device\"]
        .iter()
        .any(|x| p.starts_with(x))
    {
        return false;
    }
    p.starts_with(r"\\")
}

/// Splits `X:\a\b` into `X:\` and `a\b`, refusing anything that isn't a plain
/// path on a drive letter (`.`/`..`, empty parts, wildcards, streams).
fn split(path: &str) -> Option<(&str, &str)> {
    let b = path.as_bytes();
    if b.len() < 4 || b[1] != b':' || b[2] != b'\\' || !b[0].is_ascii_alphabetic() {
        return None;
    }
    let rest = &path[3..];
    let ok = rest.split('\\').all(|p| {
        !p.is_empty() && p != "." && p != ".." && !p.contains(|c| "/*?\"<>|:".contains(c))
    });
    ok.then(|| (&path[..3], rest))
}

/// An owned handle, closed on drop.
struct H(HANDLE);

impl Drop for H {
    fn drop(&mut self) {
        // SAFETY: the handle is owned and closed once.
        unsafe {
            let _ = CloseHandle(self.0);
        }
    }
}

impl H {
    fn into_file(self) -> File {
        let raw = self.0.0;
        std::mem::forget(self);
        // SAFETY: ownership of the handle moves into the File.
        unsafe { File::from_raw_handle(raw) }
    }
}

#[derive(Debug)]
enum NtErr {
    Status(u32),
    /// Go: errors.New("held under an oplock").
    Busy,
    /// Go: errors.New("not the same file").
    Changed,
}

impl NtErr {
    fn is(&self, st: u32) -> bool {
        matches!(self, NtErr::Status(s) if *s == st)
    }

    fn message(&self) -> String {
        match self {
            NtErr::Status(s) => {
                windows::core::Error::from_hresult(NTSTATUS(*s as i32).to_hresult()).message()
            }
            NtErr::Busy => "held under an oplock".into(),
            NtErr::Changed => "not the same file".into(),
        }
    }
}

/// The drive's root directory, if it's a local drive (removable, fixed or CD).
fn root_of(vol: &str) -> Option<H> {
    // SAFETY: plain Win32 calls with valid arguments.
    unsafe {
        let t = GetDriveTypeW(&HSTRING::from(vol));
        if !(t == 2 || t == 3 || t == 5) {
            return None; // Go: errors.New("not a local drive")
        }
        CreateFileW(
            &HSTRING::from(vol),
            SYNCHRONIZE | FILE_READ_ATTRIBUTES | 0x20 | FILE_READ_DATA,
            FILE_SHARE_MODE(7),
            None,
            OPEN_EXISTING,
            FILE_FLAGS_AND_ATTRIBUTES(0x0200_0000), // FILE_FLAG_BACKUP_SEMANTICS
            None,
        )
        .ok()
        .map(H)
    }
}

/// NtCreateFile of name relative to root, never waiting on an oplock.
fn nt_create(root: HANDLE, name: &str, access: u32, opts: u32, attrs: u32) -> Result<H, NtErr> {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let bytes = (wide.len() * 2) as u16;
    wide.push(0);
    let us = UNICODE_STRING {
        Length: bytes,
        MaximumLength: bytes + 2,
        Buffer: PWSTR(wide.as_mut_ptr()),
    };
    let qos = SECURITY_QUALITY_OF_SERVICE {
        Length: size_of::<SECURITY_QUALITY_OF_SERVICE>() as u32,
        ImpersonationLevel: SecurityIdentification,
        ContextTrackingMode: 0,
        EffectiveOnly: 0,
    };
    let oa = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: root,
        ObjectName: &us,
        Attributes: OBJECT_ATTRIBUTE_FLAGS(attrs),
        SecurityQualityOfService: &qos,
        ..Default::default()
    };
    let mut iosb = Default::default();
    let mut h = HANDLE::default();
    // SAFETY: every pointer is valid for the call.
    let st = unsafe {
        NtCreateFile(
            &mut h,
            FILE_ACCESS_RIGHTS(access | SYNCHRONIZE),
            &oa,
            &mut iosb,
            None,
            FILE_FLAGS_AND_ATTRIBUTES(0),
            FILE_SHARE_MODE(7),
            FILE_OPEN,
            NTCREATEFILE_CREATE_OPTIONS(
                opts | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
            ),
            None,
            0,
        )
    }
    .0 as u32;
    if st == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        drop(H(h));
        return Err(NtErr::Busy);
    }
    if st != 0 {
        return Err(NtErr::Status(st));
    }
    Ok(H(h))
}

/// Opens a file (not a directory) relative to root without following anything.
fn nt_open(root: HANDLE, name: &str, access: u32) -> Result<H, NtErr> {
    nt_create(
        root,
        name,
        access,
        FILE_OPEN_REPARSE_POINT | FILE_NON_DIRECTORY_FILE,
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
    )
}

fn file_info(h: HANDLE) -> Option<BY_HANDLE_FILE_INFORMATION> {
    let mut fi = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: fi is valid for the call.
    unsafe { GetFileInformationByHandle(h, &mut fi) }
        .ok()
        .map(|_| fi)
}

fn is_disk(h: HANDLE) -> bool {
    // SAFETY: plain query.
    (unsafe { GetFileType(h) }) == FILE_TYPE_DISK
}

/// The reparse tag of h, or 0 when it isn't a reparse point.
fn tag_of(h: HANDLE) -> u32 {
    let mut ti = FILE_ATTRIBUTE_TAG_INFO::default();
    // SAFETY: ti is valid for its size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileAttributeTagInfo,
            &mut ti as *mut _ as *mut _,
            size_of::<FILE_ATTRIBUTE_TAG_INFO>() as u32,
        )
    };
    if ok.is_err() || ti.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return 0;
    }
    ti.ReparseTag
}

/// Cloud files (`IO_REPARSE_TAG_CLOUD_*`) and AppExecLinks-like 0x9000001c are
/// data, not links.
fn plain_tag(tag: u32) -> bool {
    tag & 0xffff_0fff == 0x9000_001a || tag == 0x9000_001c
}

/// A name surrogate (symlink, junction...) that the walk must not cross.
fn is_link(tag: u32) -> bool {
    tag != 0 && !plain_tag(tag) && tag & 0x2000_0000 != 0
}

enum Walk {
    Link,
    Err(NtErr),
}

/// Opens rest one component at a time (for Windows versions or volumes
/// where OBJ_DONT_REPARSE stops at any reparse point), refusing links.
fn walk_open(root: HANDLE, rest: &str, last_opts: u32) -> Result<H, Walk> {
    let parts: Vec<&str> = rest.split('\\').collect();
    let mut cur: Option<H> = None;
    for (i, part) in parts.iter().enumerate() {
        let opts = if i == parts.len() - 1 { last_opts } else { 0 } | FILE_OPEN_REPARSE_POINT;
        let base = cur.as_ref().map_or(root, |h| h.0);
        let r = nt_create(
            base,
            part,
            FILE_READ_ATTRIBUTES,
            opts,
            OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        );
        drop(cur.take());
        let h = r.map_err(Walk::Err)?;
        if is_link(tag_of(h.0)) {
            return Err(Walk::Link);
        }
        cur = Some(h);
    }
    // split never yields an empty rest.
    cur.ok_or(Walk::Err(NtErr::Status(STATUS_INVALID_PARAMETER)))
}

/// What [`open_for`] found.
struct Opened {
    h: Option<H>,
    fi: BY_HANDLE_FILE_INFORMATION,
    why: &'static str,
    missing: bool,
    /// A reparse point that is data (cloud, dedup...): reading must reopen it
    /// with the reparse processed and check it's still the same file.
    reparse: bool,
}

fn failed(why: &'static str, missing: bool) -> Opened {
    Opened {
        h: None,
        fi: Default::default(),
        why,
        missing,
        reparse: false,
    }
}

/// Opens path for its attributes. With cloud_ok a cloud-only file is returned
/// open (with its why) instead of refused.
fn open_for(path: &str, cloud_ok: bool) -> Opened {
    let Some((vol, rest)) = split(path) else {
        let b = path.as_bytes();
        let why = if b.len() > 3 && b[1] == b':' && b[2..].contains(&b':') {
            STREAM
        } else if remote(path) {
            REMOTE
        } else {
            NOT_DRIVE
        };
        return failed(why, false);
    };
    let Some(root) = root_of(vol) else {
        return failed(NOT_DRIVE, false);
    };
    let mut r = nt_open(root.0, rest, FILE_READ_ATTRIBUTES);
    if matches!(&r, Err(e) if e.is(STATUS_REPARSE_POINT_ENCOUNTERED)) {
        r = match walk_open(root.0, rest, FILE_NON_DIRECTORY_FILE) {
            Ok(h) => Ok(h),
            Err(Walk::Link) => return failed(LINK, false),
            Err(Walk::Err(e)) => Err(e),
        };
    }
    let h = match r {
        Ok(h) => h,
        Err(e) if e.is(STATUS_INVALID_PARAMETER) => return failed(OLD_WINDOWS, false),
        Err(NtErr::Busy) => return failed(HELD, false),
        Err(e) if e.is(STATUS_OBJECT_NAME_NOT_FOUND) || e.is(STATUS_OBJECT_PATH_NOT_FOUND) => {
            return failed("", true);
        }
        Err(e) if e.is(STATUS_FILE_IS_A_DIRECTORY) => return failed(NOT_PLAIN, false),
        Err(_) => return failed(COULDNT_OPEN, false),
    };
    let fi = match is_disk(h.0).then(|| file_info(h.0)).flatten() {
        Some(fi) => fi,
        None => return failed(NOT_PLAIN, false),
    };
    let attrs = fi.dwFileAttributes;
    let tag = if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        tag_of(h.0)
    } else {
        0
    };
    let (why, reparse) =
        if attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0 {
            (CLOUD, false)
        } else if attrs & FILE_ATTRIBUTE_DIRECTORY != 0 {
            (NOT_PLAIN, false)
        } else if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 || plain_tag(tag) {
            ("", false)
        } else if tag == 0 || tag & 0x2000_0000 != 0 {
            (LINK, false)
        } else {
            ("", true)
        };
    if why == CLOUD && cloud_ok {
        return Opened {
            h: Some(h),
            fi,
            why,
            missing: false,
            reparse: false,
        };
    }
    if !why.is_empty() {
        return failed(why, false);
    }
    Opened {
        h: Some(h),
        fi,
        why: "",
        missing: false,
        reparse,
    }
}

/// Reopens h for reading (relative to itself, so no name is looked up again).
fn read_handle(h: &H, fi: &BY_HANDLE_FILE_INFORMATION, reparse: bool) -> Result<H, NtErr> {
    if !reparse {
        return nt_open(h.0, "", FILE_READ_DATA | FILE_READ_ATTRIBUTES);
    }
    let rh = nt_create(
        h.0,
        "",
        FILE_READ_DATA | FILE_READ_ATTRIBUTES,
        FILE_NON_DIRECTORY_FILE,
        OBJ_CASE_INSENSITIVE,
    )?;
    match file_info(rh.0) {
        Some(fi2) if id_of_handle(rh.0, &fi2) == id_of_handle(h.0, fi) => Ok(rh),
        _ => Err(NtErr::Changed),
    }
}

/// `vvvvvvvvhhhhhhhhllllllll` (volume serial, file index), plus `-` and the
/// high 64 bits of the 128-bit ID on volumes (ReFS) that use them.
fn id_of_handle(h: HANDLE, fi: &BY_HANDLE_FILE_INFORMATION) -> String {
    let mut id = format!(
        "{:08x}{:08x}{:08x}",
        fi.dwVolumeSerialNumber, fi.nFileIndexHigh, fi.nFileIndexLow
    );
    let mut info = FILE_ID_INFO::default();
    // SAFETY: info is valid for its size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileIdInfo,
            &mut info as *mut _ as *mut _,
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    let hi = &info.FileId.Identifier[8..16];
    if ok.is_ok() && hi.iter().any(|&b| b != 0) {
        id.push('-');
        for b in hi.iter().rev() {
            id.push_str(&format!("{b:02x}"));
        }
    }
    id
}

/// The file's ChangeTime (raw FILETIME), else its LastWriteTime.
fn change_time(h: HANDLE, fi: &BY_HANDLE_FILE_INFORMATION) -> i64 {
    let mut bi = FILE_BASIC_INFO::default();
    // SAFETY: bi is valid for its size.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            h,
            FileBasicInfo,
            &mut bi as *mut _ as *mut _,
            size_of::<FILE_BASIC_INFO>() as u32,
        )
    };
    if ok.is_ok() {
        return bi.ChangeTime;
    }
    filetime(
        fi.ftLastWriteTime.dwHighDateTime,
        fi.ftLastWriteTime.dwLowDateTime,
    )
}

fn filetime(high: u32, low: u32) -> i64 {
    ((high as i64) << 32) | low as i64
}

/// FILETIME to local time (Go: `time.Unix(0, ft.Nanoseconds())`).
fn to_time(ft: i64) -> DateTime<Local> {
    let ns = (ft - 116_444_736_000_000_000).saturating_mul(100);
    DateTime::from_timestamp_nanos(ns).with_timezone(&Local)
}

/// The file's last USN-journal entry, or 0 (no journal, or not NTFS/ReFS).
fn usn_of(h: HANDLE) -> i64 {
    let input: u32 = 0x30002; // READ_FILE_USN_DATA{MinMajorVersion: 2, MaxMajorVersion: 3}
    let mut out = [0u64; 0x80];
    let mut n = 0u32;
    // SAFETY: buffers are valid for their sizes.
    let ok = unsafe {
        DeviceIoControl(
            h,
            FSCTL_READ_FILE_USN_DATA,
            Some(&input as *const _ as *const _),
            4,
            Some(out.as_mut_ptr() as *mut _),
            0x400,
            Some(&mut n),
            None,
        )
    };
    if ok.is_err() || n < 0x20 {
        return 0;
    }
    match (out[0] >> 32) as u16 {
        2 => out[3] as i64,              // USN_RECORD_V2.Usn
        3 if n >= 0x30 => out[5] as i64, // USN_RECORD_V3.Usn
        _ => 0,
    }
}

fn read(h: HANDLE, buf: &mut [u8]) -> windows::core::Result<usize> {
    let mut n = 0u32;
    // SAFETY: buf and n are valid for the call.
    unsafe { ReadFile(h, Some(buf), Some(&mut n), None) }.map(|_| n as usize)
}

/// The file's `:Zone.Identifier` stream (at most 8 KiB).
fn zone_of(h: &H) -> Vec<u8> {
    let Ok(z) = nt_open(h.0, ":Zone.Identifier", FILE_READ_DATA) else {
        return Vec::new();
    };
    let mut buf = vec![0u8; 0x2000];
    let mut n = 0u32;
    // SAFETY: buf and n are valid for the call.
    let _ = unsafe { ReadFile(z.0, Some(&mut buf), Some(&mut n), None) };
    buf.truncate(n as usize);
    buf
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Looks at the file at path as far as opts says, never following a link,
/// waiting on an oplock or reading anything but the file itself.
pub fn look(path: &str, opts: &Options) -> Facts {
    let o = open_for(path, false);
    let Some(h) = o.h else {
        return Facts {
            skip: o.why.into(),
            missing: o.missing,
            ..Default::default()
        };
    };
    let fi = o.fi;
    let mut f = Facts {
        id: id_of_handle(h.0, &fi),
        size: filetime(fi.nFileSizeHigh, fi.nFileSizeLow),
        changed: change_time(h.0, &fi),
        usn: usn_of(h.0),
        ..Default::default()
    };
    if let Some(bait) = &opts.bait {
        let b = bait(&f.id);
        if !b.is_empty() {
            f.bait = b;
            return f;
        }
    }
    f.zone = zone_of(&h);
    if opts.zone_only {
        return f;
    }
    if !opts.no_hash && opts.max_hash > 0 && f.size > opts.max_hash {
        f.skip = TOO_BIG.into();
        return f;
    }
    let rh = match read_handle(&h, &fi, o.reparse) {
        Ok(rh) => rh,
        Err(NtErr::Changed) => {
            f.skip = LINK.into();
            return f;
        }
        Err(NtErr::Busy) => {
            f.skip = HELD.into();
            return f;
        }
        Err(_) => {
            f.skip = COULDNT_OPEN.into();
            return f;
        }
    };
    if opts.no_hash {
        if !opts.no_signature {
            f.signature = Some(verify_handle(path, &rh, f.size));
        }
        return f;
    }
    let mut sha = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut total = 0i64;
    loop {
        if opts.deadline.is_some_and(|d| Instant::now() > d) {
            f.skip = TOO_LONG.into();
            return f;
        }
        // ERROR_HANDLE_EOF ends the file like a 0-byte read.
        let (n, eof) = match read(rh.0, &mut buf) {
            Ok(n) => (n, false),
            Err(e) if e.code() == windows::Win32::Foundation::ERROR_HANDLE_EOF.to_hresult() => {
                (0, true)
            }
            Err(_) => {
                f.skip = COULDNT_OPEN.into();
                return f;
            }
        };
        sha.update(&buf[..n]);
        total += n as i64;
        if n == 0 || eof {
            break;
        }
        if opts.max_hash > 0 && total > opts.max_hash {
            f.skip = TOO_BIG.into();
            return f;
        }
    }
    f.sha256 = hex(&sha.finalize());
    // SAFETY: plain seek on an owned handle.
    let rewound = unsafe { SetFilePointerEx(rh.0, 0, None, FILE_BEGIN) }.is_ok();
    if rewound && !opts.no_signature {
        f.signature = Some(verify_handle(path, &rh, f.size));
    }
    f
}

/// Go: `provenance.VerifyHandle(path, h, size)` checks the open file itself.
/// shortcut: crate::provenance has no handle-based check yet, so this verifies
/// by path (a swap between the hash and the check goes unseen); switch to it
/// once provenance gains `verify_handle`.
fn verify_handle(path: &str, _h: &H, _size: i64) -> Provenance {
    provenance::verify(path)
}

/// The file's [`Stamp`], and why it couldn't be had (or, for a cloud-only
/// file, why it can't be read).
pub fn stat(path: &str) -> (Stamp, String) {
    let o = open_for(path, true);
    let Some(h) = o.h else {
        let why = if o.missing && o.why.is_empty() {
            NOT_THERE
        } else {
            o.why
        };
        return (Stamp::default(), why.into());
    };
    let st = Stamp {
        id: id_of_handle(h.0, &o.fi),
        size: filetime(o.fi.nFileSizeHigh, o.fi.nFileSizeLow),
        changed: change_time(h.0, &o.fi),
        usn: usn_of(h.0),
    };
    (st, o.why.into())
}

/// Whether path is a local plain file ABA could look at; the why is "" when
/// it simply isn't one (remote, not on a drive letter, a directory).
pub fn probe(path: &str) -> (bool, String) {
    let o = open_for(path, false);
    if o.h.is_some() {
        return (true, String::new());
    }
    if [REMOTE, NOT_DRIVE, NOT_PLAIN].contains(&o.why) {
        return (false, String::new());
    }
    (false, o.why.into())
}

/// The file's ID (see [`Stamp`]), also for a cloud-only file.
pub fn id(path: &str) -> Option<String> {
    let o = open_for(path, true);
    let h = o.h?;
    Some(id_of_handle(h.0, &o.fi))
}

/// Opens a bait (or its folder) by walking path from the root; links in
/// folders above it are followed when they stay on a local drive, a link at
/// the end never is.
fn open_local(path: &str, dir: bool, depth: i64) -> Option<H> {
    let (vol, rest) = split(path)?;
    if depth > 8 {
        return None;
    }
    let root = root_of(vol)?;
    let parts: Vec<&str> = rest.split('\\').collect();
    let last = parts.len() - 1;
    let mut cur: Option<H> = None;
    for (i, part) in parts.iter().enumerate() {
        let opts = if i != last || dir {
            FILE_DIRECTORY_FILE
        } else {
            FILE_NON_DIRECTORY_FILE
        } | FILE_OPEN_REPARSE_POINT;
        let base = cur.as_ref().map_or(root.0, |h| h.0);
        let r = nt_create(
            base,
            part,
            FILE_READ_ATTRIBUTES,
            opts,
            OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        );
        drop(cur.take());
        let h = r.ok()?;
        if is_link(tag_of(h.0)) {
            if i == last {
                return None;
            }
            let here = format!("{vol}{}", parts[..i].join("\\"));
            let target = local_link_target(&h, &here)?;
            let next = format!("{target}\\{}", parts[i + 1..].join("\\"));
            return open_local(&next, dir, depth + 1);
        }
        cur = Some(h);
    }
    cur.filter(|h| is_disk(h.0))
}

/// Where the junction or symlink h (inside folder dir) points, if that's a
/// plain path on a local drive letter.
fn local_link_target(h: &H, dir: &str) -> Option<String> {
    let mut buf = vec![0u8; 0x4000];
    let mut n = 0u32;
    // SAFETY: buf and n are valid for the call.
    unsafe {
        DeviceIoControl(
            h.0,
            FSCTL_GET_REPARSE_POINT,
            None,
            0,
            Some(buf.as_mut_ptr() as *mut _),
            0x4000,
            Some(&mut n),
            None,
        )
    }
    .ok()?;
    let n = n as usize;
    if n < 0x14 {
        return None;
    }
    let u16_at = |o: usize| u16::from_le_bytes([buf[o], buf[o + 1]]) as usize;
    let tag = u32::from_le_bytes(buf[0..4].try_into().ok()?);
    let (base, relative) = match tag {
        IO_REPARSE_TAG_MOUNT_POINT => (0x10, false),
        IO_REPARSE_TAG_SYMLINK => (0x14, buf[0x10] & 1 != 0),
        _ => return None,
    };
    let start = base + u16_at(8);
    let len = u16_at(10);
    if n < start + len || len % 2 != 0 {
        return None;
    }
    let wide: Vec<u16> = buf[start..start + len]
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let name = String::from_utf16_lossy(&wide);
    let name = name.split('\0').next().unwrap_or_default();
    let target = if relative {
        format!("{dir}\\{name}")
    } else {
        let b = name.as_bytes();
        if !(name.starts_with(r"\??\") && b.len() >= 7 && b[5] == b':' && b[6] == b'\\') {
            return None;
        }
        name[4..].to_string()
    };
    let t = crate::paths::clean_lexical(&target)
        .trim_end_matches('\\')
        .to_string();
    split(&format!("{t}\\x"))?;
    Some(t)
}

/// The bait's file ID, found by walking its path (see [`open_local`]).
pub fn bait_id(path: &str) -> Option<String> {
    let h = open_local(path, false, 0)?;
    let fi = file_info(h.0)?;
    Some(id_of_handle(h.0, &fi))
}

/// ID, size and times of a bait file.
pub fn file_attrs(path: &str) -> Option<Attrs> {
    let h = open_local(path, false, 0)?;
    let fi = file_info(h.0)?;
    Some(Attrs {
        id: id_of_handle(h.0, &fi),
        size: filetime(fi.nFileSizeHigh, fi.nFileSizeLow),
        modified: to_time(filetime(
            fi.ftLastWriteTime.dwHighDateTime,
            fi.ftLastWriteTime.dwLowDateTime,
        )),
        created: to_time(filetime(
            fi.ftCreationTime.dwHighDateTime,
            fi.ftCreationTime.dwLowDateTime,
        )),
    })
}

/// When the folder at path was created.
pub fn dir_created(path: &str) -> Option<DateTime<Local>> {
    let h = open_local(path, true, 0)?;
    let fi = file_info(h.0)?;
    Some(to_time(filetime(
        fi.ftCreationTime.dwHighDateTime,
        fi.ftCreationTime.dwLowDateTime,
    )))
}

/// Go's `*fs.PathError{Op: "open"}`.
fn open_err(kind: io::ErrorKind, path: &str, msg: &str) -> io::Error {
    io::Error::new(kind, format!("open {path}: {msg}"))
}

fn not_exist(path: &str) -> io::Error {
    open_err(io::ErrorKind::NotFound, path, "file does not exist")
}

/// Opens the file at path for reading, the safe way.
pub fn open_read(path: &str) -> io::Result<File> {
    let o = open_for(path, false);
    let Some(h) = o.h else {
        if o.missing {
            return Err(not_exist(path));
        }
        return Err(open_err(io::ErrorKind::Other, path, o.why));
    };
    match nt_open(h.0, "", FILE_READ_DATA | FILE_READ_ATTRIBUTES) {
        Ok(rh) => Ok(rh.into_file()),
        Err(NtErr::Busy) => Err(open_err(io::ErrorKind::Other, path, HELD)),
        Err(e) => Err(open_err(io::ErrorKind::Other, path, &e.message())),
    }
}

/// Opens the folder at path for listing, never through a link.
pub fn open_dir(path: &str) -> io::Result<File> {
    let Some((vol, rest)) = split(path) else {
        let why = if remote(path) { REMOTE } else { NOT_DRIVE };
        return Err(open_err(io::ErrorKind::Other, path, why));
    };
    let Some(root) = root_of(vol) else {
        return Err(open_err(io::ErrorKind::Other, path, NOT_DRIVE));
    };
    let mut r = nt_create(
        root.0,
        rest,
        FILE_READ_ATTRIBUTES,
        FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE,
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
    );
    if matches!(&r, Err(e) if e.is(STATUS_REPARSE_POINT_ENCOUNTERED)) {
        r = match walk_open(root.0, rest, FILE_DIRECTORY_FILE) {
            Ok(h) => Ok(h),
            Err(Walk::Link) => return Err(open_err(io::ErrorKind::Other, path, LINK)),
            Err(Walk::Err(e)) => Err(e),
        };
    }
    listable(r, path)
}

/// Opens the folder name inside dir (dir_path is dir's own path, Go's
/// `dir.Name()`).
pub fn open_dir_at(dir: &File, dir_path: &str, name: &str) -> io::Result<File> {
    let full = crate::gofs::j(&[dir_path, name]);
    if name.is_empty() || name == "." || name == ".." || name.contains(['\\', '/', ':']) {
        return Err(open_err(
            io::ErrorKind::InvalidInput,
            &full,
            "invalid argument",
        ));
    }
    let r = nt_create(
        HANDLE(dir.as_raw_handle()),
        name,
        FILE_READ_ATTRIBUTES,
        FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE,
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
    );
    listable(r, &full)
}

/// Checks an opened folder and reopens it for listing.
fn listable(r: Result<H, NtErr>, name: &str) -> io::Result<File> {
    let h = match r {
        Ok(h) => h,
        Err(NtErr::Busy) => return Err(open_err(io::ErrorKind::Other, name, HELD)),
        Err(e) if e.is(STATUS_OBJECT_NAME_NOT_FOUND) || e.is(STATUS_OBJECT_PATH_NOT_FOUND) => {
            return Err(not_exist(name));
        }
        Err(e) if e.is(STATUS_REPARSE_POINT_ENCOUNTERED) => {
            return Err(open_err(io::ErrorKind::Other, name, LINK));
        }
        Err(e) => return Err(open_err(io::ErrorKind::Other, name, &e.message())),
    };
    if is_link(tag_of(h.0)) {
        return Err(open_err(io::ErrorKind::Other, name, LINK));
    }
    if !is_disk(h.0) {
        return Err(open_err(io::ErrorKind::Other, name, NOT_PLAIN));
    }
    match nt_create(
        h.0,
        "",
        FILE_READ_DATA | FILE_READ_ATTRIBUTES,
        FILE_OPEN_REPARSE_POINT | FILE_DIRECTORY_FILE,
        OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
    ) {
        Ok(rh) => Ok(rh.into_file()),
        Err(NtErr::Busy) => Err(open_err(io::ErrorKind::Other, name, HELD)),
        Err(e) => Err(open_err(io::ErrorKind::Other, name, &e.message())),
    }
}

/// The file's real name, NT style (`\Device\HarddiskVolume3\...`).
pub fn final_path(path: &str) -> io::Result<String> {
    let o = open_for(path, true);
    let Some(h) = o.h else {
        if o.missing {
            return Err(not_exist(path));
        }
        return Err(open_err(io::ErrorKind::Other, path, o.why));
    };
    let mut buf = vec![0u16; 0x200];
    loop {
        // SAFETY: buf is valid for its length.
        let n = unsafe { GetFinalPathNameByHandleW(h.0, &mut buf, VOLUME_NAME_NT) } as usize;
        if n == 0 {
            return Err(io::Error::last_os_error());
        }
        if n < buf.len() {
            return Ok(String::from_utf16_lossy(&buf[..n]));
        }
        buf = vec![0u16; n + 1];
    }
}

/// Facts about one of ABA's own files (opened normally: ABA trusts its folder).
pub fn own(path: &str) -> Facts {
    let mut file = match File::open(path) {
        Ok(f) => f,
        Err(e) => {
            return Facts {
                skip: COULDNT_OPEN.into(),
                missing: e.kind() == io::ErrorKind::NotFound,
                ..Default::default()
            };
        }
    };
    let h = HANDLE(file.as_raw_handle());
    let Some(fi) = file_info(h) else {
        return Facts {
            skip: COULDNT_OPEN.into(),
            ..Default::default()
        };
    };
    let mut f = Facts {
        id: id_of_handle(h, &fi),
        size: filetime(fi.nFileSizeHigh, fi.nFileSizeLow),
        changed: change_time(h, &fi),
        usn: usn_of(h),
        ..Default::default()
    };
    let mut sha = Sha256::new();
    match io::copy(&mut file, &mut sha) {
        Ok(_) => f.sha256 = hex(&sha.finalize()),
        Err(_) => f.skip = COULDNT_OPEN.into(),
    }
    f
}

/// Whether the program at path carries an Authenticode signature in itself
/// (a PKCS#7 certificate table at its end), and its size.
// guess: nothing in the binary calls it directly (kept for parity with Go).
#[allow(dead_code)]
fn embedded_signature(path: &str) -> (bool, i64, &'static str) {
    let o = open_for(path, false);
    let Some(h) = o.h else {
        return (false, 0, if o.missing { NOT_THERE } else { o.why });
    };
    let size = filetime(o.fi.nFileSizeHigh, o.fi.nFileSizeLow);
    let rh = match read_handle(&h, &o.fi, o.reparse) {
        Ok(rh) => rh,
        Err(NtErr::Changed) => return (false, size, LINK),
        Err(NtErr::Busy) => return (false, size, HELD),
        Err(_) => return (false, size, COULDNT_OPEN),
    };
    let at = |off: i64, n: usize| -> Vec<u8> {
        if off < 0 || off >= size {
            return Vec::new();
        }
        // SAFETY: plain seek on an owned handle.
        if unsafe { SetFilePointerEx(rh.0, off, None, FILE_BEGIN) }.is_err() {
            return Vec::new();
        }
        let mut b = vec![0u8; n];
        match read(rh.0, &mut b) {
            Ok(got) => {
                b.truncate(got);
                b
            }
            Err(_) => Vec::new(),
        }
    };
    let u32_at =
        |b: &[u8], o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]) as i64;
    let mz = at(0, 0x40);
    if mz.len() < 0x40 || &mz[..2] != b"MZ" {
        return (false, size, "");
    }
    let pe_off = u32_at(&mz, 0x3c);
    let pe = at(pe_off, 0x1a);
    if pe.len() < 0x1a || &pe[..4] != b"PE\0\0" {
        return (false, size, "");
    }
    let dirs = pe_off
        + if pe[0x18..0x1a] == [0x0b, 0x02] {
            0x88
        } else {
            0x78
        };
    let d = at(dirs + 0x20, 8);
    if d.len() < 8 {
        return (false, size, "");
    }
    let (off, len) = (u32_at(&d, 0), u32_at(&d, 4));
    if off <= 0 || len < 8 || size < off + len || size - (off + len) > 0x2000 {
        return (false, size, "");
    }
    let w = at(off, 8);
    if w.len() < 8 {
        return (false, size, "");
    }
    // WIN_CERTIFICATE{dwLength, wRevision 0x200, wCertificateType PKCS_SIGNED_DATA}
    let wlen = u32_at(&w, 0);
    let ok = wlen > 8 && wlen <= len && w[4..6] == [0, 2] && w[6..8] == [2, 0];
    (ok, size, "")
}

/// The file's SHA-256 within d (files over max_hash bytes are refused), or
/// why it couldn't be had.
pub fn fingerprint(path: &str, d: Duration, max_hash: i64) -> (String, String) {
    let p = path.to_string();
    let r = bounded_why(d, move || {
        look(
            &p,
            &Options {
                max_hash,
                deadline: Some(Instant::now() + d),
                no_signature: true,
                ..Default::default()
            },
        )
    });
    let f = match r {
        Ok(f) => f,
        Err(why) => return (String::new(), why.into()),
    };
    if f.missing {
        return (String::new(), NOT_THERE.into());
    }
    if f.sha256.is_empty() && f.skip.is_empty() {
        return (String::new(), COULDNT_OPEN.into());
    }
    (f.sha256, f.skip)
}

/// Checks the program's signature within d. The second value is Go's
/// `Result.Unchecked` ("error", "slow", "cloud", "unsupported", "busy" or "");
/// Go also sets `Result.Unknown` when it isn't "". crate::provenance has no
/// such fields yet, so they travel beside the result.
pub fn signature(path: &str, d: Duration) -> (Provenance, &'static str) {
    let p = path.to_string();
    let r = bounded_why(d, move || {
        look(
            &p,
            &Options {
                no_hash: true,
                ..Default::default()
            },
        )
    });
    let why = match r {
        Err(why) => why.to_string(),
        Ok(f) if f.missing => return (not_checked(NOT_THERE), ""),
        Ok(f) => match f.signature {
            Some(sig) => return (sig, ""),
            None if f.skip.is_empty() => COULDNT_OPEN.to_string(),
            None => f.skip,
        },
    };
    let (code, why) = match why.as_str() {
        OWN_FAILED => ("error", OWN_FAILED),
        TOO_LONG => ("slow", "checking it took too long"),
        CLOUD => ("cloud", CLOUD),
        OLD_WINDOWS => ("unsupported", OLD_WINDOWS),
        TOO_MANY => ("busy", TOO_MANY),
        _ => return (not_checked(&why), ""),
    };
    (not_checked(why), code)
}

fn not_checked(why: &str) -> Provenance {
    Provenance {
        error: format!("not checked: {why}"),
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamp_ident_and_key() {
        let mut s = Stamp {
            id: "ab".into(),
            size: 3,
            changed: 4,
            usn: 0,
        };
        assert_eq!(s.ident(), "ab|3|4|0");
        assert_eq!(s.key(), "");
        s.usn = 5;
        assert_eq!(s.key(), "ab|3|4|5");
        assert_eq!(Stamp::default().ident(), "");
    }

    #[test]
    fn remote_paths() {
        assert!(remote(r"\\server\share\x"));
        assert!(remote(r"\\?\UNC\server\share"));
        assert!(remote(r"\Device\Mup\server\x"));
        assert!(!remote(r"\\?\C:\x"));
        assert!(!remote(r"\\.\pipe\x"));
        assert!(!remote(r"C:\x"));
    }

    #[test]
    fn split_refuses_odd_paths() {
        assert_eq!(split(r"C:\a\b.txt"), Some((r"C:\", r"a\b.txt")));
        for p in [
            r"C:\",
            r"C:\a\..\b",
            r"C:\a\\b",
            r"C:\a:s",
            r"C:\a*",
            "C:/a",
            r"\\s\x\y",
        ] {
            assert_eq!(split(p), None, "{p}");
        }
    }

    #[test]
    fn looks_at_a_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.txt");
        std::fs::write(&p, b"hello").unwrap();
        let p = p.to_str().unwrap();
        // tempdir may sit behind a junction (8.3 names are fine, links are not).
        let p = &final_dos(p);
        let f = look(p, &Options::default().with_no_signature());
        assert_eq!(f.skip, "");
        assert_eq!(f.size, 5);
        assert_eq!(
            f.sha256,
            "2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"
        );
        assert_eq!(Some(f.id.clone()), id(p));
        let (st, why) = stat(p);
        assert_eq!(why, "");
        assert_eq!(st.id, f.id);
        assert_eq!(probe(p), (true, String::new()));
        let mut s = String::new();
        io::Read::read_to_string(&mut open_read(p).unwrap(), &mut s).unwrap();
        assert_eq!(s, "hello");
        assert!(final_path(p).unwrap().starts_with(r"\Device\"));
        assert_eq!(bait_id(p), Some(f.id.clone()));
        assert_eq!(file_attrs(p).unwrap().size, 5);

        let missing = format!("{p}.nope");
        assert!(look(&missing, &Options::default()).missing);
        assert_eq!(stat(&missing).1, NOT_THERE);
        assert_eq!(
            open_read(&missing).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        let parent = gofs_dir(p);
        assert!(open_dir(&parent).is_ok());
        assert_eq!(probe(&parent), (false, String::new()));
        assert_eq!(look(r"\\server\share\x", &Options::default()).skip, REMOTE);
        assert_eq!(look(&format!("{p}:s"), &Options::default()).skip, STREAM);
    }

    #[test]
    fn bounded_why_times_out() {
        assert_eq!(bounded_why(Duration::from_secs(5), || 7), Ok(7));
        let r = bounded_why(Duration::from_millis(10), || {
            std::thread::sleep(Duration::from_millis(300));
        });
        assert_eq!(r, Err(TOO_LONG));
    }

    impl Options {
        fn with_no_signature(mut self) -> Self {
            self.no_signature = true;
            self
        }
    }

    fn gofs_dir(p: &str) -> String {
        crate::gofs::dir(p)
    }

    /// The temp path with any links in it resolved, as a drive-letter path.
    fn final_dos(p: &str) -> String {
        let c = std::fs::canonicalize(p).unwrap();
        c.to_str().unwrap().trim_start_matches(r"\\?\").to_string()
    }
}
