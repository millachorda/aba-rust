//! A bait's tripwire on Windows is an audit rule on the file (see
//! winsec::set_bait_audit): reads of it land in the Security event log. And
//! how a bait file is made to look like an ordinary one: its dates, owner and
//! indexing flag.

use std::fs::{FileTimes, OpenOptions};
use std::os::windows::fs::{FileTimesExt, OpenOptionsExt};
use std::time::SystemTime;

use chrono::{DateTime, Local};
use windows::Win32::Foundation::{FILETIME, HLOCAL, LocalFree};
use windows::Win32::Security::Authorization::{
    ConvertStringSidToSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows::Win32::Security::{EqualSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID};
use windows::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAGS_AND_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_WRITE_ATTRIBUTES,
    GetFileAttributesExW, GetFileAttributesW, GetFileExInfoStandard, INVALID_FILE_ATTRIBUTES,
    SetFileAttributesW, WIN32_FILE_ATTRIBUTE_DATA,
};
use windows::core::HSTRING;

use crate::gofs::dir;
use crate::winsec;

/// SetTripwire puts the tripwire on a bait file. Requires admin.
pub fn set_tripwire(path: &str) -> anyhow::Result<()> {
    winsec::set_bait_audit(path)
}

/// HasTripwire reports whether the file still has its tripwire.
pub fn has_tripwire(path: &str) -> anyhow::Result<bool> {
    winsec::has_bait_audit(path)
}

/// ClearTripwire takes the tripwire off again.
pub fn clear_tripwire(path: &str) -> anyhow::Result<()> {
    winsec::clear_audit(path)
}

pub(crate) fn set_times(
    path: &str,
    created: DateTime<Local>,
    accessed: DateTime<Local>,
    written: DateTime<Local>,
) {
    let Ok(f) = OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES.0)
        .share_mode((FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE).0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS.0)
        .open(path)
    else {
        return;
    };
    let t = FileTimes::new()
        .set_created(SystemTime::from(created))
        .set_accessed(SystemTime::from(accessed))
        .set_modified(SystemTime::from(written));
    let _ = f.set_times(t);
}

fn from_filetime(ft: FILETIME) -> DateTime<Local> {
    let t = ((ft.dwHighDateTime as i64) << 32 | ft.dwLowDateTime as i64)
        .wrapping_sub(116_444_736_000_000_000);
    // Saturating: a FILETIME before 1677 or after 2262 doesn't fit in i64 nanoseconds.
    DateTime::from_timestamp_nanos(t.saturating_mul(100)).with_timezone(&Local)
}

/// A file's creation and last-write times, from its directory entry (the file
/// isn't opened).
pub(crate) fn get_times(path: &str) -> Option<(DateTime<Local>, DateTime<Local>)> {
    let mut d = WIN32_FILE_ATTRIBUTE_DATA::default();
    // SAFETY: d is a WIN32_FILE_ATTRIBUTE_DATA, what GetFileExInfoStandard fills.
    unsafe {
        GetFileAttributesExW(
            &HSTRING::from(path),
            GetFileExInfoStandard,
            &mut d as *mut _ as *mut _,
        )
    }
    .ok()?;
    Some((
        from_filetime(d.ftCreationTime),
        from_filetime(d.ftLastWriteTime),
    ))
}

/// ownedBy makes sid the owner of path, when it isn't already. (Needs the
/// restore privilege, which an elevated installer and the service have.)
pub(crate) fn owned_by(path: &str, sid: &str) {
    if sid.is_empty() {
        return;
    }
    let mut want = PSID::default();
    // SAFETY: want receives a LocalAlloc'd SID, freed below.
    if unsafe { ConvertStringSidToSidW(&HSTRING::from(sid), &mut want) }.is_err() {
        return;
    }
    let p = HSTRING::from(path);
    let mut cur = PSID::default();
    let mut sd = PSECURITY_DESCRIPTOR::default();
    // SAFETY: plain Win32 calls with valid pointers; sd is freed with LocalFree.
    unsafe {
        let same = GetNamedSecurityInfoW(
            &p,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            Some(&mut cur),
            None,
            None,
            None,
            &mut sd,
        )
        .is_ok()
            && !cur.is_invalid()
            && EqualSid(cur, want).is_ok();
        if !sd.is_invalid() {
            LocalFree(Some(HLOCAL(sd.0)));
        }
        if !same && winsec::enable_privilege("SeRestorePrivilege").is_ok() {
            let _ = SetNamedSecurityInfoW(
                &p,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                Some(want),
                None,
                None,
                None,
            );
        }
        LocalFree(Some(HLOCAL(want.0)));
    }
}

fn attrs(p: &str) -> Option<u32> {
    // SAFETY: plain Win32 call.
    let a = unsafe { GetFileAttributesW(&HSTRING::from(p)) };
    (a != INVALID_FILE_ATTRIBUTES).then_some(a)
}

/// indexedLikeFolder gives a bait the same "index this file" setting as the
/// folder it's in (which is what any file created there gets).
pub(crate) fn indexed_like_folder(path: &str) {
    let no_index = FILE_ATTRIBUTE_NOT_CONTENT_INDEXED.0;
    let (Some(fa), Some(da)) = (attrs(path), attrs(&dir(path))) else {
        return;
    };
    if fa & no_index == da & no_index {
        return;
    }
    // SAFETY: plain Win32 call.
    let _ = unsafe {
        SetFileAttributesW(
            &HSTRING::from(path),
            FILE_FLAGS_AND_ATTRIBUTES(fa & !no_index | da & no_index),
        )
    };
}

/// asOwner runs f, which plants or removes files at or around path. On
/// Windows there's nothing to guard against here: making a link that leads
/// an administrator's program somewhere else takes rights an ordinary
/// program doesn't have, and owned_by hands the file to you afterwards.
pub(crate) fn as_owner<T>(_path: &str, f: impl FnOnce() -> T) -> anyhow::Result<T> {
    Ok(f())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_filetime_extremes() {
        // A file can carry any FILETIME; none may panic (Go wraps).
        for (hi, lo) in [
            (0, 0),
            (0, 1),
            (u32::MAX, u32::MAX),
            (0x7FFF_FFFF, u32::MAX),
            (0x8000_0000, 0),
        ] {
            let t = from_filetime(FILETIME {
                dwLowDateTime: lo,
                dwHighDateTime: hi,
            });
            let _ = SystemTime::from(t);
        }
    }
}
